package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"

	"github.com/nostreka/wepwawet/internal/contract"
)

func checkFrozenOperation(tx *sql.Tx, typ, payload string) error {
	if typ != opActivate && typ != OpHostApplicationActivate && typ != opRetire &&
		typ != OpHostApplicationRetire && typ != opPurge && typ != OpHostApplicationPurge {
		return nil
	}
	var body struct {
		Deployment string `json:"deployment"`
		Unit       string `json:"unit"`
		DesiredSHA string `json:"desired_sha"`
	}
	if err := json.Unmarshal([]byte(payload), &body); err != nil || body.Deployment == "" || body.Unit == "" {
		return fmt.Errorf("%s payload has no unit identity", typ)
	}
	var revision, reason string
	err := tx.QueryRow(`SELECT unit.freeze_revision, unit.freeze_reason
		FROM units unit JOIN deployments deployment ON deployment.id = unit.deployment_id
		WHERE deployment.name = ? AND unit.name = ? AND unit.freeze_revision IS NOT NULL`,
		body.Deployment, body.Unit).Scan(&revision, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if typ == opActivate || typ == OpHostApplicationActivate {
		if body.DesiredSHA == revision {
			return nil
		}
	}
	return fmt.Errorf("unit %s/%s is frozen at revision %s (%s): %w",
		body.Deployment, body.Unit, revision, reason, ErrUnitFrozen)
}

func validateFrozenRevision(tx *sql.Tx, revision RevisionInput) error {
	hasFreeze := false
	for _, unit := range revision.Units {
		hasFreeze = hasFreeze || unit.Freeze != nil
	}
	if !hasFreeze {
		return nil
	}
	var candidate contract.Result
	if err := json.Unmarshal([]byte(revision.Detail), &candidate); err != nil {
		return err
	}
	for _, unit := range revision.Units {
		if unit.Freeze == nil {
			continue
		}
		pinned, err := revisionResultTx(tx, revision.DeploymentID, unit.Freeze.Revision)
		if err != nil {
			return err
		}
		oldPlacement, ok := resultPlacement(pinned, unit.Name)
		if !ok {
			return fmt.Errorf("unit %q does not exist in frozen revision %s: %w",
				unit.Name, unit.Freeze.Revision, ErrUnitFrozen)
		}
		newPlacement, ok := resultPlacement(candidate, unit.Name)
		if !ok {
			return fmt.Errorf("unit %q is missing from candidate result: %w", unit.Name, ErrUnitFrozen)
		}
		oldPlacement.Freeze, newPlacement.Freeze = nil, nil
		normalizePlacement(&oldPlacement)
		normalizePlacement(&newPlacement)
		if !reflect.DeepEqual(immutablePlacement(oldPlacement), immutablePlacement(newPlacement)) {
			return fmt.Errorf("unit %q changes its frozen placement or listeners: %w", unit.Name, ErrUnitFrozen)
		}
		if !reflect.DeepEqual(unitAnalytics(pinned, unit.Name), unitAnalytics(candidate, unit.Name)) {
			return fmt.Errorf("unit %q changes its frozen analytics declarations: %w", unit.Name, ErrUnitFrozen)
		}
		services := unitServices(pinned, unit.Name)
		oldBindings := serviceBindings(pinned.Bindings, services, unit.Name)
		newBindings := serviceBindings(candidate.Bindings, services, unit.Name)
		for _, binding := range oldBindings {
			// The summary only projects owned bindings with an explicit scope.
			// If that scope is removed, an active owned alias can still bind the
			// frozen unit through its frozen revision.
			if declaration, ok := resultDeclaration(candidate, binding.Alias); ok &&
				declaration.Source != contract.SourceImport && declaration.State == SecretActive &&
				len(importConsumerUnits(candidate.Bindings, binding.Alias)) == 0 {
				continue
			}
			if !slicesContainsBinding(newBindings, binding) {
				return fmt.Errorf("unit %q removes or changes frozen service binding %s/%s: %w",
					unit.Name, binding.Service, binding.Alias, ErrUnitFrozen)
			}
		}
		for _, oldDeclaration := range pinned.Secrets {
			if oldDeclaration.State != SecretActive {
				continue
			}
			oldUnits := importConsumerUnits(pinned.Bindings, oldDeclaration.ID)
			if len(oldUnits) != 0 && !slices.Contains(oldUnits, unit.Name) {
				continue
			}
			newUnits := importConsumerUnits(candidate.Bindings, oldDeclaration.ID)
			if len(newUnits) != 0 && !slices.Contains(newUnits, unit.Name) {
				return fmt.Errorf("unit %q is excluded from frozen dependency secret %q: %w",
					unit.Name, oldDeclaration.ID, ErrUnitFrozen)
			}
			newDeclaration, ok := resultDeclaration(candidate, oldDeclaration.ID)
			if !ok || !reflect.DeepEqual(oldDeclaration, newDeclaration) {
				return fmt.Errorf("unit %q frozen dependency secret %q changed: %w",
					unit.Name, oldDeclaration.ID, ErrUnitFrozen)
			}
		}
		for _, backup := range pinned.Backups {
			candidateBackup, ok := resultBackup(candidate, backup.ID)
			if !ok || !reflect.DeepEqual(backup, candidateBackup) {
				return fmt.Errorf("unit %q frozen backup %q changed: %w", unit.Name, backup.ID, ErrUnitFrozen)
			}
		}
	}
	return nil
}

func applyFrozenPlacement(unit *Unit, placement contract.Placement) {
	unit.Stateless = placement.Stateless
	unit.Databases = placement.Databases
	unit.HostFamily, unit.HostVersion, unit.HostVariant, unit.HostDigest = "", "", "", ""
	if placement.HostArtifact != nil {
		unit.HostFamily = placement.HostArtifact.Family
		unit.HostVersion = placement.HostArtifact.Version
		unit.HostVariant = placement.HostArtifact.Variant
		unit.HostDigest = placement.HostArtifact.Digest
	}
}

func immutablePlacement(placement contract.Placement) contract.Placement {
	placement.HostArtifact = nil
	placement.Stateless = false
	placement.Databases = false
	return placement
}

func normalizePlacement(placement *contract.Placement) {
	if placement.State == "" {
		placement.State = UnitActive
	}
	if placement.Runtime == "" {
		placement.Runtime = "compose"
		if placement.HostApplication != "" {
			placement.Runtime = "host-application"
		}
	}
	if len(placement.Listeners) == 0 {
		placement.Listeners = nil
	}
}

func slicesContainsBinding(bindings []contract.ServiceBinding, wanted contract.ServiceBinding) bool {
	for _, binding := range bindings {
		if reflect.DeepEqual(binding, wanted) {
			return true
		}
	}
	return false
}

func revisionResultTx(tx *sql.Tx, deploymentID int64, sha string) (contract.Result, error) {
	var detail string
	err := tx.QueryRow(`SELECT validation_detail FROM deployment_revisions
		WHERE deployment_id = ? AND commit_sha = ? AND validation_status = 'valid'`,
		deploymentID, sha).Scan(&detail)
	if errors.Is(err, sql.ErrNoRows) {
		return contract.Result{}, ErrNotFound
	}
	if err != nil {
		return contract.Result{}, err
	}
	var result contract.Result
	if err := json.Unmarshal([]byte(detail), &result); err != nil {
		return contract.Result{}, err
	}
	return result, nil
}

func resultPlacement(result contract.Result, unit string) (contract.Placement, bool) {
	for _, placement := range result.Units {
		if placement.Name == unit {
			return placement, true
		}
	}
	return contract.Placement{}, false
}

func unitAnalytics(result contract.Result, unit string) []contract.AnalyticsRoute {
	var declarations []contract.AnalyticsRoute
	for _, declaration := range result.Analytics {
		if declaration.Unit == unit {
			declarations = append(declarations, declaration)
		}
	}
	sort.Slice(declarations, func(i, j int) bool {
		return declarations[i].Route < declarations[j].Route
	})
	return declarations
}

func unitServices(result contract.Result, unit string) map[string]bool {
	services := map[string]bool{}
	for _, image := range result.Images {
		if image.Unit == unit || image.Unit == "" && len(result.Units) == 1 && result.Units[0].Name == unit {
			services[image.Service] = true
		}
	}
	return services
}

func serviceBindings(bindings []contract.ServiceBinding, services map[string]bool, unit string) []contract.ServiceBinding {
	var selected []contract.ServiceBinding
	for _, binding := range bindings {
		if services[binding.Service] && binding.AppliesTo(unit) {
			binding.Units = nil
			selected = append(selected, binding)
		}
	}
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].Service != selected[j].Service {
			return selected[i].Service < selected[j].Service
		}
		return selected[i].Alias < selected[j].Alias
	})
	return selected
}

func resultDeclaration(result contract.Result, id string) (contract.Declaration, bool) {
	for _, declaration := range result.Secrets {
		if declaration.ID == id {
			return declaration, true
		}
	}
	return contract.Declaration{}, false
}

func resultBackup(result contract.Result, id string) (contract.Coverage, bool) {
	for _, backup := range result.Backups {
		if backup.ID == id {
			return backup, true
		}
	}
	return contract.Coverage{}, false
}

func checkFreezeTransition(tx *sql.Tx, deploymentID int64, unit string, current *contract.Freeze,
	liveRevision string, next *contract.Freeze, nextState string) error {
	if current != nil {
		if nextState != UnitActive {
			return fmt.Errorf("unit %q must be thawed before retirement: %w", unit, ErrUnitFrozen)
		}
		if next != nil && next.Revision != current.Revision {
			return fmt.Errorf("unit %q is frozen at revision %s and cannot move its hold to %s: %w",
				unit, current.Revision, next.Revision, ErrUnitFrozen)
		}
		return nil
	}
	if next == nil {
		return nil
	}
	if liveRevision == "" || liveRevision != next.Revision {
		return fmt.Errorf("unit %q freeze revision %s is not its live revision %s: %w",
			unit, next.Revision, liveRevision, ErrUnitFrozen)
	}
	var accepted int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM deployment_revisions
		WHERE deployment_id = ? AND commit_sha = ? AND validation_status = 'valid'`,
		deploymentID, next.Revision).Scan(&accepted); err != nil {
		return err
	}
	if accepted == 0 {
		return fmt.Errorf("unit %q freeze revision %s has no accepted validation result: %w",
			unit, next.Revision, ErrUnitFrozen)
	}
	busy, err := hasUnsettledUnitMutation(tx, deploymentID, unit)
	if err != nil {
		return err
	}
	if busy {
		return fmt.Errorf("unit %q has unsettled mutation work: %w", unit, ErrUnitFrozen)
	}
	return nil
}

func hasUnsettledUnitMutation(tx *sql.Tx, deploymentID int64, unit string) (bool, error) {
	var deployment string
	if err := tx.QueryRow(`SELECT name FROM deployments WHERE id = ?`, deploymentID).Scan(&deployment); err != nil {
		return false, err
	}
	rows, err := tx.Query(`SELECT operation.type, step.payload FROM operations operation
		JOIN steps step ON step.operation_id = operation.id
		WHERE operation.status IN (?, ?)`, StatusQueued, StatusRunning)
	if err != nil {
		return false, err
	}
	for rows.Next() {
		var typ, payload string
		if err := rows.Scan(&typ, &payload); err != nil {
			rows.Close()
			return false, err
		}
		if !freezeConflictingOperation(typ) {
			continue
		}
		var ref struct {
			Deployment string `json:"deployment"`
			Unit       string `json:"unit"`
		}
		if json.Unmarshal([]byte(payload), &ref) == nil && ref.Deployment == deployment && ref.Unit == unit {
			rows.Close()
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	var planned int
	if err := tx.QueryRow(`SELECT
		(SELECT COUNT(*) FROM service_grant_run_participants participant
		 JOIN service_grant_runs run ON run.id = participant.run_id
		 WHERE participant.deployment = ? AND participant.unit = ? AND run.status = ?
		 AND participant.status IN (?, ?)) +
		(SELECT COUNT(*) FROM secret_rotation_participants participant
		 JOIN secret_rotations rotation ON rotation.id = participant.rotation_id
		 WHERE participant.deployment = ? AND participant.unit = ?
		 AND rotation.status IN (?, ?) AND participant.status IN (?, ?))`,
		deployment, unit, FleetRunActivating, ParticipantPending, ParticipantQueued,
		deployment, unit, RotationActivating, RotationFailed, ParticipantPending, ParticipantQueued).
		Scan(&planned); err != nil {
		return false, err
	}
	return planned > 0, nil
}

func freezeConflictingOperation(typ string) bool {
	switch typ {
	case opRestart, opActivate, OpHostApplicationActivate, opRetire, OpHostApplicationRetire,
		opPurge, OpHostApplicationPurge, opHostRouteActivate, opHostRouteRetire,
		"database.restore":
		return true
	default:
		return false
	}
}
