package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// OperatorProblem is a current, value-free explanation and a suggested command.
// It never carries raw operation results, payloads or provider error output.
type OperatorProblem struct {
	Code        string `json:"code"`
	Deployment  string `json:"deployment,omitempty"`
	Resource    string `json:"resource"`
	Unit        string `json:"unit,omitempty"`
	Service     string `json:"service,omitempty"`
	Target      string `json:"target,omitempty"`
	Executor    string `json:"executor,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
	Summary     string `json:"summary"`
	Next        string `json:"next"`
}

// OperatorProblems aggregates local readback without preparing or reserving any
// work. Repository-authenticated callers continue to use ScopedProblems.
func (s *Store) OperatorProblems(deployment string) ([]OperatorProblem, error) {
	repositories, err := s.ListRepositories()
	if err != nil {
		return nil, err
	}
	if deployment != "" {
		repository, err := s.RepositoryByDeployment(deployment)
		if err != nil {
			return nil, err
		}
		repositories = []Repository{repository}
	}
	problems := []OperatorProblem{}
	targets := map[string]bool{}
	executors := map[string]bool{}
	lanes, err := s.busyOperatorLanes()
	if err != nil {
		return nil, err
	}
	for _, repository := range repositories {
		if repository.UnbindingAt != "" {
			problems = append(problems, OperatorProblem{Code: "repository_unbinding", Deployment: repository.Deployment,
				Resource: "repository/" + repository.ProjectPath, Summary: "Repository revocation is pending; resume the same unbind.",
				Next: operatorCommand("repository", "unbind", "--project", repository.ProjectPath)})
		}
		diagnostics, err := s.repositoryTokenProblems(repository)
		if err != nil {
			return nil, err
		}
		for _, diagnostic := range diagnostics {
			if diagnostic.Code == "repository_token_overlap_overdue" {
				problems = append(problems, OperatorProblem{Code: diagnostic.Code, Deployment: repository.Deployment,
					Resource: "repository/" + repository.ProjectPath, Summary: "The old repository token is still accepted after its overlap deadline.",
					Next: operatorCommand("repository", "rotate-token", "--rotation", diagnosticString(diagnostic, "rotation_id"))})
			}
		}
		if repository.DeploymentID == 0 {
			continue
		}
		status, err := s.Status(repository.Deployment)
		if err != nil {
			return nil, err
		}
		if len(status) != 1 {
			return nil, ErrNotFound
		}
		units := map[string]Unit{}
		for _, unit := range status[0].Units {
			units["unit/"+unit.Name] = unit
			if !unit.PurgedAt.Valid {
				targets[unit.Target] = true
				if unit.Executor != "" {
					executors[unit.Target+"/"+unit.Executor] = true
				}
			}
		}
		for _, installation := range status[0].Installations {
			if installation.State == UnitActive {
				targets[installation.TargetID] = true
				executors[installation.TargetID+"/"+installation.ExecutorID] = true
			}
		}
		subject := ViewSubject{Kind: SubjectDeployment, Deployment: repository.Deployment}
		view, err := s.scopedStatus(repository, subject, &status[0])
		if err != nil {
			return nil, err
		}
		history, err := s.operationEvents(repository.Deployment, 200)
		if err != nil {
			return nil, err
		}
		diagnostics, err = s.problemsForStatus(repository, subject, view, history)
		if err != nil {
			return nil, err
		}
		for _, diagnostic := range diagnostics {
			unit, isUnit := units[diagnostic.Resource]
			problem := explainOperatorDiagnostic(repository.Deployment, diagnostic)
			if !isUnit && problem.Unit != "" {
				unit, isUnit = units["unit/"+problem.Unit]
			}
			if isUnit {
				problem.Target, problem.Executor = unit.Target, unit.Executor
				if diagnostic.Code == "unit_not_live" || diagnostic.Code == "unit_revision_drift" {
					blocker, err := unitDeliveryBlocker(s.db, repository.Deployment, unit.Target, unit.Executor)
					if err != nil {
						return nil, err
					}
					if blocker != "" {
						problem.OperationID = blocker
						operation, err := s.OperationByID(blocker)
						if err == nil {
							boundary := operation.TargetID
							if operation.ExecutorID != "" {
								boundary += "/" + operation.ExecutorID
							}
							problem.Summary += fmt.Sprintf(" Automatic delivery waits for operation %s on %s.", blocker, boundary)
						} else if errors.Is(err, ErrNotFound) {
							problem.Summary += " Automatic delivery waits for the recorded fleet run involving this deployment or target."
						} else {
							return nil, err
						}
						problem.Next = operatorCommand("operation", "wait", blocker)
					}
				}
				if diagnostic.Code == "unit_not_live" || diagnostic.Code == "unit_revision_drift" || diagnostic.Code == "unit_retirement_pending" {
					if operation, found := lanes[unit.Target+"/"+unit.Executor]; found && problem.OperationID == "" {
						problem.OperationID = operation
						problem.Summary += " Its execution lane is occupied; wait for the recorded operation before requesting more work."
						problem.Next = operatorCommand("operation", "wait", operation)
					}
				}
			}
			problems = append(problems, problem)
		}
	}
	rotations, err := s.rotationProblems(deployment)
	if err != nil {
		return nil, err
	}
	problems = append(problems, rotations...)
	bindings, err := s.PlatformBindings()
	if err != nil {
		return nil, err
	}
	boundaries, err := s.operatorBoundaryProblems(deployment, targets, executors, bindings)
	if err != nil {
		return nil, err
	}
	problems = append(problems, boundaries...)
	if deployment == "" {
		backups, err := s.sourceBackupProblems(time.Now().UTC())
		if err != nil {
			return nil, err
		}
		problems = append(problems, backups...)
		platform, err := s.operatorPlatformProblems(bindings)
		if err != nil {
			return nil, err
		}
		problems = append(problems, platform...)
	}
	sort.Slice(problems, func(i, j int) bool {
		a, b := problems[i], problems[j]
		if a.Deployment != b.Deployment {
			return a.Deployment < b.Deployment
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		return a.Code < b.Code
	})
	return problems, nil
}

// rotationProblems names open secret rotations that cannot progress on their
// own: a failed one waits for an explicit resume, and one without a queued
// participant is stalled behind stale input or a busy lane. A pending
// participant also refuses a freeze of its unit.
func (s *Store) rotationProblems(deployment string) ([]OperatorProblem, error) {
	open, err := s.ListOpenRotations(deployment)
	if err != nil {
		return nil, err
	}
	problems := []OperatorProblem{}
	for _, rotation := range open {
		var waiting []string
		queued := false
		for _, participant := range rotation.Participants {
			switch participant.Status {
			case ParticipantQueued:
				queued = true
			case ParticipantPending, ParticipantFailed:
				waiting = append(waiting, participant.Deployment+"/"+participant.Unit)
			}
		}
		problem := OperatorProblem{Code: "rotation_stalled", Deployment: rotation.Deployment,
			Resource: "secret/" + rotation.SecretID, Unit: rotation.AuthorityUnit,
			Next: operatorCommand("secret", "rotate", "--rotation", rotation.ID)}
		if rotation.Deployment == GlobalRotationDeployment {
			problem.Deployment, problem.Resource = "", "platform/secret/"+rotation.SecretID
		}
		switch {
		case rotation.Status == RotationFailed:
			problem.Code = "rotation_failed"
			problem.Summary = fmt.Sprintf("Rotation %s to generation %d failed; repair the failed activation and resume it. Waiting: %s.",
				rotation.ID, rotation.ToVersion, strings.Join(waiting, ", "))
		case !queued:
			problem.Summary = fmt.Sprintf("Rotation %s to generation %d has no queued activation; resume it to recompile and queue its participants. Waiting: %s.",
				rotation.ID, rotation.ToVersion, strings.Join(waiting, ", "))
		default:
			continue
		}
		problems = append(problems, problem)
	}
	return problems, nil
}

func (s *Store) busyOperatorLanes() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT target_id, executor_id, id FROM operations
		WHERE status IN ('queued', 'running') AND type <> ? ORDER BY created_at, id`, opBackupReadback)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	lanes := map[string]string{}
	for rows.Next() {
		var target, executor, operation string
		if err := rows.Scan(&target, &executor, &operation); err != nil {
			return nil, err
		}
		if _, found := lanes[target+"/"+executor]; !found {
			lanes[target+"/"+executor] = operation
		}
	}
	return lanes, rows.Err()
}

func explainOperatorDiagnostic(deployment string, diagnostic Diagnostic) OperatorProblem {
	p := OperatorProblem{Code: diagnostic.Code, Deployment: deployment, Resource: diagnostic.Resource,
		Summary: "Recorded state requires inspection.", Next: operatorCommand("status", "--deployment", deployment)}
	unit := strings.TrimPrefix(diagnostic.Resource, "unit/")
	switch diagnostic.Code {
	case "unit_not_live":
		p.Summary = "The active unit has no successfully finalized live revision."
		p.Next = operatorCommand("unit", "activate", "--deployment", deployment, "--unit", unit, "--wait")
	case "unit_revision_drift":
		p.Summary = "The unit has pending effective changes; automatic delivery will apply them when ready."
		p.Next = operatorCommand("plan", "--deployment", deployment, "--revision", diagnosticString(diagnostic, "desired_sha"), "--unit", unit)
	case "unit_delivery_execution":
		p.Summary = "Automatic delivery stopped after a failed activation of these inputs. Correct the cause and explicitly activate, or accept corrected inputs. No rollback was performed."
	case "unit_delivery_comparison":
		p.Summary = "Automatic delivery cannot compare the accepted and historical unit configuration. Inspect the revisions before explicitly activating."
	case "unit_delivery_preparation":
		p.Summary = "Automatic delivery could not prepare this unit; it will retry preparation. Inspect its bindings and activation prerequisites."
	case "unit_delivery_dependency":
		p.Summary = "Automatic delivery is waiting for a declared service provider to finish its pending upgrade and become live, healthy and idle."
	case "unit_retirement_pending":
		p.Summary = "Retirement is desired but has not completed."
		p.Next = operatorCommand("unit", "retire", "--deployment", deployment, "--unit", unit)
	case "current_health_degraded":
		p.Summary = "The live unit no longer satisfies its readiness checks; inspect service health before repairing it."
	case "current_health_stale":
		p.Summary = "The execution boundary is connected but the unit has no health observation within two minutes."
	case "current_health_unreachable":
		p.Summary = "The unit's execution boundary has no authenticated heartbeat within two minutes."
	case "service_grant_proxy_not_running", "service_grant_proxy_stale":
		// The unit stays in the summary and the command: a proxy side can sit
		// on the provider's target, which the consumer unit's boundary is not.
		unit := diagnosticString(diagnostic, "consumer_unit")
		sides, _ := diagnostic.Facts["sides"].([]map[string]any)
		var described []string
		for _, side := range sides {
			target, _ := side["target"].(string)
			if p.Target == "" {
				p.Target = target
			}
			text := fmt.Sprint(side["side"])
			if state, found := side["state"]; found {
				text += " " + fmt.Sprint(state)
			}
			described = append(described, text+" on "+target)
		}
		if diagnostic.Code == "service_grant_proxy_stale" {
			p.Summary = fmt.Sprintf("Service grant of unit %s has no proxy observation within two minutes (%s); its recorded state does not prove the data path.",
				unit, strings.Join(described, ", "))
			p.Next = operatorCommand("target", "status", "--id", p.Target)
		} else {
			p.Summary = fmt.Sprintf("Service grant of unit %s is desired but its proxy is not running (%s), so the granted data path is down while application readiness can still pass. The target restarts a stopped proxy by itself within about a minute; if this persists, reactivate the consumer unit.",
				unit, strings.Join(described, ", "))
			p.Next = operatorCommand("unit", "activate", "--deployment", deployment, "--unit", unit, "--wait")
		}
	case "secret_generation_drift":
		p.Unit = diagnosticString(diagnostic, "unit")
		p.Service = diagnosticString(diagnostic, "service")
		expected, delivered := "unknown", "unproved"
		if version, ok := diagnostic.Facts["expected_generation"].(int); ok {
			expected = strconv.Itoa(version)
		}
		if version, ok := diagnostic.Facts["delivered_generation"].(int); ok {
			delivered = strconv.Itoa(version)
		}
		p.Summary = fmt.Sprintf("Secret delivery expects generation %s; delivered generation is %s.", expected, delivered)
	case "availability_reconciliation_failed":
		p.Summary = "Availability monitoring reconciliation failed; inspect its recorded provider status."
	case "analytics_reconciliation_failed":
		p.Summary = "Analytics reconciliation failed; inspect its recorded provider status."
	case "installation_revision_drift":
		p.Summary = "The desired installation version or digest has not been proved live."
		p.Next = operatorCommand("installation", "activate", "--deployment", deployment, "--installation", strings.TrimPrefix(p.Resource, "installation/"))
	case "installation_blocked":
		p.Summary = "Installation cannot resolve its desired package: " + diagnosticString(diagnostic, "reason") + "."
		p.Target, p.Executor = diagnosticString(diagnostic, "target"), diagnosticString(diagnostic, "executor")
		p.Next = operatorCommand("installation", "status", "--deployment", deployment)
	case "installation_selection_drift":
		p.Summary = "The executor's selected installation version differs from the last finalized version."
		p.Next = operatorCommand("installation", "status", "--deployment", deployment)
	case "operation_failed":
		p.OperationID = diagnosticString(diagnostic, "operation_id")
		p.Target = diagnosticString(diagnostic, "target")
		p.Summary = "The latest operation for this subject failed. Inspect its safe result before retrying."
		p.Next = operatorCommand("operation", "show", p.OperationID)
	case "backup_failed", "backup_overdue":
		p.Unit, p.Target = diagnosticString(diagnostic, "unit"), diagnosticString(diagnostic, "target")
		destination := diagnosticString(diagnostic, "destination")
		if diagnostic.Code == "backup_failed" {
			p.Summary = fmt.Sprintf("Latest copy to %s failed (%s); point %s.", destination, diagnosticString(diagnostic, "category"), diagnosticString(diagnostic, "point_id"))
		} else {
			p.Summary = fmt.Sprintf("No successful copy to %s within its schedule and execution allowance (deadline %s).", destination, diagnosticString(diagnostic, "deadline"))
		}
		if source := diagnosticString(diagnostic, "source"); source != "" {
			p.Next = operatorCommand("backup", "points", "--source", source)
		} else {
			p.Next = operatorCommand("backup", "points", "--deployment", deployment, "--unit", p.Unit, "--backup", diagnosticString(diagnostic, "backup"))
		}
	}
	return p
}

func diagnosticString(diagnostic Diagnostic, key string) string {
	value, _ := diagnostic.Facts[key].(string)
	return value
}

// Suggested commands quote each argument as shell data, including unusual
// repository paths. Rendering the command never executes it.
func operatorCommand(args ...string) string {
	words := []string{"wepwawet"}
	for _, arg := range args {
		safe := arg != "" && strings.IndexFunc(arg, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:@=-", r))
		}) == -1
		if !safe {
			arg = "'" + strings.ReplaceAll(arg, "'", "'\"'\"'") + "'"
		}
		words = append(words, arg)
	}
	return strings.Join(words, " ")
}

func (s *Store) operatorBoundaryProblems(deployment string, selectedTargets, selectedExecutors map[string]bool, bindings map[string]PlatformResource) ([]OperatorProblem, error) {
	targets, err := s.ListTargets()
	if err != nil {
		return nil, err
	}
	intermittent, err := s.intermittentPlatformHosts()
	if err != nil {
		return nil, err
	}
	problems := []OperatorProblem{}
	now := time.Now().UTC()
	for _, target := range targets {
		// Retirement does not delete the enrollment history. A still-live
		// consumer or an unfinished retirement still needs boundary alerts.
		host := bindings["host/"+target.ID]
		if !selectedTargets[target.ID] && host.State == "retired" &&
			(host.LiveState.String == "retired" || host.LiveState.String == "purged") {
			continue
		}
		if (deployment == "" || selectedTargets[target.ID]) && len(target.Capabilities) > 0 &&
			(target.EnrolledAt.Valid || target.LastSeenAt.Valid || selectedTargets[target.ID]) {
			if code, summary := boundaryProblem(target.EnrolledAt, target.LastSeenAt, target.CertNotAfter, target.RevokedAt, now); code != "" {
				if code == "unreachable" && intermittent[target.ID] {
					code, summary = "offline", "The host declares intermittent presence and is offline; its platform changes are deferred until it reports again."
				}
				problems = append(problems, OperatorProblem{Code: "target_" + code, Deployment: deployment,
					Resource: "target/" + target.ID, Target: target.ID, Summary: summary,
					Next: operatorCommand("target", "status", "--id", target.ID)})
			}
		}
		executors, err := s.ListExecutors(target.ID)
		if err != nil {
			return nil, err
		}
		for _, executor := range executors {
			if deployment != "" && !selectedExecutors[target.ID+"/"+executor.ID] {
				continue
			}
			if code, summary := boundaryProblem(executor.EnrolledAt, executor.LastSeenAt, executor.CertNotAfter, sql.NullString{}, now); code != "" {
				problems = append(problems, OperatorProblem{Code: "executor_" + code, Deployment: deployment,
					Resource: "executor/" + target.ID + "/" + executor.ID, Target: target.ID, Executor: executor.ID,
					Summary: summary, Next: operatorCommand("executor", "status", "--target", target.ID)})
			}
		}
	}
	return problems, nil
}

// intermittentPlatformHosts is the desired platform document's set of hosts
// declaring intermittent presence, for which a missing heartbeat is expected.
func (s *Store) intermittentPlatformHosts() (map[string]bool, error) {
	hosts := map[string]bool{}
	revision, err := s.DesiredPlatformRevision()
	if errors.Is(err, ErrNotFound) {
		return hosts, nil
	}
	if err != nil {
		return nil, err
	}
	var document struct {
		Hosts map[string]struct{ Presence string }
	}
	if err := json.Unmarshal([]byte(revision.Detail), &document); err != nil {
		return nil, err
	}
	for name, host := range document.Hosts {
		if host.Presence == "intermittent" {
			hosts[name] = true
		}
	}
	return hosts, nil
}

func boundaryProblem(enrolled, seen, certificate, revoked sql.NullString, now time.Time) (string, string) {
	if revoked.Valid {
		return "revoked", "The execution identity is revoked. Inspect its intended enrollment before restoring access."
	}
	if certificate.Valid {
		deadline, err := time.Parse(time.RFC3339Nano, certificate.String)
		if err == nil && !now.Before(deadline) {
			return "certificate_expired", "The recorded execution certificate has expired. Inspect certificate renewal or enrollment."
		}
	}
	if !enrolled.Valid && !seen.Valid {
		return "not_enrolled", "The execution boundary has not enrolled or reported an authenticated heartbeat."
	}
	stamp, ok := freshHealthTime(seen, now)
	if !ok || now.Sub(stamp) > currentHealthWindow {
		return "unreachable", "No authenticated heartbeat was received within two minutes. Inspect the host and daemon connectivity."
	}
	return "", ""
}

func (s *Store) operatorPlatformProblems(bindings map[string]PlatformResource) ([]OperatorProblem, error) {
	problems := []OperatorProblem{}
	// Every running apply remains resumable, including one for a superseded
	// desired revision. Include only the latest failed apply, not old history.
	rows, err := s.db.Query(`SELECT o.id, o.status FROM platform_operations o
		WHERE o.status = 'running' OR (o.status = 'failed' AND o.id =
		(SELECT id FROM platform_operations ORDER BY created_at DESC, rowid DESC LIMIT 1))`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, status string
		if err := rows.Scan(&id, &status); err != nil {
			rows.Close()
			return nil, err
		}
		problems = append(problems, OperatorProblem{Code: "platform_apply_" + status, Resource: "platform",
			OperationID: id, Summary: "The platform apply " + status + "; inspect its ordered steps before continuing.",
			Next: operatorCommand("operation", "show", id)})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	desired, err := s.DesiredPlatformRevision()
	if errors.Is(err, ErrNotFound) {
		return problems, nil
	}
	if err != nil {
		return nil, err
	}
	for identity, resource := range bindings {
		if resource.LiveState.String == resource.State || resource.LiveState.String == "purged" && resource.State == "retired" {
			continue
		}
		problems = append(problems, OperatorProblem{Code: "platform_resource_not_live", Resource: "platform/" + identity,
			Summary: fmt.Sprintf("Desired state %s has not been proved live for this platform resource.", resource.State),
			Next:    operatorCommand("platform", "plan", "--revision", desired.CommitSHA)})
	}
	return problems, nil
}
