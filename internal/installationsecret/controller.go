package installationsecret

import (
	"context"
	"errors"
	"maps"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/store"
)

// Controller converges every application or agent installation's credential directory
// toward the generations its declaration binds: an operator-supplied password
// of its own deployment, or a password another deployment exports.
// It reads catalogued generations only; values leave the authority
// solely when the owning executor claims the queued step.
type Controller struct {
	store *store.Store
}

func NewController(database *store.Store) *Controller {
	return &Controller{store: database}
}

// Desired is the value-free request one active installation currently makes.
// Missing names aliases whose secret has no generation yet — an unadopted
// supplied password, or an import whose producer has not generated one. They
// are reported, never generated here, and the installation stays installable.
type Desired struct {
	Installation store.Installation
	Step         store.InstallationSecretsStep
	Missing      []string
}

// DesiredInstallationSecrets derives one request per active application or
// agent installation that binds at least one alias, whether or not its
// executor can currently receive it.
func DesiredInstallationSecrets(database *store.Store) ([]Desired, error) {
	installations, err := database.Installations()
	if err != nil {
		return nil, err
	}
	var out []Desired
	for _, installation := range installations {
		if installation.State != store.InstallationActive ||
			(installation.Application == "" && installation.Configuration == "") ||
			len(installation.RequestedSecrets) == 0 {
			continue
		}
		repository, err := database.RepositoryByDeployment(installation.Deployment)
		if err != nil {
			return nil, err
		}
		desired := Desired{Installation: installation, Step: store.InstallationSecretsStep{
			Deployment: installation.Deployment, Installation: installation.Name,
			Agent:   installation.Configuration != "",
			Secrets: map[string]store.InstallationSecretRequest{},
		}}
		declarations, err := database.SecretDeclarations(repository.DeploymentID)
		if err != nil {
			return nil, err
		}
		catalogued := make(map[string]store.SecretDeclaration, len(declarations))
		for _, declaration := range declarations {
			catalogued[declaration.SecretID] = declaration
		}
		for alias, secretID := range installation.RequestedSecrets {
			path, generation, err := resolveAlias(database, repository.DeploymentID,
				installation.Deployment, catalogued[secretID], secretID)
			if errors.Is(err, store.ErrNotFound) {
				desired.Missing = append(desired.Missing, alias)
				continue
			}
			if err != nil {
				return nil, err
			}
			desired.Step.Secrets[alias] = store.InstallationSecretRequest{
				Secret:        secretID,
				AuthorityPath: path,
				Generation:    generation,
			}
		}
		out = append(out, desired)
	}
	return out, nil
}

// resolveAlias returns the authority location and generation one alias holds.
// An import resolves through the grant its own deployment holds, so delivery
// follows the producer reference the accepted revision authorized instead of
// assuming the installation's own deployment owns the value. The generation is
// the producer's existing one: nothing here creates or reads a value.
func resolveAlias(database *store.Store, deploymentID int64, deployment string,
	declared store.SecretDeclaration, secretID string) (string, int, error) {
	if declared.Source != store.SecretSourceImport {
		instance, err := database.SecretInstanceOf(deploymentID, secretID, "")
		if err != nil {
			return "", 0, err
		}
		return authority.SecretPath(deployment, secretID, ""), instance.AuthorityVersion, nil
	}
	grant, err := database.ImportGrantOf(deploymentID, secretID)
	if err != nil {
		return "", 0, err
	}
	producer, err := database.RepositoryByDeployment(grant.ProducerDeployment)
	if err != nil {
		return "", 0, err
	}
	generation, err := database.SecretAuthorityVersionOf(producer.DeploymentID,
		grant.ProducerSecret, grant.ProducerUnit)
	if err != nil {
		return "", 0, err
	}
	return authority.SecretPath(grant.ProducerDeployment, grant.ProducerSecret, grant.ProducerUnit),
		generation, nil
}

// Reconcile queues a materialization wherever the live alias set differs from
// the desired one, a removal for every directory whose installation no longer
// binds anything or is no longer active, and withdraws any unclaimed request
// that neither desired nor live state accounts for any more.
func (c *Controller) Reconcile(_ context.Context, force bool) error {
	release, err := c.store.AcquireSubjectBindingController()
	if err != nil {
		return err
	}
	defer release()
	desired, err := DesiredInstallationSecrets(c.store)
	if err != nil {
		return err
	}
	live, err := c.store.InstallationSecrets()
	if err != nil {
		return err
	}
	liveByKey := map[string]store.InstallationSecrets{}
	for _, row := range live {
		liveByKey[row.Deployment+"\x00"+row.Installation] = row
	}
	wanted := map[string]bool{}
	// handled records every lane and installation this pass queued into or
	// superseded, so a request queued before the installation lost its
	// desired and live state is not left waiting for an executor to claim it.
	handled := map[string]bool{}
	for _, request := range desired {
		installation := request.Installation
		if len(request.Step.Secrets) == 0 {
			continue
		}
		executor, err := c.store.ExecutorByID(installation.TargetID, installation.ExecutorID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		required := store.CapabilityHostApplication
		if installation.Configuration != "" {
			required = store.CapabilityAgentInstallation
		}
		if !executor.EnrolledAt.Valid || !executor.Has(required) {
			continue
		}
		key := installation.Deployment + "\x00" + installation.Name
		wanted[key] = true
		handled[laneKey(installation.TargetID, installation.ExecutorID, installation.Deployment, installation.Name)] = true
		if row, found := liveByKey[key]; found && row.TargetID == installation.TargetID &&
			row.ExecutorID == installation.ExecutorID && maps.Equal(row.LiveSecrets, request.Step.Selections()) {
			// Nothing to deliver; a request still queued from before this
			// state was reached is stale and must not reach a returning executor.
			if err := c.store.SupersedeQueuedInstallationSecrets(installation.TargetID, installation.ExecutorID,
				installation.Deployment, installation.Name); err != nil {
				return err
			}
			continue
		}
		if _, _, err := c.store.QueueInstallationSecretsOperation(installation.TargetID, installation.ExecutorID,
			request.Step, false, force); err != nil {
			return err
		}
	}
	for key, row := range liveByKey {
		if wanted[key] {
			continue
		}
		step := store.InstallationSecretsStep{Deployment: row.Deployment, Installation: row.Installation}
		handled[laneKey(row.TargetID, row.ExecutorID, row.Deployment, row.Installation)] = true
		if _, _, err := c.store.QueueInstallationSecretsOperation(row.TargetID, row.ExecutorID,
			step, true, force); err != nil {
			return err
		}
	}
	queued, err := c.store.QueuedInstallationSecretsRequests()
	if err != nil {
		return err
	}
	for _, request := range queued {
		if handled[laneKey(request.TargetID, request.ExecutorID, request.Deployment, request.Installation)] {
			continue
		}
		if err := c.store.SupersedeQueuedInstallationSecrets(request.TargetID, request.ExecutorID,
			request.Deployment, request.Installation); err != nil {
			return err
		}
	}
	return nil
}

func laneKey(targetID, executorID, deployment, installation string) string {
	return targetID + "\x00" + executorID + "\x00" + deployment + "\x00" + installation
}
