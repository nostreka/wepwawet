package activation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/identity"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/store"
)

// product follows the images and registry artifacts one product commit built.
func (r *changeReader) product(ctx context.Context, report *ChangeReport) error {
	request := report.Request
	product, err := r.Store.RepositoryByPath(instance.Current().Forge, request.Project)
	if err != nil {
		return fmt.Errorf("resolve product %q: %w", request.Project, err)
	}
	platform, err := r.Store.IsPlatformRepository(product.ID)
	if err != nil {
		return err
	}
	if platform || !product.May(store.CapabilityArtifacts) {
		return fmt.Errorf("%q is not a bound product", request.Project)
	}
	images, err := r.Store.ArtifactsBySource(product.ID, request.SourceCommit)
	if err != nil {
		return err
	}
	images = slices.DeleteFunc(images, func(image store.Artifact) bool {
		return request.Package != "" && image.PackagePath != request.Package
	})
	var publications []store.GenericArtifact
	if request.Package == "" {
		if publications, err = r.Store.PublicationsBySource(product.ID, request.SourceCommit); err != nil {
			return err
		}
	}
	if len(images) == 0 && len(publications) == 0 {
		// It may still be building, or publish nothing at all.
		report.Outcome, report.Reason = ChangeUnknown, "not_reported"
		return nil
	}
	states, err := r.Store.Status("")
	if err != nil {
		return err
	}
	for _, image := range images {
		destinations, err := r.image(ctx, product, image, states)
		if err != nil {
			return err
		}
		report.Destinations = append(report.Destinations, destinations...)
	}
	newest := map[string]store.GenericArtifact{}
	for _, publication := range publications {
		newest[publication.Family+"/"+publication.Variant] = publication
	}
	for _, state := range states {
		for _, unit := range state.Units {
			publication, found := newest[unit.HostFamily+"/"+unit.HostVariant]
			if unit.State != store.UnitActive || unit.Runtime != "host-application" || !found {
				continue
			}
			destination, err := r.hostApplication(state, unit, publication)
			if err != nil {
				return err
			}
			report.Destinations = append(report.Destinations, destination)
		}
		for _, installation := range state.Installations {
			if installation.State != store.InstallationActive {
				continue
			}
			delivery, err := r.Store.InstallationDelivery(state.Deployment, installation.Name)
			if err != nil {
				return err
			}
			i := delivery.Resolution.Installation
			if publication, found := newest[i.Family+"/"+i.Variant]; found {
				report.Destinations = append(report.Destinations, installedPublication(delivery, publication))
			}
		}
	}
	report.settle("no_active_workload")
	return nil
}

// image follows one reported digest to every unit that uses its package.
func (r *changeReader) image(ctx context.Context, product store.Repository, image store.Artifact,
	states []store.Status) ([]ChangeDestination, error) {
	promotion := ChangePromotion{PackagePath: image.PackagePath, Digest: image.Digest, State: image.PromotionState,
		Service: image.Service, Unit: image.Unit, ReleaseGroup: image.ReleaseGroup, PullRequest: image.PullRequestNumber.Int64,
		PullRequestURL: image.PullRequestURL("")}
	outcome, reason, detail, deployment, err := r.promotion(ctx, product, image, states, &promotion)
	if err != nil {
		return nil, err
	}
	// While its promotion is unfinished, the owning deployment is still to get
	// this digest, whoever else already runs it.
	unfinished := false
	switch image.PromotionState {
	case store.PromotionOpen, store.PromotionAutoMerge, store.PromotionMerged, store.PromotionIncomplete:
		unfinished = true
	case store.PromotionUnmatched:
		unfinished = reason == "promotion_pending"
	}
	owned := false
	// An empty service matches every service that uses the package.
	pins := func(images []ChangeImage, service string) (uses, runs bool) {
		for _, pin := range images {
			if pin.PackagePath == image.PackagePath && (service == "" || pin.Service == service) {
				uses, runs = true, runs || pin.Digest == image.Digest
			}
		}
		return uses, runs
	}
	var using, others, siblings []ChangeDestination
	for _, state := range states {
		repository, err := r.Store.RepositoryByDeployment(state.Deployment)
		if errors.Is(err, store.ErrNotFound) {
			continue // Detached: nothing is desired there.
		}
		if err != nil {
			return nil, err
		}
		read := func(revision, unit string) ([]ChangeImage, bool, error) {
			summary, err := r.Store.RevisionResult(repository.DeploymentID, revision)
			if errors.Is(err, store.ErrNotFound) {
				return nil, false, nil
			}
			return unitImages(summary, unit), err == nil, err
		}
		for _, unit := range state.Units {
			if unit.State != store.UnitActive || !state.DesiredSHA.Valid {
				continue
			}
			accepted, known, err := read(state.DesiredSHA.String, unit.Name)
			if err != nil {
				return nil, err
			}
			var live []ChangeImage
			liveKnown := true
			if unit.LiveSHA.Valid {
				if live, liveKnown, err = read(unit.LiveSHA.String, unit.Name); err != nil {
					return nil, err
				}
			}
			// The promotion is for one service. Another one with its own pin of
			// the same package in this unit says nothing about it.
			service, declared := "", accepted
			if !known {
				declared = live
			}
			outside := state.Deployment == deployment && promotion.Unit != "" && unit.Name != promotion.Unit
			if state.Deployment == deployment && promotion.Service != "" {
				if promoted, _ := pins(declared, promotion.Service); promoted {
					service = promotion.Service
				}
			}
			uses, wanted := pins(accepted, service)
			ran, runs := pins(live, service)
			if known && !uses && !ran {
				continue
			}
			if !known && state.Deployment != deployment {
				continue
			}
			d := ChangeDestination{Kind: "unit", Name: unit.Name, Affected: true, Promotion: &promotion,
				LiveImages: live, ExpectedImages: []ChangeImage{{Service: image.Service, PackagePath: image.PackagePath, Digest: image.Digest}}}
			d.Deployment = state.Deployment
			describeUnit(&d, state, unit)
			if outside {
				// Whatever it runs, the promotion was never for this unit.
				d.Affected = false
				d.set(ChangeNoRollout, "other_unit_promoted")
				siblings = append(siblings, d)
				continue
			}
			held := wanted
			if unit.Freeze != nil {
				frozen, _, err := read(unit.Freeze.Revision, unit.Name)
				if err != nil {
					return nil, err
				}
				_, held = pins(frozen, service)
			}
			switch {
			case runs && unit.CurrentHealth.Status == store.HealthHealthy:
				d.set(ChangeLive, "healthy")
			case !known:
				d.set(ChangeUnknown, "history_unreadable")
			case wanted && !held:
				d.set(ChangeBlocked, "frozen")
			case wanted && !liveKnown:
				d.set(ChangeUnknown, "live_revision_unreadable")
			case wanted:
				if err := r.pending(&d, unit, runs); err != nil {
					return nil, err
				}
			default:
				d.set(outcome, reason)
				d.Detail = detail
				if unfinished && service != "" {
					owned = true
					using = append(using, d)
				} else {
					others = append(others, d)
				}
				continue
			}
			owned = owned || state.Deployment == deployment
			using = append(using, d)
		}
	}
	if len(using) != 0 {
		// Another environment that pins a different build of the same package
		// was not what this image was for.
		for i := range others {
			others[i].Affected = false
			others[i].set(ChangeNoRollout, "other_version_pinned")
			others[i].Detail = ""
		}
	}
	if len(using)+len(others) == 0 || unfinished && !owned {
		if reason == "mapping_missing" {
			outcome = ChangeUnknown // It may never have been meant for a deployment.
		}
		others = append(others, ChangeDestination{Kind: "package", Deployment: deployment, Name: image.PackagePath,
			Affected: true, Outcome: outcome, Reason: reason, Detail: detail, Promotion: &promotion})
	}
	return append(append(using, others...), siblings...), nil
}

// promotion explains a digest that accepted desired state does not select.
func (r *changeReader) promotion(ctx context.Context, product store.Repository, image store.Artifact,
	states []store.Status, promotion *ChangePromotion) (outcome, reason, detail, deployment string, err error) {
	path := image.DeploymentRepositoryPath
	if path == "" {
		path = identity.DeploymentPath(product.ProjectPath)
	}
	index := slices.IndexFunc(states, func(state store.Status) bool { return state.ProjectPath == path })
	if index < 0 {
		return ChangeUnknown, "deployment_missing", "no deployment is attached at " + path, "", nil
	}
	state := states[index]
	deployment = state.Deployment
	name := strings.TrimPrefix(image.PackagePath, contract.RegistryHost()+"/"+product.ProjectPath+"/")
	mapped := false
	if state.DesiredSHA.Valid {
		reader := &changeReader{Service: r.Service, documents: map[string]changeDocument{}}
		if reader.repository, err = r.Store.RepositoryByDeployment(deployment); err != nil {
			return "", "", "", "", err
		}
		document, err := reader.document(ctx, state.DesiredSHA.String)
		if err != nil {
			return "", "", "", "", err
		}
		if document.valid != nil {
			var release contract.ArtifactPromotion
			release, mapped = document.valid.Spec.PromotionFor(product.ProjectPath, name)
			promotion.Policy = release.Policy
			if mapped {
				promotion.Service, promotion.Unit = release.Service, release.Unit
			}
		}
	}
	switch image.PromotionState {
	case store.PromotionUnmatched:
		if mapped {
			// The report is recorded first and reconciled afterwards; repeating
			// it is the documented repair when that second step failed.
			return ChangeWaiting, "promotion_pending", "repeat the artifact report if this lasts", deployment, nil
		}
		return ChangeBlocked, "mapping_missing", "pin its digest in " + path + " " + contract.DocumentName +
			" for the environment this build is for, or map " + name + " under x-wepwawet.releases; " +
			"an image set in one unit's compose_env needs its own package with unit and input", deployment, nil
	case store.PromotionIncomplete:
		return ChangeBlocked, "release_group_incomplete", "report every package of the release together", deployment, nil
	case store.PromotionOpen:
		return ChangeWaiting, "promotion_open", "", deployment, nil
	case store.PromotionAutoMerge:
		return ChangeWaiting, "promotion_checks", "", deployment, nil
	case store.PromotionMerged:
		return ChangeWaiting, "acceptance_pending", "", deployment, nil
	case store.PromotionDiscarded:
		return ChangeBlocked, "promotion_discarded", "", deployment, nil
	case store.PromotionSuperseded:
		return ChangeSuperseded, effectReplaced, "", deployment, nil
	}
	return ChangeUnknown, "promotion_unclear", "", deployment, nil
}

func (r *changeReader) hostApplication(state store.Status, unit store.Unit, publication store.GenericArtifact) (ChangeDestination, error) {
	d := ChangeDestination{Kind: "unit", Deployment: state.Deployment, Name: unit.Name, Affected: true}
	describeUnit(&d, state, unit)
	runs := unit.LiveSHA.Valid && unit.LiveHostVersion == publication.Version && unit.LiveHostDigest == publication.Digest
	if runs || unit.HostVersion == publication.Version && unit.HostDigest == publication.Digest {
		return d, r.pending(&d, unit, runs)
	}
	pinned, err := r.Store.ArtifactByName(unit.HostFamily, unit.HostVersion, unit.HostVariant)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return d, err
	}
	if err == nil && pinned.ID > publication.ID {
		d.set(ChangeSuperseded, "newer_publication")
	} else {
		d.set(ChangeBlocked, "not_pinned")
	}
	return d, nil
}

func installedPublication(delivery store.InstallationDelivery, publication store.GenericArtifact) ChangeDestination {
	i := delivery.Resolution.Installation
	d := ChangeDestination{Kind: "installation", Deployment: i.Deployment, Name: i.Name, Affected: true}
	describeInstallation(&d, delivery)
	d.Installation.ExpectedVersion = publication.Version
	installedNow := i.LiveVersion == publication.Version && i.LiveDigest == publication.Digest &&
		i.SelectedVersion == publication.Version && i.ObservedDigest == publication.Digest
	switch {
	case delivery.Resolution.Blocker != "" || delivery.Resolution.Artifact.ID == publication.ID:
		installed(&d, delivery)
	case installedNow && delivery.Observation == "current":
		d.set(ChangeLive, "installed")
	case delivery.Resolution.Artifact.ID > publication.ID:
		d.set(ChangeSuperseded, "newer_publication")
	default:
		// A coupled installation waits for its release to be accepted.
		d.set(ChangeWaiting, "release_pending")
	}
	return d
}
