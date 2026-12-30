// Package availability keeps Wepwawet-owned external monitoring fragments and
// probe lists equal to the black-box probes implied by live routes and
// publications. Route activation never calls this package: failed external
// monitoring remains a durable problem and the periodic worker retries it.
package availability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/target"
)

const backendOwner = "backend/availability"

// maxDetail bounds one recorded problem. Details name owners and actions only;
// no probe payload, provider location or credential ever reaches the store.
const maxDetail = 300

// Provider reconciles Wepwawet's derived black-box probes with one external
// monitoring backend and records durable availability facts in the store.
type Provider interface {
	reconcile(ctx context.Context, database *store.Store, desired map[string]monitor, owners []string) error
	backendOwner() string
}

// probe is the provider-neutral black-box check implied by one live route host
// or TCP publication.
type probe struct {
	url       string
	tcp       bool
	responses []int
}

func equalProbe(first, second probe) bool {
	return first.url == second.url && first.tcp == second.tcp &&
		slices.Equal(first.responses, second.responses)
}

// monitor is one derived black-box check: the durable fact identity of the
// route or publication it belongs to, and the exact probe it implies.
type monitor struct {
	owner      string
	deployment string
	unit       string
	target     string
	host       string
	probe      probe
}

// Reconcile derives probes from every live activation payload, including
// payloads created before monitoring existed, overlays accepted monitor settings
// on matching live routes, and converges every configured availability provider.
func Reconcile(ctx context.Context, database *store.Store, providers ...Provider) error {
	active := make([]Provider, 0, len(providers))
	for _, provider := range providers {
		if provider != nil {
			active = append(active, provider)
		}
	}
	if len(active) == 0 {
		return nil
	}
	desired, err := desiredMonitors(database)
	if err != nil {
		var problems []error
		for _, provider := range active {
			problems = append(problems, backendProblem(database, provider.backendOwner(), "derive availability probes", err))
		}
		return errors.Join(problems...)
	}
	owners := sortedOwners(desired)
	var problems []error
	for _, provider := range active {
		if err := provider.reconcile(ctx, database, desired, owners); err != nil {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

func desiredMonitors(database *store.Store) (map[string]monitor, error) {
	payloads, err := database.ActiveActivationPayloads()
	if err != nil {
		return nil, err
	}
	accepted, err := database.AcceptedAvailabilityRoutes()
	if err != nil {
		return nil, err
	}
	desired := map[string]monitor{}
	add := func(candidate monitor) error {
		if existing, found := desired[candidate.owner]; found &&
			!equalProbe(existing.probe, candidate.probe) {
			return fmt.Errorf("active %s has conflicting availability probes", candidate.owner)
		}
		desired[candidate.owner] = candidate
		return nil
	}
	for _, payload := range payloads {
		var bundle target.Bundle
		if err := json.Unmarshal([]byte(payload), &bundle); err != nil {
			return nil, fmt.Errorf("decode live activation payload: %w", err)
		}
		// A host has one probe even when several path bindings serve it.
		// Any surviving binding lets the accepted host monitor govern all
		// live siblings, including ones removed from the accepted revision.
		hostMonitors := map[string]*contract.Monitor{}
		for _, route := range bundle.Routes {
			for _, binding := range accepted[bundle.Deployment] {
				if binding.Unit != bundle.Unit || binding.Endpoint != route.Service+"."+route.Endpoint ||
					binding.Route.Host != route.Host || binding.Route.Path != route.Path {
					continue
				}
				for _, host := range route.Hosts() {
					if slices.Contains(binding.Route.Hosts(), host) {
						hostMonitors[host] = binding.Route.Monitor
					}
				}
			}
		}
		for _, route := range bundle.Routes {
			for _, host := range route.Hosts() {
				if contract.IsWildcard(host) {
					continue
				}
				effective := route
				if mon, matched := hostMonitors[host]; matched {
					effective.Monitor = mon
				}
				owner := "route/" + host
				address := (&url.URL{Scheme: "https", Host: host, Path: effective.MonitorPath()}).String()
				if err := add(monitor{
					owner: owner, deployment: bundle.Deployment,
					unit: bundle.Unit, target: bundle.Target, host: host,
					probe: probe{url: address, responses: effective.MonitorResponses()},
				}); err != nil {
					return nil, err
				}
			}
		}
		// A tcp publication is a raw listener on the published port, so its
		// probe is a connect. UDP has no meaningful black-box connect check.
		for _, publication := range bundle.Publications {
			if publication.Protocol != contract.ProtocolTCP {
				continue
			}
			owner := fmt.Sprintf("publication/%s:%d", publication.Host, publication.Port)
			if err := add(monitor{
				owner: owner, deployment: bundle.Deployment,
				unit: bundle.Unit, target: bundle.Target, host: publication.Host,
				probe: probe{url: fmt.Sprintf("tcp://%s:%d", publication.Host, publication.Port), tcp: true},
			}); err != nil {
				return nil, err
			}
		}
	}
	return desired, nil
}

func backendProblem(database *store.Store, owner, action string, err error) error {
	detail := bounded(action + ": " + err.Error())
	recordErr := database.RecordAvailabilityFact(store.AvailabilityFact{
		Owner: owner, Status: store.StatusFailed, Detail: detail,
	})
	return errors.Join(errors.New(detail), recordErr)
}

// fact projects one desired probe, its provider key and its outcome onto the
// durable operator view.
func fact(owner string, wanted monitor, backendID, status, detail string) store.AvailabilityFact {
	return store.AvailabilityFact{Owner: owner, Deployment: wanted.deployment,
		Unit: wanted.unit, Host: wanted.host, BackendID: backendID, Desired: true,
		Status: status, Detail: detail}
}

func bounded(detail string) string {
	detail = strings.Join(strings.Fields(detail), " ")
	if len(detail) > maxDetail {
		detail = detail[:maxDetail]
	}
	return detail
}

func sortedOwners(values map[string]monitor) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func nonNil(values []error) []error {
	out := values[:0]
	for _, err := range values {
		if err != nil {
			out = append(out, err)
		}
	}
	return out
}
