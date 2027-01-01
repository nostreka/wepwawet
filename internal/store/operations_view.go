package store

import (
	"slices"
	"time"

	"github.com/nostreka/wepwawet/internal/infra"
)

// OperationsView is the value-free catalog of infrastructure operations and the
// last known run of each, served to a granted reader. It authorizes no run.
type OperationsView struct {
	View       string `json:"view"`
	ObservedAt string `json:"observed_at"`
	// CatalogAt is when the controller last reported the catalog.
	CatalogAt  string             `json:"catalog_at"`
	Revision   string             `json:"revision"`
	Operations []infra.Operation  `json:"operations"`
	Procedures []infra.Operation  `json:"procedures"`
	LatestRuns []OperationLastRun `json:"latest_runs"`
}

// OperationLastRun is the newest run with one Name or Playbook and Mode. A
// playbook can belong to several operations, and the run does not say which.
type OperationLastRun struct {
	Name        string `json:"name,omitempty"`
	Playbook    string `json:"playbook,omitempty"`
	Mode        string `json:"mode"`
	Origin      string `json:"origin"`
	RequestedBy string `json:"requested_by,omitempty"` // the deployment behind origin "service"
	Revision    string `json:"revision,omitempty"`
	Started     string `json:"started"`
	Finished    string `json:"finished,omitempty"` // absent while it waits or runs
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	// Hosts are the machines the run is known to have covered. Without them the
	// run named no exact machines.
	Hosts   []string `json:"hosts"`
	Changed *int     `json:"changed,omitempty"`
	Added   *int     `json:"added,omitempty"`
	Removed *int     `json:"removed,omitempty"`
}

// OperationsView returns ErrNotFound until the controller reports a catalog.
func (s *Store) OperationsView() (OperationsView, error) {
	catalog, err := s.InfraCatalog()
	if err != nil {
		return OperationsView{}, err
	}
	view := OperationsView{View: "operations", ObservedAt: time.Now().UTC().Format(time.RFC3339), CatalogAt: catalog.ObservedAt,
		Revision: catalog.Revision, Operations: catalog.Operations, Procedures: slices.Concat([]infra.Operation{}, catalog.Procedures),
		LatestRuns: []OperationLastRun{}}
	runs, err := s.latestInfraRuns()
	if err != nil {
		return OperationsView{}, err
	}
	for _, run := range runs {
		hosts := slices.Concat([]string{}, run.Hosts)
		for name, value := range run.Parameters {
			if infra.HostParameter(name) && !slices.Contains(hosts, value) {
				hosts = append(hosts, value)
			}
		}
		slices.Sort(hosts)
		view.LatestRuns = append(view.LatestRuns, OperationLastRun{Name: run.Name, Playbook: run.Playbook, Mode: run.Mode, Origin: run.Origin, RequestedBy: run.RequestedBy,
			Revision: run.Revision, Started: run.Started, Finished: run.Finished, Status: run.Status, Reason: run.Reason, Hosts: hosts,
			Changed: run.Changed, Added: run.Added, Removed: run.Removed})
	}
	return view, nil
}
