package cockpit

import (
	"errors"
	"github.com/nostreka/wepwawet/internal/store"
)

type readback struct {
	Subject, URL, Notice string
	Live, Observed       []fact
}

// Read the current projection, independently of the operation's completion.
// No payload, provider response or raw result is ever rendered.
func (s *Server) operationReadback(p *page, v store.OperationView) error {
	seen := map[string]bool{}
	for _, stage := range v.Stages {
		if stage.OperationID == "" {
			continue
		}
		ops, err := s.db.OperatorOperations(store.OperatorOperationFilter{ID: stage.OperationID, Limit: 1})
		if err != nil {
			return err
		}
		if len(ops) == 0 {
			continue
		}
		op := ops[0]
		if point, err := s.db.BackupPointByID(op.ID); err == nil {
			p.Points = append(p.Points, point)
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if op.Deployment == "" {
			continue
		}
		name := "unit/" + op.Unit
		if op.Installation != "" {
			name = "installation/" + op.Installation
		}
		if op.Unit == "" && op.Installation == "" {
			continue
		}
		key := op.Deployment + "/" + name
		if seen[key] {
			continue
		}
		seen[key] = true
		back := readback{Subject: key, URL: subjectURL("resource", op.Deployment, name, "")}
		repo, err := s.db.RepositoryByDeployment(op.Deployment)
		if errors.Is(err, store.ErrNotFound) {
			back.Notice = "The deployment is no longer attached. Historical execution remains recorded."
		} else if err != nil {
			return err
		} else {
			view, err := s.db.ScopedStatus(repo, store.ViewSubject{Kind: store.SubjectDeployment, Deployment: op.Deployment})
			if err != nil {
				return err
			}
			back.Notice = "This subject is no longer in the current declaration."
			for _, resource := range view.Resources {
				if resource.Identity == name {
					back.Notice = "Current facts may reflect later work. Compare these identities and observation times with the reviewed scope."
					back.Live, back.Observed = facts(resource.Live), facts(resource.Runtime)
					break
				}
			}
		}
		p.Readbacks = append(p.Readbacks, back)
	}
	p.Reading = "Execution and current health are separate. Missing or older observations do not confirm this operation's outcome."
	return nil
}
