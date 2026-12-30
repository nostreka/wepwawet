package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/nostreka/wepwawet/internal/apppackage"
)

type FleetRuntimeIngress struct {
	apppackage.Ingress
	ObservedAt  *string `json:"observed_at"`
	Observation string  `json:"observation"`
}

func (s *Store) RecordRuntimeIngress(targetID, executorID, deployment, name, kind string, ingress apppackage.Ingress) error {
	if ingress.Status == "" {
		ingress = apppackage.Ingress{Status: "unknown"}
	}
	if ingress.Status != "observed" && ingress.Status != "not-running" && ingress.Status != "unknown" {
		return errors.New("invalid runtime ingress status")
	}
	pids := map[int]bool{}
	for _, process := range ingress.Processes {
		if process.PID <= 0 || process.Version == "" {
			return errors.New("invalid runtime process")
		}
		pids[process.PID] = true
	}
	if ingress.Status == "observed" {
		if len(pids) == 0 || ingress.Listeners == nil {
			return errors.New("incomplete runtime ingress")
		}
		for _, listener := range ingress.Listeners {
			_, addressError := netip.ParseAddr(listener.Address)
			if !pids[listener.PID] || listener.Transport != "tcp" && listener.Transport != "udp" || addressError != nil || listener.Port <= 0 || listener.Port > 65535 {
				return errors.New("invalid runtime listener")
			}
		}
	} else {
		ingress.Listeners = nil
		if ingress.Status == "not-running" {
			if len(pids) != 0 {
				return errors.New("running processes in not-running observation")
			}
			ingress.Processes = []apppackage.Process{}
		}
	}
	stamp := now()
	encoded, err := json.Marshal(FleetRuntimeIngress{Ingress: ingress, ObservedAt: &stamp})
	if err != nil {
		return err
	}
	query := `UPDATE installations SET runtime_ingress = ? WHERE target_id = ? AND executor_id = ? AND name = ? AND configuration = '' AND user_configuration = '' AND deployment_id = (SELECT id FROM deployments WHERE name = ?)`
	if kind == "unit" {
		query = `UPDATE units SET runtime_ingress = ? WHERE target = ? AND executor_id = ? AND name = ? AND runtime = 'host-application' AND purged_at IS NULL AND deployment_id = (SELECT id FROM deployments WHERE name = ?)`
	} else if kind != "installation" {
		return errors.New("invalid runtime owner")
	}
	_, err = s.db.Exec(query, string(encoded), targetID, executorID, name, deployment)
	return err
}

func (s *Store) fleetRuntimeIngress(deployment, name, kind string, at time.Time) (FleetRuntimeIngress, error) {
	out := FleetRuntimeIngress{Ingress: apppackage.Ingress{Status: "unknown"}, Observation: "absent"}
	query := `SELECT runtime_ingress FROM installations WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?`
	if kind == "unit" {
		query = `SELECT runtime_ingress FROM units WHERE deployment_id = (SELECT id FROM deployments WHERE name = ?) AND name = ?`
	}
	var raw string
	if err := s.db.QueryRow(query, deployment, name).Scan(&raw); err != nil {
		return out, err
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return out, err
	}
	if out.ObservedAt != nil {
		out.Observation = observation(sql.NullString{String: *out.ObservedAt, Valid: true}, at)
	}
	return out, nil
}
