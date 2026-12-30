package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/nostreka/wepwawet/internal/contract"
)

// PublicationState is one live publication: logical endpoint, protocol,
// published port and the addresses the target bound. It carries no credential,
// other target's address or firewall detail.
type PublicationState struct {
	Endpoint  string   `json:"endpoint"`
	Protocol  string   `json:"protocol"`
	Port      int      `json:"port"`
	Addresses []string `json:"addresses"`
}

// ListenerOwner is the unit that currently holds one target+protocol+port
// identity.
type ListenerOwner struct {
	Target     string
	Protocol   string
	Port       int
	Deployment string
	Unit       string
}

func claimUnitListeners(tx *sql.Tx, deployment, unit, target string, listeners []contract.Listener) error {
	for _, listener := range listeners {
		if reason, reserved := contract.ReservedListener(listener.Protocol, listener.Port); reserved {
			return fmt.Errorf("listener %s/%d is reserved (%s)", listener.Protocol, listener.Port, reason)
		}
		var ownerDep, ownerUnit string
		err := tx.QueryRow(`SELECT deployment, unit FROM target_listeners
			WHERE target_id = ? AND protocol = ? AND port = ?`,
			target, listener.Protocol, listener.Port).Scan(&ownerDep, &ownerUnit)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := tx.Exec(`INSERT INTO target_listeners (target_id, protocol, port, deployment, unit)
				VALUES (?, ?, ?, ?, ?)`, target, listener.Protocol, listener.Port, deployment, unit); err != nil {
				return err
			}
		case err != nil:
			return err
		case ownerDep != deployment || ownerUnit != unit:
			return fmt.Errorf("listener %s/%d on %s is held by %s/%s: %w",
				listener.Protocol, listener.Port, target, ownerDep, ownerUnit, ErrListenerHeld)
		}
	}
	return nil
}

// ClaimListeners records this unit's desired listeners, refusing any identity
// another unit already holds. Repeating the same ownership is a no-op. Dropped
// listeners stay held until ReconcileListeners or ReleaseUnitListeners.
func (s *Store) ClaimListeners(target, deployment, unit string, listeners []contract.Listener) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := claimUnitListeners(tx, deployment, unit, target, listeners); err != nil {
		return err
	}
	return tx.Commit()
}

// ReconcileListeners claims the unit's current listeners and releases any
// earlier identity this unit held that the new set no longer names. Another
// unit's claims are never touched.
func (s *Store) ReconcileListeners(target, deployment, unit string, listeners []contract.Listener) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := claimUnitListeners(tx, deployment, unit, target, listeners); err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, listener := range listeners {
		keep[listener.Protocol+"/"+fmt.Sprint(listener.Port)] = true
	}
	rows, err := tx.Query(`SELECT protocol, port FROM target_listeners
		WHERE target_id = ? AND deployment = ? AND unit = ?`, target, deployment, unit)
	if err != nil {
		return err
	}
	var drop []ListenerOwner
	for rows.Next() {
		var protocol string
		var port int
		if err := rows.Scan(&protocol, &port); err != nil {
			rows.Close()
			return err
		}
		if !keep[protocol+"/"+fmt.Sprint(port)] {
			drop = append(drop, ListenerOwner{Target: target, Protocol: protocol, Port: port})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, listener := range drop {
		if _, err := tx.Exec(`DELETE FROM target_listeners
			WHERE target_id = ? AND protocol = ? AND port = ? AND deployment = ? AND unit = ?`,
			listener.Target, listener.Protocol, listener.Port, deployment, unit); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ReleaseUnitListeners drops every listener this unit holds on the target.
func (s *Store) ReleaseUnitListeners(target, deployment, unit string) error {
	_, err := s.db.Exec(`DELETE FROM target_listeners
		WHERE target_id = ? AND deployment = ? AND unit = ?`, target, deployment, unit)
	return err
}

// HasListener reports whether this unit currently holds the identity.
func (s *Store) HasListener(target, protocol string, port int, deployment, unit string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM target_listeners
		WHERE target_id = ? AND protocol = ? AND port = ? AND deployment = ? AND unit = ?`,
		target, protocol, port, deployment, unit).Scan(&n)
	return n > 0, err
}

// ReplaceUnitPublications records the value-free live publications of one unit.
func (s *Store) ReplaceUnitPublications(deployment, unit string, publications []PublicationState) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM unit_publications WHERE deployment = ? AND unit = ?`,
		deployment, unit); err != nil {
		return err
	}
	for _, publication := range publications {
		encoded, err := json.Marshal(publication.Addresses)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO unit_publications
			(deployment, unit, endpoint, protocol, port, addresses) VALUES (?, ?, ?, ?, ?, ?)`,
			deployment, unit, publication.Endpoint, publication.Protocol, publication.Port, string(encoded)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ClearUnitPublications drops live publication state after retirement.
func (s *Store) ClearUnitPublications(deployment, unit string) error {
	_, err := s.db.Exec(`DELETE FROM unit_publications WHERE deployment = ? AND unit = ?`,
		deployment, unit)
	return err
}

func unitPublications(db *sql.DB, deployment, unit string) ([]PublicationState, error) {
	rows, err := db.Query(`SELECT endpoint, protocol, port, addresses FROM unit_publications
		WHERE deployment = ? AND unit = ? ORDER BY endpoint`, deployment, unit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PublicationState
	for rows.Next() {
		var publication PublicationState
		var raw string
		if err := rows.Scan(&publication.Endpoint, &publication.Protocol, &publication.Port, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &publication.Addresses); err != nil {
			return nil, err
		}
		out = append(out, publication)
	}
	return out, rows.Err()
}

func deploymentName(tx *sql.Tx, deploymentID int64) (string, error) {
	var name string
	err := tx.QueryRow(`SELECT name FROM deployments WHERE id = ?`, deploymentID).Scan(&name)
	return name, err
}
