package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// IAMProject is the provider project derived for one consumer deployment.
type IAMProject struct {
	ConsumerDeployment string
	ProjectID          string
	OrganizationID     string
}

// IAMApplication is the provider application for one consumer unit and alias.
type IAMApplication struct {
	ConsumerDeployment string
	ConsumerUnit       string
	Alias              string
	ProjectID          string
	ApplicationID      string
	ClientID           string
}

// RecordIAMProject upserts the project identity the adapter created.
func (s *Store) RecordIAMProject(project IAMProject) error {
	if project.ConsumerDeployment == "" || project.ProjectID == "" {
		return fmt.Errorf("iam project needs a consumer and a project id")
	}
	_, err := s.db.Exec(`INSERT INTO iam_projects
        (consumer_deployment, project_id, organization_id, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (consumer_deployment) DO UPDATE SET
            project_id = excluded.project_id,
            organization_id = excluded.organization_id,
            updated_at = excluded.updated_at`,
		project.ConsumerDeployment, project.ProjectID, project.OrganizationID, now(), now())
	return err
}

// IAMProjectOf returns the catalogued project for a consumer deployment.
func (s *Store) IAMProjectOf(consumer string) (IAMProject, error) {
	var project IAMProject
	err := s.db.QueryRow(`SELECT consumer_deployment, project_id, organization_id
        FROM iam_projects WHERE consumer_deployment = ?`, consumer).
		Scan(&project.ConsumerDeployment, &project.ProjectID, &project.OrganizationID)
	if errors.Is(err, sql.ErrNoRows) {
		return IAMProject{}, ErrNotFound
	}
	return project, err
}

// RecordIAMApplication upserts the application identity for one unit alias.
func (s *Store) RecordIAMApplication(app IAMApplication) error {
	if app.ConsumerDeployment == "" || app.ConsumerUnit == "" || app.Alias == "" || app.ClientID == "" {
		return fmt.Errorf("iam application needs consumer, unit, alias and client id")
	}
	_, err := s.db.Exec(`INSERT INTO iam_applications
        (consumer_deployment, consumer_unit, alias, project_id, application_id, client_id, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (consumer_deployment, consumer_unit, alias) DO UPDATE SET
            project_id = excluded.project_id,
            application_id = excluded.application_id,
            client_id = excluded.client_id,
            updated_at = excluded.updated_at`,
		app.ConsumerDeployment, app.ConsumerUnit, app.Alias, app.ProjectID,
		app.ApplicationID, app.ClientID, now(), now())
	return err
}

// IAMApplicationOf returns the catalogued application for one unit alias.
func (s *Store) IAMApplicationOf(consumer, unit, alias string) (IAMApplication, error) {
	var app IAMApplication
	err := s.db.QueryRow(`SELECT consumer_deployment, consumer_unit, alias, project_id, application_id, client_id
        FROM iam_applications WHERE consumer_deployment = ? AND consumer_unit = ? AND alias = ?`,
		consumer, unit, alias).
		Scan(&app.ConsumerDeployment, &app.ConsumerUnit, &app.Alias, &app.ProjectID, &app.ApplicationID, &app.ClientID)
	if errors.Is(err, sql.ErrNoRows) {
		return IAMApplication{}, ErrNotFound
	}
	return app, err
}

// DeleteIAMApplicationsOf removes every application of a consumer deployment.
func (s *Store) DeleteIAMApplicationsOf(consumer string) error {
	_, err := s.db.Exec(`DELETE FROM iam_applications WHERE consumer_deployment = ?`, consumer)
	return err
}

// DeleteIAMProject removes the project row after the last application is gone.
func (s *Store) DeleteIAMProject(consumer string) error {
	_, err := s.db.Exec(`DELETE FROM iam_projects WHERE consumer_deployment = ?`, consumer)
	return err
}

// PATCatalog is the store's implementation of iam.Catalog for one machine user
// owned by a deployment unit alias (the Login PAT).
type PATCatalog struct {
	Store      *Store
	Deployment string
	Unit       string
	Alias      string
}

func (c PATCatalog) JournalPAT(userID, generation string) error {
	_, err := c.Store.db.Exec(`INSERT INTO iam_pat_generations
        (deployment, unit, alias, generation, user_id, token_id, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, '', ?, ?)
        ON CONFLICT (deployment, unit, alias, generation) DO UPDATE SET
            user_id = excluded.user_id,
            updated_at = excluded.updated_at`,
		c.Deployment, c.Unit, c.Alias, generation, userID, now(), now())
	return err
}

func (c PATCatalog) RecordPAT(userID, generation, tokenID string) error {
	if err := c.JournalPAT(userID, generation); err != nil {
		return err
	}
	_, err := c.Store.db.Exec(`UPDATE iam_pat_generations SET token_id = ?, updated_at = ?
        WHERE deployment = ? AND unit = ? AND alias = ? AND generation = ?`,
		tokenID, now(), c.Deployment, c.Unit, c.Alias, generation)
	return err
}

func (c PATCatalog) Attributed(userID string) (map[string]string, error) {
	rows, err := c.Store.db.Query(`SELECT generation, token_id FROM iam_pat_generations
        WHERE user_id = ? AND token_id != ''`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var generation, tokenID string
		if err := rows.Scan(&generation, &tokenID); err != nil {
			return nil, err
		}
		out[generation] = tokenID
	}
	return out, rows.Err()
}
