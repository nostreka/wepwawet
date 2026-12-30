package analytics

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
)

const teamName = "Wepwawet"

type teamMember struct {
	UserID string `json:"userId"`
	Role   string `json:"role"`
}

type team struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	Members []teamMember `json:"members"`
}

// ensureTeam makes the provider's websites discoverable in normal Umami
// navigation for instance administrators, who already have access to their
// data. The client is rebuilt every reconciliation pass, so membership is
// checked once per pass and repaired after an interrupted attempt.
func (c *Client) ensureTeam(ctx context.Context, token string) error {
	if c.teamID != "" {
		return nil
	}
	if c.userID == "" {
		return errors.New("umami login returned no user identity")
	}
	users, err := list[struct {
		ID   string `json:"id"`
		Role string `json:"role"`
	}](ctx, c, token, "/api/admin/users")
	if err != nil {
		return err
	}
	admins := make(map[string]bool)
	for _, user := range users {
		if user.Role == "admin" {
			admins[user.ID] = true
		}
	}
	if !admins[c.userID] {
		return errors.New("umami provider must be an instance administrator")
	}
	shared, err := c.findTeam(ctx, token)
	if err != nil {
		return err
	}
	if shared.ID == "" {
		status, err := c.request(ctx, token, http.MethodPost, "/api/teams",
			map[string]string{"name": teamName}, nil)
		if err != nil {
			return err
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("umami create shared team: HTTP %d", status)
		}
		shared, err = c.findTeam(ctx, token)
		if err != nil {
			return err
		}
		if shared.ID == "" {
			return errors.New("umami created no shared team")
		}
	}
	for _, member := range shared.Members {
		if member.UserID == c.userID {
			delete(admins, member.UserID)
			continue
		}
		path := "/api/teams/" + shared.ID + "/users/" + member.UserID
		method := http.MethodPost
		var body any = map[string]string{"role": "team-manager"}
		if !admins[member.UserID] {
			// Losing instance-admin access must also remove managed team access.
			method, body = http.MethodDelete, nil
		} else if member.Role == "team-manager" {
			delete(admins, member.UserID)
			continue
		}
		if err := c.updateMember(ctx, token, method, path, body); err != nil {
			return err
		}
		delete(admins, member.UserID)
	}
	for userID := range admins {
		if err := c.updateMember(ctx, token, http.MethodPost, "/api/teams/"+shared.ID+"/users",
			map[string]string{"userId": userID, "role": "team-manager"}); err != nil {
			return err
		}
	}
	c.teamID = shared.ID
	return nil
}

func (c *Client) findTeam(ctx context.Context, token string) (team, error) {
	teams, err := list[team](ctx, c, token, "/api/teams")
	if err != nil {
		return team{}, err
	}
	var shared team
	for _, candidate := range teams {
		if candidate.Name != teamName {
			continue
		}
		if shared.ID != "" {
			return team{}, errors.New("umami has multiple shared teams named Wepwawet")
		}
		owned := false
		for _, member := range candidate.Members {
			owned = owned || member.UserID == c.userID && member.Role == "team-owner"
		}
		if !owned {
			return team{}, errors.New("umami shared team is not owned by the provider")
		}
		shared = candidate
	}
	return shared, nil
}

func (c *Client) updateMember(ctx context.Context, token, method, path string, body any) error {
	status, err := c.request(ctx, token, method, path, body, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("umami reconcile shared team member: HTTP %d", status)
	}
	return nil
}

func list[T any](ctx context.Context, c *Client, token, path string) ([]T, error) {
	const pageSize = 100
	var all []T
	for page := 1; ; page++ {
		var listed struct {
			Data  []T `json:"data"`
			Count int `json:"count"`
		}
		status, err := c.request(ctx, token, http.MethodGet,
			path+"?page="+strconv.Itoa(page)+"&pageSize="+strconv.Itoa(pageSize), nil, &listed)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("umami list %s: HTTP %d", path, status)
		}
		all = append(all, listed.Data...)
		if len(listed.Data) == 0 || page*pageSize >= listed.Count {
			return all, nil
		}
	}
}
