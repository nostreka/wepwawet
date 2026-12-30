// Package analytics reconciles route websites through Umami's authenticated API.
package analytics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const maxResponse = 1 << 20

// Client is an authenticated self-hosted Umami API client.
type Client struct {
	baseURL  string
	username string
	password string
	userID   string
	teamID   string
	http     *http.Client
}

// NewClient returns a client for one Umami instance.
func NewClient(baseURL, username, password string, client *http.Client) *Client {
	if client == nil {
		client = http.DefaultClient
	}
	return &Client{
		baseURL:  strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		username: strings.TrimSpace(username), password: password, http: client,
	}
}

// ErrWebsiteAbsent reports that the provider holds no website with the
// requested identity.
var ErrWebsiteAbsent = errors.New("umami has no website with this identity")

// Website is the provider's record of one website identity.
type Website struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Domain string `json:"domain"`
	UserID string `json:"userId,omitempty"`
	TeamID string `json:"teamId,omitempty"`
}

// Lookup returns the existing website with this exact identity. Adoption reads
// the provider through it and never creates anything.
func (c *Client) Lookup(ctx context.Context, id string) (Website, error) {
	token, err := c.login(ctx)
	if err != nil {
		return Website{}, err
	}
	current, found, err := c.lookup(ctx, token, id)
	if err != nil {
		return Website{}, err
	}
	if !found {
		return Website{}, ErrWebsiteAbsent
	}
	return current, nil
}

// Ensure creates one website with Wepwawet's assigned UUID, or updates its
// descriptive name and canonical domain when either has drifted. Websites
// created by the provider belong to its shared team; adopted websites owned
// by another account keep their ownership.
func (c *Client) Ensure(ctx context.Context, id, name, domain string) error {
	token, err := c.login(ctx)
	if err != nil {
		return err
	}
	if err := c.ensureTeam(ctx, token); err != nil {
		return err
	}
	current, found, err := c.lookup(ctx, token, id)
	if err != nil {
		return err
	}
	if !found {
		created := Website{ID: id, Name: name, Domain: domain, TeamID: c.teamID}
		var recorded Website
		status, err := c.request(ctx, token, http.MethodPost, "/api/websites", created, &recorded)
		if err != nil {
			return err
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("umami create website: HTTP %d", status)
		}
		if recorded.ID != id || recorded.TeamID != c.teamID {
			return errors.New("umami created a different website identity or team")
		}
		return nil
	}
	if current.UserID == c.userID {
		var transferred Website
		status, err := c.request(ctx, token, http.MethodPost, "/api/websites/"+id+"/transfer",
			map[string]string{"teamId": c.teamID}, &transferred)
		if err != nil {
			return err
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("umami transfer website to shared team: HTTP %d", status)
		}
		if transferred.ID != id || transferred.TeamID != c.teamID {
			return errors.New("umami transferred a different website identity or team")
		}
	}
	if current.Name == name && current.Domain == domain {
		return nil
	}
	status, err := c.request(ctx, token, http.MethodPost, "/api/websites/"+id,
		Website{Name: name, Domain: domain}, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("umami update website: HTTP %d", status)
	}
	return nil
}

// Delete permanently deletes a website and all analytics history attached to it.
func (c *Client) Delete(ctx context.Context, id string) error {
	token, err := c.login(ctx)
	if err != nil {
		return err
	}
	_, found, err := c.lookup(ctx, token, id)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	status, err := c.request(ctx, token, http.MethodDelete, "/api/websites/"+id, nil, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound || status >= 200 && status < 300 {
		return nil
	}
	return fmt.Errorf("umami delete website: HTTP %d", status)
}

// lookup tolerates Umami 3.2 returning HTTP 200 with JSON null from the
// single-website endpoint by finding the exact identity in the administrator's
// list, which includes personal and shared-team websites.
func (c *Client) lookup(ctx context.Context, token, id string) (Website, bool, error) {
	var current Website
	status, err := c.request(ctx, token, http.MethodGet, "/api/websites/"+id, nil, &current)
	if err != nil {
		return Website{}, false, err
	}
	switch {
	case status == http.StatusNotFound:
		return Website{}, false, nil
	case status != http.StatusOK:
		return Website{}, false, fmt.Errorf("umami get website: HTTP %d", status)
	case current.ID == id:
		return current, true, nil
	case current.ID != "":
		return Website{}, false, errors.New("umami returned a different website identity")
	}

	websites, err := list[Website](ctx, c, token, "/api/admin/websites")
	if err != nil {
		return Website{}, false, err
	}
	for _, website := range websites {
		if website.ID == id {
			return website, true, nil
		}
	}
	return Website{}, false, nil
}

func (c *Client) login(ctx context.Context) (string, error) {
	if c.baseURL == "" || c.username == "" || c.password == "" {
		return "", errors.New("umami client configuration is incomplete")
	}
	var response struct {
		Token string `json:"token"`
		User  struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	status, err := c.request(ctx, "", http.MethodPost, "/api/auth/login", map[string]string{
		"username": c.username, "password": c.password,
	}, &response)
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("umami login: HTTP %d", status)
	}
	if response.Token == "" {
		return "", errors.New("umami login returned no token")
	}
	c.userID = response.User.ID
	return response.Token, nil
}

func (c *Client) request(ctx context.Context, token, method, path string, body, out any) (int, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if out == nil || response.StatusCode < 200 || response.StatusCode >= 300 {
		_, err = io.Copy(io.Discard, io.LimitReader(response.Body, maxResponse))
		return response.StatusCode, err
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxResponse)).Decode(out); err != nil {
		return response.StatusCode, fmt.Errorf("decode Umami response: %w", err)
	}
	return response.StatusCode, nil
}
