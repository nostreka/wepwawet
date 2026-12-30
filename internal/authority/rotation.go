package authority

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

type leaderStatus struct {
	Self           bool      `json:"is_self"`
	ActiveTime     time.Time `json:"active_time"`
	ClusterAddress string    `json:"leader_cluster_address"`
}

func (c *Client) leader(ctx context.Context) (leaderStatus, error) {
	var status leaderStatus
	err := c.request(ctx, http.MethodGet, "sys/leader", nil, "", &status)
	return status, err
}

// RotateStaticRole returns the last rotation observed on the active node
// immediately before the single rotation request. A standby may still be
// serving a value from before a previous failed activation.
func (c *CertClient) RotateStaticRole(ctx context.Context, name string) (time.Time, error) {
	token, err := c.login(ctx)
	if err != nil {
		return time.Time{}, err
	}
	active, err := c.activeClient(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer active.HTTP.CloseIdleConnections()
	before, err := active.leader(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if !before.Self || before.ActiveTime.IsZero() {
		return time.Time{}, errors.New("authority: cannot confirm active OpenBao node")
	}
	var role struct {
		Data struct {
			LastRotated time.Time `json:"last_vault_rotation"`
		} `json:"data"`
	}
	if err := active.request(ctx, http.MethodGet, "database/static-roles/"+name, nil, token, &role); err != nil {
		return time.Time{}, err
	}
	if role.Data.LastRotated.IsZero() {
		return time.Time{}, errors.New("authority: static role has no rotation time")
	}
	after, err := active.leader(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if !after.Self || !after.ActiveTime.Equal(before.ActiveTime) {
		return time.Time{}, errors.New("authority: OpenBao leadership changed during rotation check")
	}
	if err := active.request(ctx, http.MethodPost, "database/rotate-role/"+name, nil, token, nil); err != nil {
		return time.Time{}, err
	}
	return role.Data.LastRotated, nil
}

// The cluster advertises a shared API hostname but a per-node cluster IP.
// Pin only the TCP destination. Keep the configured API port, TLS identity,
// and client certificate, and never follow a redirect with the target token.
func (c *CertClient) activeClient(ctx context.Context) (*Client, error) {
	api, err := url.Parse(c.Address)
	transport, ok := c.HTTP.Transport.(*http.Transport)
	if err != nil || api.Scheme != "https" || !ok {
		return nil, errors.New("authority: expected an HTTPS OpenBao endpoint")
	}
	client := &Client{Address: c.Address, HTTP: &http.Client{
		Timeout: c.HTTP.Timeout, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	addr, err := client.LeaderAPIHost(ctx, api.Port())
	if err != nil {
		return nil, err
	}
	pinned := transport.Clone()
	pinned.Proxy = nil
	pinned.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	client.HTTP.Transport = pinned
	return client, nil
}

// LeaderAPIHost returns the leader's IP with the API port, never the
// inter-node port or the shared API hostname advertised by standbys.
func (c *Client) LeaderAPIHost(ctx context.Context, port string) (string, error) {
	status, err := c.leader(ctx)
	if err != nil {
		return "", err
	}
	cluster, err := url.Parse(status.ClusterAddress)
	if err != nil || cluster.Scheme != "https" || cluster.User != nil || net.ParseIP(cluster.Hostname()) == nil {
		return "", errors.New("authority: missing or invalid OpenBao leader cluster address")
	}
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(cluster.Hostname(), port), nil
}
