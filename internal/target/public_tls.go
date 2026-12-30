package target

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/operationfailure"
)

const publicTLSBudget = 2 * time.Minute

// ResultResponse is either a terminal acknowledgement or a public-route
// instruction returned only after central ownership and DNS finalization.
type ResultResponse struct {
	OperationID string                `json:"operation_id"`
	StepID      string                `json:"step_id"`
	Status      string                `json:"status"`
	PublicTLS   *PublicTLSInstruction `json:"public_tls,omitempty"`
}

type PublicTLSInstruction struct {
	Hosts []string `json:"hosts"`
	IPv4  string   `json:"ipv4"`
	IPv6  string   `json:"ipv6"`
}

// PublicTLSReceipt lives in the original activation receipt. An empty outcome
// leaves only TLS observation retryable: the original work is already done.
type PublicTLSReceipt struct {
	Deadline        time.Time `json:"deadline"`
	ReloadAttempted bool      `json:"reload_attempted"`
	Outcome         string    `json:"outcome,omitempty"`
}

// PublicRouteHosts includes canonical names and aliases, never publications
// or private routes. Both peers derive this set from the queued bundle.
func PublicRouteHosts(bundle Bundle) []string {
	var hosts []string
	for _, route := range bundle.Routes {
		if route.Exposure == contract.ExposurePublic {
			hosts = append(hosts, route.Hosts()...)
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// publicTLSName is the concrete name observed for one declared host. DNS and SNI
// cannot carry a wildcard, so any label beneath it proves the wildcard record and
// certificate. The label is fixed because resolvers see it: it must not be one an
// application hands out.
func publicTLSName(host string) string {
	if contract.IsWildcard(host) {
		return "wepwawet-probe" + strings.TrimPrefix(host, "*")
	}
	return host
}

// reportCompletedStep resumes recovery outside the execution block, so a
// shutdown or lost ACK cannot repeat Compose or an owner application restart.
func reportCompletedStep(ctx context.Context, cfg Config, journal *Journal, clientReporter func(string, string) (ResultResponse, error), delivered step, status, result string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return status, result, err
	}
	var receipt *PublicTLSReceipt
	if delivered.Type == OpActivate || delivered.Type == OpHostRouteActivate {
		var reported ActivationResult
		if err := json.Unmarshal([]byte(result), &reported); err != nil {
			return status, result, err
		}
		receipt = reported.PublicTLS
	}
	// Once terminal, the exact receipt is only ever replayed. An unfinished
	// receipt keeps its original deadline even if central was unavailable.
	if receipt != nil && receipt.Outcome == "" && !time.Now().Before(receipt.Deadline) {
		var err error
		status, result, err = finishPublicTLS(journal, delivered, result, receipt, context.DeadlineExceeded)
		if err != nil {
			return status, result, err
		}
	}
	send := func() (ResultResponse, error) {
		// Enrichment can cross the existing envelope limit. Freeze a failed
		// local receipt before transport compacts it, otherwise a pending
		// deadline could later change an already acknowledged compact result.
		if receipt != nil && receipt.Outcome != statusFailed {
			body, err := resultBody(delivered.OperationID, delivered.StepID, status, result)
			if err != nil {
				return ResultResponse{}, err
			}
			if len(body) > ResultRequestLimit {
				status, result, err = finishPublicTLS(journal, delivered, result, receipt, errors.New("public TLS receipt exceeds the machine API limit"))
				if err != nil {
					return ResultResponse{}, err
				}
			}
		}
		return clientReporter(status, result)
	}
	response, err := send()
	if err != nil {
		return status, result, err
	}
	if response.PublicTLS == nil {
		if receipt != nil && receipt.Outcome == "" {
			return status, result, errors.New("unfinished public TLS receipt was acknowledged")
		}
		return status, result, nil
	}
	if status != statusSucceeded || (delivered.Type != OpActivate && delivered.Type != OpHostRouteActivate) ||
		(receipt != nil && receipt.Outcome != "") {
		return status, result, errors.New("unexpected public TLS instruction")
	}
	var bundle Bundle
	if err := json.Unmarshal([]byte(delivered.Payload), &bundle); err != nil {
		return status, result, err
	}
	if !slices.Equal(response.PublicTLS.Hosts, PublicRouteHosts(bundle)) || len(response.PublicTLS.Hosts) == 0 ||
		net.ParseIP(response.PublicTLS.IPv4).To4() == nil || net.ParseIP(response.PublicTLS.IPv6) == nil ||
		net.ParseIP(response.PublicTLS.IPv6).To4() != nil {
		return status, result, errors.New("public TLS instruction does not match the activation")
	}
	if receipt == nil {
		receipt = &PublicTLSReceipt{Deadline: time.Now().UTC().Add(publicTLSBudget)}
		result, err = savePublicTLS(journal, delivered, status, result, receipt, nil)
		if err != nil {
			return status, result, err
		}
	}
	status, result, err = recoverPublicTLS(ctx, cfg.Publisher, journal, delivered, result, receipt, *response.PublicTLS, publicTLSChecks{
		lookup: net.DefaultResolver.LookupIP,
		probe: func(ctx context.Context, host, address string) error {
			return dialPublicTLS(ctx, host, address, nil)
		},
	})
	if err != nil {
		return status, result, err
	}
	response, err = send()
	if err == nil && response.PublicTLS != nil {
		err = errors.New("terminal public TLS receipt was not acknowledged")
	}
	return status, result, err
}

type publicTLSChecks struct {
	lookup func(context.Context, string, string) ([]net.IP, error)
	probe  func(context.Context, string, string) error
}

func recoverPublicTLS(ctx context.Context, pub Publisher, journal *Journal, delivered step, result string, receipt *PublicTLSReceipt, instruction PublicTLSInstruction, checks publicTLSChecks) (string, string, error) {
	recoveryCtx, cancel := context.WithDeadline(ctx, receipt.Deadline)
	defer cancel()
	for recoveryCtx.Err() == nil {
		// DNS identity is central's public ingress, not a possibly private
		// PublicBind behind forwarding. Every advertised family must agree.
		if publicDNSReady(recoveryCtx, instruction, checks.lookup) {
			ready := localPublicTLSReady(recoveryCtx, instruction.Hosts, pub.PublicBind, checks.probe)
			if recoveryCtx.Err() != nil {
				break
			}
			if ready {
				return finishPublicTLS(journal, delivered, result, receipt, nil)
			}
			if !receipt.ReloadAttempted {
				// Intent is durable before action. A crash in between can lose
				// this reload, but never repeats it or resets the time budget.
				receipt.ReloadAttempted = true
				var err error
				result, err = savePublicTLS(journal, delivered, statusSucceeded, result, receipt, nil)
				if err != nil {
					return statusSucceeded, result, err
				}
				if pub.ReloadPublicTLS == nil {
					return finishPublicTLS(journal, delivered, result, receipt, errors.New("public TLS reload is not configured"))
				}
				// Caddy's forced graceful reload cancels issuance backoff. An
				// error is observed within the same budget, never retried.
				_ = pub.ReloadPublicTLS(recoveryCtx)
			}
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-recoveryCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if ctx.Err() != nil {
		return statusSucceeded, result, ctx.Err()
	}
	return finishPublicTLS(journal, delivered, result, receipt, context.DeadlineExceeded)
}

func publicDNSReady(ctx context.Context, instruction PublicTLSInstruction, lookup func(context.Context, string, string) ([]net.IP, error)) bool {
	for _, host := range instruction.Hosts {
		for _, family := range []struct{ network, address string }{{"ip4", instruction.IPv4}, {"ip6", instruction.IPv6}} {
			probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			answers, err := lookup(probeCtx, family.network, publicTLSName(host))
			cancel()
			if err != nil || len(answers) == 0 {
				return false
			}
			for _, answer := range answers {
				if !answer.Equal(net.ParseIP(family.address)) {
					return false
				}
			}
		}
	}
	return true
}

func localPublicTLSReady(ctx context.Context, hosts, binds []string, probe func(context.Context, string, string) error) bool {
	if len(binds) == 0 {
		return false
	}
	for _, host := range hosts {
		for _, bind := range binds {
			probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := probe(probeCtx, publicTLSName(host), net.JoinHostPort(bind, "443"))
			cancel()
			if err != nil {
				return false
			}
		}
	}
	return true
}

func dialPublicTLS(ctx context.Context, host, address string, roots *x509.CertPool) error {
	dialer := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{
		ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12,
	}}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	// The handshake proves readiness; a peer's close-notify behavior does not.
	connection.Close()
	return nil
}

func finishPublicTLS(journal *Journal, delivered step, result string, receipt *PublicTLSReceipt, failure error) (string, string, error) {
	status := statusSucceeded
	receipt.Outcome = statusSucceeded
	if failure != nil {
		status, receipt.Outcome = statusFailed, statusFailed
	}
	updated, err := savePublicTLS(journal, delivered, status, result, receipt, failure)
	return status, updated, err
}

func savePublicTLS(journal *Journal, delivered step, status, result string, receipt *PublicTLSReceipt, failure error) (string, error) {
	// ActivationResult only describes central's fields. Preserve everything
	// else (containers, graph, routes, grants, withdrawals, database origins).
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(result), &fields); err != nil {
		return result, err
	}
	if fields == nil {
		return result, fmt.Errorf("activation receipt is not an object")
	}
	fields["public_tls"], _ = json.Marshal(receipt)
	if failure != nil {
		diagnosis := operationfailure.FromError("public-tls-recovery", failure)
		fields["error"], _ = json.Marshal(diagnosis.Error)
		fields["error_stage"], _ = json.Marshal(diagnosis.Stage)
		fields["error_reason"], _ = json.Marshal(diagnosis.Reason)
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return result, err
	}
	updated := string(body)
	if err := journal.Finish(delivered.OperationID, delivered.StepID, status, updated); err != nil {
		return result, err
	}
	return updated, nil
}
