package target

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/instance"
	"github.com/nostreka/wepwawet/internal/operationfailure"
	"github.com/nostreka/wepwawet/internal/providerfacts"
)

// ResultRequestLimit is the complete terminal-result envelope accepted by the
// machine API. The target checks the encoded request before transport so an
// already journaled oversized result can still be acknowledged compactly.
const ResultRequestLimit = 1 << 16

const (
	maxResultRetryAfter = 6 * time.Minute
	// Results can wait for central's five-minute finalization budget. Keep
	// this request's transport longer than that work, without changing poll,
	// heartbeat or issuer timeouts on the shared machine client.
	resultReportTimeout      = 6 * time.Minute
	targetHeartbeatInterval  = 30 * time.Second
	imageMaintenanceInterval = 6 * time.Hour
	// Stopped grant proxies carry no traffic, so they are looked for often;
	// the check itself only inspects containers.
	serviceGrantRecoveryInterval = time.Minute
	// Central redelivers a running read-back on every poll that finds no other
	// work. This paces those polls and bounds how long new work waits for one.
	readbackPollInterval = 10 * time.Second
)

// Config is the outbound daemon configuration.
type Config struct {
	API        string
	ServerName string
	StateDir   string
	// BrokerSocket is the fixed AF_UNIX path of the root Kopia backup broker.
	// It is configuration-owned: no operation payload may name a socket.
	BrokerSocket string
	// FoundationSources are the platform sources this target's root broker is
	// configured to capture. The daemon reports them as host facts so the
	// control plane can plan their captures; it never chooses them itself.
	FoundationSources []string
	// BulkRoot is the Ansible-mapped bulk storage root. It is
	// configuration-owned like BrokerSocket: no bundle or payload may name it.
	BulkRoot string
	// BlobListen and BlobRoot enable the Tailnet-only artifact blob store on
	// an approved target. Both are configuration-owned host wiring.
	BlobListen    string
	BlobRoot      string
	Files         Files
	Publisher     Publisher
	RenewEvery    time.Duration
	CertWindow    time.Duration
	RenewOnce     bool
	Log           *slog.Logger
	AuthorityAddr string
	Issuer        IssuerAuthority
}

type HostFacts struct {
	OS            string                    `json:"os"`
	Version       string                    `json:"version"`
	Architecture  string                    `json:"architecture"`
	Providers     providerfacts.Facts       `json:"providers,omitempty"`
	CurrentHealth []HealthReport            `json:"current_health,omitempty"`
	ServiceGrants []ServiceGrantObservation `json:"service_grants,omitempty"`
	PortPool      *PortPoolFacts            `json:"port_pool,omitempty"`
	IssuerLeases  *IssuerLeaseFacts         `json:"issuer_leases,omitempty"`
	// ContainerImages are the image references of all containers, stopped ones
	// included. Nil means that this host could not list them completely.
	ContainerImages *[]string `json:"container_images,omitempty"`
}

// PortPoolFacts is the target's complete allocation inventory. A nil pool is a
// legacy daemon that has not reported occupancy yet, not an empty pool.
type PortPoolFacts struct {
	Min         int              `json:"min"`
	Max         int              `json:"max"`
	Allocations []PortAllocation `json:"allocations"`
}

// IssuerLeaseFacts is the target's complete current dynamic-lease inventory.
// Nil means an older daemon or an unreadable journal; a non-nil empty inventory
// means the target has observed that it holds no dynamic leases.
type IssuerLeaseFacts struct {
	Leases []IssuerLeaseFact `json:"leases"`
}

// Run long-polls the machine API. It never opens a listener.
func Run(ctx context.Context, cfg Config, journal *Journal) error {
	id, err := LoadIdentity(cfg.Files, cfg.CertWindow)
	if err != nil {
		return err
	}
	client, err := mtlsClient(cfg, id)
	if err != nil {
		return err
	}
	if cfg.Issuer == nil {
		cfg.Issuer = issuerClient(cfg, id)
	}
	facts, err := localHostFacts(ctx, cfg.Publisher.AdminAddress, cfg.StateDir)
	if err != nil {
		return err
	}
	facts.Providers.Backup.Foundations = cfg.FoundationSources
	nextImageMaintenance := time.Now().Add(imageMaintenanceInterval)
	nextGrantRecovery := time.Now()
	nextGrantRenewal := time.Now()
	// The observer owns liveness and everything a heartbeat reports; this
	// goroutine owns the target's single mutating lane. A step that runs for
	// hours therefore delays no heartbeat, and no heartbeat starts a mutation.
	observer := hostObserver{
		Config: cfg, Client: client, Journal: journal, Observe: snapshotContainers,
		Interval: targetHeartbeatInterval, Images: containerImages,
		Collect: func(ctx context.Context) (HostFacts, error) {
			return localHostFacts(ctx, cfg.Publisher.AdminAddress, cfg.StateDir)
		},
	}
	stopObserving := observer.start(ctx, facts)
	defer stopObserving()
	go renewLoop(ctx, cfg, client, id, journal)
	if cfg.BlobListen != "" && cfg.BlobRoot != "" {
		go func() {
			if err := serveBlobStore(ctx, cfg, client); err != nil && ctx.Err() == nil {
				cfg.Log.Error("blob store failed", "error", err)
			}
		}()
	}
	scheduler := Scheduler{
		Journal: journal, Socket: cfg.BrokerSocket, Log: cfg.Log,
		Jobs: DockerRuntime{}, Issuer: cfg.Issuer, StateDir: cfg.StateDir,
		Report: func(result ScheduledResult) error {
			return reportScheduled(ctx, client, cfg.API, result)
		},
	}
	readbacks := newReadbackLane()
	defer readbacks.wait()
	var resultRetryAt time.Time
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Central work first, then local work. A control-plane failure is a
		// warning: the target still owes its own schedule and outbox.
		central := true
		retryIn := 2 * time.Second
		if wait := resultRetryWait(time.Now(), resultRetryAt); wait > 0 {
			central = false
			retryIn = wait
		} else {
			step, err := poll(ctx, client, cfg.API)
			switch {
			case err != nil:
				cfg.Log.Warn("poll failed", "error", err)
				central = false
			case step == nil:
			case step.Type == OpBackupReadback:
				readbacks.start(ctx, cfg, journal, client, *step)
				central = false
				retryIn = readbackPollInterval
			default:
				if err := handle(ctx, cfg, journal, client, *step); err != nil {
					cfg.Log.Error("step failed", "operation", step.OperationID, "error", err)
					central = false
					retryIn = retryDelay(err)
					var retry *retryAfterError
					if errors.As(err, &retry) {
						now := time.Now()
						resultRetryAt = now.Add(retry.after)
						retryIn = resultRetryWait(now, resultRetryAt)
					}
				}
			}
		}
		// A mutating step that is still open owns this target: a scheduled run
		// must not overlap it, so the pass waits for the redelivery to resolve.
		open, err := journal.HasOpenStep()
		if err != nil {
			cfg.Log.Warn("journal unreadable", "error", err)
		} else if open {
			cfg.Log.Warn("scheduler waiting for an unfinished central step")
		} else {
			// Keep renewal and recovery on the same lane as grant activation
			// and withdrawal. A concurrent reload could consume a new marker.
			if !time.Now().Before(nextGrantRecovery) {
				recovered, err := recoverServiceGrantProxies(journal,
					DockerRuntime{AuthDir: DockerAuthDir(cfg.StateDir)}, cfg.StateDir)
				if len(recovered) > 0 {
					cfg.Log.Info("stopped service grant proxies restarted", "grants", recovered)
				}
				if err != nil {
					cfg.Log.Warn("service grant recovery failed", "error", err)
				}
				nextGrantRecovery = time.Now().Add(serviceGrantRecoveryInterval)
			}
			if !time.Now().Before(nextGrantRenewal) {
				if err := RenewServiceGrantLeaves(ctx, DockerRuntime{},
					httpServiceGrantIssuer{client: client, api: cfg.API}, cfg.StateDir); err != nil {
					cfg.Log.Warn("service grant renewal failed", "error", err)
				}
				nextGrantRenewal = time.Now().Add(cfg.renewInterval())
			}
			scheduler.Pass(ctx)
			if !time.Now().Before(nextImageMaintenance) {
				maintainImages(ctx, journal, DockerRuntime{}, cfg.Log)
				nextImageMaintenance = time.Now().Add(imageMaintenanceInterval)
			}
			if err := RenewIssuerLeases(ctx, journal, DockerRuntime{}, cfg.Issuer); err != nil && cfg.Log != nil {
				cfg.Log.Warn("lease renew failed", "error", err)
			}
		}
		if !central {
			sleep(ctx, retryIn)
		}
	}
}

// readbackLane runs one backup read-back beside the mutating lane. A read-back
// fills only its own root-owned scratch, so hours of it delay no deployment,
// capture or restore.
type readbackLane struct{ slot chan struct{} }

func newReadbackLane() readbackLane { return readbackLane{slot: make(chan struct{}, 1)} }

// start runs a delivered read-back unless one is already running, which is what
// a redelivery finds.
func (l readbackLane) start(ctx context.Context, cfg Config, journal *Journal, client *http.Client, delivered step) {
	select {
	case l.slot <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-l.slot }()
		if err := handle(ctx, cfg, journal, client, delivered); err != nil && ctx.Err() == nil {
			cfg.Log.Warn("read-back step unfinished", "operation", delivered.OperationID, "error", err)
			sleep(ctx, retryDelay(err))
		}
	}()
}

// wait blocks until no read-back runs. The caller has already cancelled it.
func (l readbackLane) wait() { l.slot <- struct{}{} }

// hostObserver is the target's liveness and observation lane. It owns every
// fact an authenticated heartbeat carries and reads each one immediately
// before sending it, so a target that spends hours inside one brokered backup
// step reports what is true now instead of repeating the last snapshot its
// step lane had time to take. The observer only reads: Run still executes one
// mutation at a time.
type hostObserver struct {
	Config   Config
	Client   *http.Client
	Journal  *Journal
	Interval time.Duration
	// Observe reads the containers one heartbeat reports on.
	Observe func() HealthRuntime
	// Images lists the image references of all containers on the host.
	Images func(context.Context) ([]string, error)
	// Collect re-reads this host's own facts between heartbeats.
	Collect func(context.Context) (HostFacts, error)
}

// start runs the observer beside the step lane, seeded with the host facts the
// daemon has already read. The returned stop cancels it and waits for it to
// finish, so a stopping daemon sends no heartbeat after it has stopped.
func (o hostObserver) start(ctx context.Context, facts HostFacts) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		o.run(ctx, facts)
	}()
	return func() {
		cancel()
		<-done
	}
}

func (o hostObserver) run(ctx context.Context, facts HostFacts) {
	for {
		excluded, err := o.Journal.ComposeHealthExclusions()
		if err != nil {
			o.Config.Log.Warn("unit lifecycle inventory unavailable", "error", err)
		}
		containers := o.Observe()
		current, err := InspectCurrentHealth(o.Config.StateDir, containers, excluded)
		if err != nil {
			o.Config.Log.Warn("current health incomplete", "error", err)
		}
		// Never retain an earlier healthy sample when inspection fails. Missing
		// reports age to stale centrally while a missing heartbeat becomes
		// unreachable.
		facts.CurrentHealth = current
		facts.ServiceGrants, err = inspectServiceGrantHealth(o.Journal, containers)
		if err != nil {
			o.Config.Log.Warn("service grant health unavailable", "error", err)
		}
		if allocations, err := o.Journal.Allocations(); err != nil {
			o.Config.Log.Warn("port allocations unavailable", "error", err)
		} else {
			facts.PortPool = &PortPoolFacts{Min: LoopbackPortMin, Max: LoopbackPortMax, Allocations: allocations}
		}
		if leases, err := o.Journal.IssuerLeaseFacts(); err != nil {
			facts.IssuerLeases = nil
			o.Config.Log.Warn("issuer lease inventory unavailable", "error", err)
		} else {
			facts.IssuerLeases = &IssuerLeaseFacts{Leases: leases}
		}
		if images, err := o.Images(ctx); err != nil {
			facts.ContainerImages = nil
			o.Config.Log.Warn("container images unavailable", "error", err)
		} else {
			facts.ContainerImages = &images
		}
		if err := heartbeat(ctx, o.Client, o.Config.API, facts); err != nil && ctx.Err() == nil {
			o.Config.Log.Warn("heartbeat failed", "error", err)
		}
		sleep(ctx, o.Interval)
		if ctx.Err() != nil {
			return
		}
		if refreshed, err := o.Collect(ctx); err != nil {
			o.Config.Log.Warn("host facts unavailable", "error", err)
		} else {
			refreshed.Providers.Backup.Foundations = o.Config.FoundationSources
			facts = refreshed
		}
	}
}

// reportScheduled delivers one scheduled result over the target's own mTLS
// channel. No second network identity exists.
func reportScheduled(ctx context.Context, client *http.Client, api string, result ScheduledResult) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		api+"/api/v1/backup-results", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("scheduled result: HTTP %d", resp.StatusCode)
	}
	return nil
}

type step struct {
	OperationID string `json:"operation_id"`
	StepID      string `json:"step_id"`
	Type        string `json:"type"`
	Payload     string `json:"payload"`
}

type httpIssuer struct {
	client *http.Client
	api    string
}

type httpServiceGrantIssuer struct {
	client *http.Client
	api    string
}

func (h httpServiceGrantIssuer) SignGrant(ctx context.Context, grantID, side, csrPEM string) (SignedGrantLeaf, error) {
	body, err := json.Marshal(map[string]string{"grant_id": grantID, "side": side, "csr": csrPEM})
	if err != nil {
		return SignedGrantLeaf{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.api+"/api/v1/sign-grant", bytes.NewReader(body))
	if err != nil {
		return SignedGrantLeaf{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(req)
	if err != nil {
		return SignedGrantLeaf{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return SignedGrantLeaf{}, fmt.Errorf("sign-grant: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Certificate string   `json:"certificate"`
		CAChain     []string `json:"ca_chain"`
		Serial      string   `json:"serial"`
		NotAfter    string   `json:"not_after"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return SignedGrantLeaf{}, err
	}
	expires, err := time.Parse(time.RFC3339, out.NotAfter)
	if err != nil || out.Certificate == "" || out.Serial == "" {
		return SignedGrantLeaf{}, fmt.Errorf("sign-grant returned incomplete certificate metadata")
	}
	return SignedGrantLeaf{Certificate: out.Certificate, CAChain: out.CAChain,
		Serial: out.Serial, NotAfter: expires}, nil
}

func (h httpIssuer) Sign(host, csrPEM string) (certificate, chain, serial string, err error) {
	body, err := json.Marshal(map[string]string{"host": host, "csr": csrPEM})
	if err != nil {
		return "", "", "", err
	}
	resp, err := h.client.Post(h.api+"/api/v1/sign-route", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", "", "", fmt.Errorf("sign-route: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Certificate string `json:"certificate"`
		Chain       string `json:"chain"`
		Serial      string `json:"serial"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", "", "", err
	}
	if out.Certificate == "" {
		return "", "", "", fmt.Errorf("sign-route returned no certificate")
	}
	return out.Certificate, out.Chain, out.Serial, nil
}

func (cfg Config) renewInterval() time.Duration {
	if cfg.RenewEvery > 0 {
		return cfg.RenewEvery
	}
	return 6 * time.Hour
}

func renewLoop(ctx context.Context, cfg Config, client *http.Client, id *Identity, journal *Journal) {
	pub := cfg.Publisher
	if pub.CaddyDir != "" && pub.BindIP != "" {
		pub.Issuer = httpIssuer{client: client, api: cfg.API}
	}
	run := func(force bool) {
		if pub.CaddyDir != "" && pub.BindIP != "" {
			if err := RenewLocalRoutes(pub); err != nil && cfg.Log != nil {
				cfg.Log.Warn("route renew failed", "error", err)
			}
		}
		if id == nil {
			return
		}
		var renewed bool
		var err error
		if force {
			renewed, err = id.ForceRenew(ctx, client, cfg.API)
		} else {
			renewed, err = id.Renew(ctx, client, cfg.API)
		}
		if err != nil && cfg.Log != nil {
			cfg.Log.Warn("identity renew failed", "error", err)
			return
		}
		if renewed && cfg.Log != nil {
			cfg.Log.Info("target certificate renewed")
		}
	}
	// A backup can outlast the six minutes left once the one-hour OpenBao
	// parent is due for renewal. Only the parent belongs on this lane.
	// Individual lease renewal and handoff remain serialized with activation.
	renewParent := func() {
		if cfg.Issuer == nil {
			return
		}
		leases, err := journal.IssuerLeaseFacts()
		if err == nil && len(leases) > 0 {
			err = cfg.Issuer.RenewParent(ctx)
		}
		if err != nil && ctx.Err() == nil && cfg.Log != nil {
			cfg.Log.Warn("database lease parent renewal failed", "error", err)
		}
	}
	renewParent()
	run(cfg.RenewOnce)
	ticker := time.NewTicker(cfg.renewInterval())
	defer ticker.Stop()
	parent := time.NewTicker(time.Minute)
	defer parent.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-parent.C:
			renewParent()
		case <-ticker.C:
			run(false)
		}
	}
}

// CaddyExecutable is the overlay binary when present, otherwise the package
// path or whatever caddy binary is on PATH.
func CaddyExecutable() string {
	if _, err := os.Stat("/usr/local/bin/caddy"); err == nil {
		return "/usr/local/bin/caddy"
	}
	if _, err := os.Stat("/usr/bin/caddy"); err == nil {
		return "/usr/bin/caddy"
	}
	if path, err := exec.LookPath("caddy"); err == nil {
		return path
	}
	return "/usr/bin/caddy"
}

func handle(ctx context.Context, cfg Config, journal *Journal, client *http.Client, delivered step) error {
	rec, done, err := journal.Receive(delivered.OperationID, delivered.StepID, delivered.Type)
	if err != nil {
		return err
	}
	status, result := rec.Status, rec.Result
	if !done {
		if delivered.Type == OpHostRouteActivate {
			pub := cfg.Publisher
			if pub.BindIP != "" {
				pub.Issuer = httpIssuer{client: client, api: cfg.API}
			}
			status, result, err = ActivateHostRoutes(cfg.StateDir, delivered.Payload, pub)
		} else if delivered.Type == OpHostRouteRetire {
			status, result, err = RetireHostRoutes(cfg.StateDir, delivered.Payload, cfg.Publisher)
		} else if delivered.Type == OpActivate {
			pub := cfg.Publisher
			if pub.BindIP != "" {
				pub.Issuer = httpIssuer{client: client, api: cfg.API}
			}
			payload := delivered.Payload
			var grantBundle Bundle
			grantErr := json.Unmarshal([]byte(payload), &grantBundle)
			if grantErr == nil {
				grantErr = prepareServiceGrants(ctx, DockerRuntime{AuthDir: DockerAuthDir(cfg.StateDir)},
					httpServiceGrantIssuer{client: client, api: cfg.API}, cfg.StateDir, &grantBundle)
				if grantErr == nil {
					if body, err := json.Marshal(grantBundle); err != nil {
						grantErr = err
					} else {
						payload = string(body)
					}
				}
			}
			var prepared string
			var pending []pendingIssuerCredential
			var origins []DatabaseOrigin
			perr := grantErr
			failureStage := "service-grant-prepare"
			if perr == nil {
				failureStage = "database-prepare"
				prepared, pending, origins, perr = PrepareDatabaseSecrets(ctx, journal, DockerRuntime{}, cfg.Issuer, pub.BindIP, payload)
			}
			if perr != nil {
				status, result, err = statusFailed, encodeResult(operationfailure.FromError(failureStage, perr)), nil
			} else {
				payload = prepared
				status, result, err = ActivateRoute(DockerRuntime{AuthDir: DockerAuthDir(cfg.StateDir), BulkRoot: cfg.BulkRoot}, journal, cfg.StateDir, payload, pub)
				if err == nil && status == statusSucceeded && hasPendingServiceGrantProvider(grantBundle) {
					if rerr := ReconcileServiceGrants(ctx, DockerRuntime{AuthDir: DockerAuthDir(cfg.StateDir)},
						httpServiceGrantIssuer{client: client, api: cfg.API}, cfg.StateDir, &grantBundle); rerr != nil {
						status, result = statusFailed, encodeResult(operationfailure.FromError("service-grant-reconcile", rerr))
					} else if annotated, aerr := withServiceGrantStatuses(result, grantBundle.ServiceGrants); aerr != nil {
						status, result = statusFailed, encodeResult(map[string]string{"error": aerr.Error()})
					} else {
						result = annotated
					}
				}
				if err == nil && status == statusSucceeded {
					// The activation says plainly what it did to each database
					// it prepared, so an operator never has to infer whether a
					// generation started empty or was reattached to. A receipt
					// this cannot account for is kept exactly as produced: the
					// receipt matters more than the annotation, and central
					// then reports the generation as never-activated rather
					// than claiming something untrue about it.
					annotated, aerr := withDatabaseOrigins(result, origins)
					if aerr != nil {
						if cfg.Log != nil {
							cfg.Log.Warn("database report not added to the activation receipt", "error", aerr)
						}
					} else {
						result = annotated
					}
				}
			}
			if err == nil && status == statusSucceeded {
				status, result = commitActivationCredentials(ctx, journal, cfg.Issuer, pending, result)
				if status == statusSucceeded {
					// The unit's schedule becomes the target's own before the
					// control plane is told the activation succeeded.
					var bundle Bundle
					if json.Unmarshal([]byte(delivered.Payload), &bundle) == nil {
						if err := ReconcileSchedules(journal, bundle, time.Now().UTC()); err != nil {
							status = statusFailed
							result = encodeResult(operationfailure.FromError("schedule-reconcile", err))
						}
					}
				}
			}
		} else if delivered.Type == OpRestart {
			status, result, err = Restart(ctx, DockerRuntime{}, delivered.Payload)
		} else if delivered.Type == OpRetire {
			status, result, err = Retire(DockerRuntime{}, cfg.StateDir, delivered.Payload, cfg.Publisher)
			if err == nil && status == statusSucceeded {
				// A retired unit must stop backing itself up. Runtime retirement
				// is idempotent, so failing here keeps the operation honest and
				// a redelivery finishes the deactivation.
				var lifecycle Lifecycle
				if json.Unmarshal([]byte(delivered.Payload), &lifecycle) != nil {
					status = statusFailed
					result = encodeResult(map[string]string{"error": "malformed retirement payload"})
				} else if err := RetireSchedules(journal, lifecycle.Deployment,
					lifecycle.Unit, time.Now().UTC()); err != nil {
					status = statusFailed
					result = encodeResult(map[string]string{
						"error": "the unit's backup schedules were not deactivated",
					})
				} else if err := RevokeUnitCredentials(ctx, journal, DockerRuntime{}, cfg.Issuer,
					lifecycle.Deployment, lifecycle.Unit); err != nil {
					// A credential that survives retirement is a live login on
					// a database this unit no longer runs against, so the
					// operation fails and stays retryable rather than reporting
					// a retirement that did not finish. Runtime retirement is
					// idempotent, so the redelivery completes it.
					status = statusFailed
					result = encodeResult(map[string]string{
						"error": "the unit's database credentials were not revoked",
					})
					if cfg.Log != nil {
						cfg.Log.Warn("database credential revoke failed", "error", err)
					}
				}
			}
		} else if delivered.Type == OpPurge {
			// A consumer unit's purge is the only thing that removes its
			// logical databases, so they go before the retained bundle does.
			var lifecycle Lifecycle
			if json.Unmarshal([]byte(delivered.Payload), &lifecycle) != nil {
				status, result = statusFailed, encodeResult(map[string]string{"error": "malformed purge payload"})
			} else if retained, rerr := retainedConsumerDatabases(DockerRuntime{}, lifecycle); rerr != nil || len(retained) > 0 {
				status, result = statusFailed, encodeResult(map[string]any{
					"error":              "the database provider still holds consumer databases",
					"retained_databases": len(retained),
				})
			} else if dropped, derr := PurgeUnitDatabases(ctx, journal, DockerRuntime{}, cfg.Issuer, lifecycle); derr != nil {
				status, result = statusFailed, encodeResult(map[string]any{
					"error": derr.Error(), "databases_dropped": len(dropped),
				})
			} else {
				status, result, err = Purge(journal, cfg.StateDir, delivered.Payload)
			}
		} else if delivered.Type == OpRegistryAuth {
			status, result, err = ApplyRegistryAuth(cfg.StateDir, delivered.Payload)
		} else if delivered.Type == OpOneDevWorkerReconcile {
			status, result, err = ApplyOneDevWorker(ctx, cfg.StateDir, delivered.Payload)
		} else if delivered.Type == OpOneDevWorkerRetire {
			status, result, err = RetireOneDevWorker(ctx, cfg.StateDir, delivered.Payload)
		} else if delivered.Type == OpImageGC {
			status, result, err = RunImageCleanup(ctx, DockerRuntime{}, delivered.Payload)
			if err != nil && cfg.Log != nil {
				cfg.Log.Warn("image cleanup failed", "operation", delivered.OperationID, "error", err)
			}
			// Keep the structured partial receipt; raw diagnostics stay local.
			err = nil
		} else if IsBackupFamilyOp(delivered.Type) {
			// The brokered family always reaches a terminal outcome here: a
			// canonical result for anything it can run, and a value-free
			// rejection for a payload it never can. A delivered step this
			// daemon cannot decode is not redeliverable work — it would hold
			// the target's only mutating lane, its backup schedule and its
			// issuer lease renewal open for ever. The one exception is a
			// broker transport interrupted by target shutdown, which leaves
			// the journal row running so central redelivers the same
			// operation and the broker resumes it.
			status, result, err = RunBackupFamily(ctx, cfg, journal,
				delivered.Type, delivered.Payload, delivered.OperationID)
		} else {
			status, result, err = Execute(cfg.StateDir, delivered.Type, delivered.OperationID, delivered.Payload)
		}
		if err != nil {
			if errors.Is(err, errBrokerRetry) || errors.Is(err, context.Canceled) {
				return err
			}
			status, result = statusFailed, encodeResult(map[string]string{"error": err.Error()})
		}
		// Stopping the service also stops the Docker commands it started, so a
		// failure from here on says nothing about the unit. The step stays open:
		// central redelivers it after the restart, and activation starts over.
		if delivered.Type == OpActivate && status == statusFailed && ctx.Err() != nil {
			return ctx.Err()
		}
		if err := journal.Finish(delivered.OperationID, delivered.StepID, status, result); err != nil {
			return err
		}
	}
	status, result, err = reportCompletedStep(ctx, cfg, journal, func(status, result string) (ResultResponse, error) {
		return report(ctx, client, cfg.API, delivered, status, result)
	}, delivered, status, result)
	if err != nil {
		return err
	}
	if delivered.Type == OpActivate && status == statusSucceeded {
		var bundle Bundle
		var reported ActivationResult
		if json.Unmarshal([]byte(delivered.Payload), &bundle) == nil &&
			json.Unmarshal([]byte(result), &reported) == nil {
			if err := journal.acknowledgeRouteWithdrawals(bundle.Deployment, bundle.Unit, reported.Withdrawn); err != nil {
				return err
			}
		}
	}
	if !done && delivered.Type == OpActivate && status == statusSucceeded {
		maintainImages(ctx, journal, DockerRuntime{}, cfg.Log)
	}
	return nil
}

// commitActivationCredentials is the last database boundary before an
// activation may report success. A runtime may already be healthy when this
// fails; forward recovery re-enters the durable handoff without rolling it back.
func commitActivationCredentials(ctx context.Context, journal *Journal, issuer IssuerAuthority,
	pending []pendingIssuerCredential, result string) (string, string) {
	if err := CommitIssuerCredentials(ctx, journal, DockerRuntime{}, issuer, pending); err != nil {
		return statusFailed, encodeResult(operationfailure.FromError("credential-commit", err))
	}
	return statusSucceeded, result
}

func poll(ctx context.Context, client *http.Client, api string) (*step, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+"/api/v1/poll?wait=25", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("poll: HTTP %d", resp.StatusCode)
	}
	var delivered step
	if err := json.NewDecoder(resp.Body).Decode(&delivered); err != nil {
		return nil, err
	}
	return &delivered, nil
}

func heartbeat(ctx context.Context, client *http.Client, api string, facts HostFacts) error {
	body, err := json.Marshal(facts)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/api/v1/heartbeat", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat: HTTP %d", resp.StatusCode)
	}
	return nil
}

func localHostFacts(ctx context.Context, caddyAdmin, stateDir string) (HostFacts, error) {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return HostFacts{}, fmt.Errorf("read host release: %w", err)
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			values[key] = strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	if values["ID"] == "" || values["VERSION_ID"] == "" {
		return HostFacts{}, errors.New("host release has no ID or VERSION_ID")
	}
	return HostFacts{
		OS:           values["ID"],
		Version:      values["VERSION_ID"],
		Architecture: runtime.GOARCH,
		Providers:    localProviderFacts(ctx, caddyAdmin, stateDir),
	}, nil
}

func localProviderFacts(ctx context.Context, caddyAdmin, stateDir string) providerfacts.Facts {
	return providerfacts.Facts{
		ServiceRevisions: true,
		Mesh:             localMeshFacts(ctx),
		Caddy:            localCaddyFacts(ctx, caddyAdmin),
		Headscale:        localHeadscaleFacts(ctx),
		OneDevWorker:     localOneDevWorkerFacts(ctx, stateDir),
	}
}

func localMeshFacts(ctx context.Context) providerfacts.Mesh {
	statusRaw, err := boundedOutput(ctx, "/usr/bin/tailscale", "status", "--json")
	if err != nil {
		return providerfacts.Mesh{}
	}
	var status struct {
		BackendState string `json:"BackendState"`
		Self         struct {
			ID     string `json:"ID"`
			Online bool   `json:"Online"`
		} `json:"Self"`
	}
	if json.Unmarshal(statusRaw, &status) != nil {
		return providerfacts.Mesh{}
	}
	prefsRaw, err := boundedOutput(ctx, "/usr/bin/tailscale", "debug", "prefs")
	if err != nil {
		return providerfacts.Mesh{NodeID: status.Self.ID}
	}
	var prefs struct {
		ControlURL  string `json:"ControlURL"`
		WantRunning bool   `json:"WantRunning"`
	}
	if json.Unmarshal(prefsRaw, &prefs) != nil {
		return providerfacts.Mesh{NodeID: status.Self.ID}
	}
	return providerfacts.Mesh{
		NodeID:     status.Self.ID,
		ControlURL: prefs.ControlURL,
		Ready:      status.BackendState == "Running" && status.Self.Online && prefs.WantRunning,
	}
}

func localCaddyFacts(ctx context.Context, adminAddress string) providerfacts.Caddy {
	var facts providerfacts.Caddy
	if out, err := boundedOutput(ctx, CaddyExecutable(), "version"); err == nil {
		if fields := strings.Fields(string(out)); len(fields) != 0 {
			facts.Version = strings.TrimPrefix(fields[0], "v")
		}
	}
	if strings.HasPrefix(adminAddress, "unix/") {
		connection, err := net.DialTimeout("unix", strings.TrimPrefix(adminAddress, "unix/"), 2*time.Second)
		if err == nil {
			facts.Ready = true
			connection.Close()
		}
	}
	return facts
}

func localHeadscaleFacts(ctx context.Context) providerfacts.Headscale {
	client := &http.Client{Timeout: 2 * time.Second}
	healthRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8080/health", nil)
	if err != nil {
		return providerfacts.Headscale{}
	}
	health, err := client.Do(healthRequest)
	if err != nil {
		return providerfacts.Headscale{}
	}
	io.Copy(io.Discard, health.Body)
	health.Body.Close()
	if health.StatusCode >= 300 {
		return providerfacts.Headscale{}
	}
	keyRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8080"+providerfacts.HeadscaleKeyPath, nil)
	if err != nil {
		return providerfacts.Headscale{}
	}
	response, err := client.Do(keyRequest)
	if err != nil {
		return providerfacts.Headscale{}
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return providerfacts.Headscale{}
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, providerfacts.HeadscaleKeyResponseLimit))
	if err != nil {
		return providerfacts.Headscale{}
	}
	key, err := providerfacts.DecodeHeadscalePublicKey(raw)
	if err != nil {
		return providerfacts.Headscale{}
	}
	return providerfacts.Headscale{PublicKey: key, Ready: true}
}

func boundedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	commandContext, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return exec.CommandContext(commandContext, name, args...).Output()
}

func report(ctx context.Context, client *http.Client, api string, delivered step, status, result string) (ResultResponse, error) {
	return ReportResult(ctx, client, api, delivered.OperationID, delivered.StepID, status, result)
}

// ReportResult delivers a result within the machine API's bounded envelope and
// distinguishes a terminal ACK from public TLS recovery. Executors share the
// transport but never execute a system target's recovery instruction.
func ReportResult(ctx context.Context, client *http.Client, api, operationID, stepID, status, result string) (ResultResponse, error) {
	body, err := resultBody(operationID, stepID, status, result)
	if err != nil {
		return ResultResponse{}, err
	}
	if len(body) > ResultRequestLimit {
		originalStatus := status
		originalResultBytes := len(result)
		originalRequestBytes := len(body)
		status = statusFailed
		result = encodeResult(map[string]any{
			"error":                  "operation result exceeded the machine API limit",
			"truncated":              true,
			"original_status":        originalStatus,
			"original_result_bytes":  originalResultBytes,
			"original_request_bytes": originalRequestBytes,
		})
		body, err = resultBody(operationID, stepID, status, result)
		if err != nil {
			return ResultResponse{}, err
		}
		if len(body) > ResultRequestLimit {
			return ResultResponse{}, errors.New("compact operation result exceeds the machine API limit")
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/api/v1/results", bytes.NewReader(body))
	if err != nil {
		return ResultResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	var reported struct {
		PublicTLS *PublicTLSReceipt `json:"public_tls,omitempty"`
	}
	if json.Unmarshal([]byte(result), &reported) == nil && reported.PublicTLS != nil && reported.PublicTLS.Outcome == "" {
		// Resuming observation cannot borrow a new transport budget beyond
		// the deadline already persisted before the first recovery action.
		requestCtx, cancel := context.WithDeadline(ctx, reported.PublicTLS.Deadline)
		defer cancel()
		req = req.WithContext(requestCtx)
	}
	resultClient := *client
	resultClient.Timeout = resultReportTimeout
	resp, err := resultClient.Do(req)
	if err != nil {
		return ResultResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, ResultRequestLimit))
		err := fmt.Errorf("result: HTTP %d", resp.StatusCode)
		if after := retryAfter(resp.Header.Get("Retry-After")); after > 0 {
			return ResultResponse{}, &retryAfterError{err: err, after: after}
		}
		return ResultResponse{}, err
	}
	var response ResultResponse
	body, err = io.ReadAll(io.LimitReader(resp.Body, ResultRequestLimit+1))
	if err != nil {
		return response, err
	}
	if len(body) > ResultRequestLimit {
		return response, errors.New("result response exceeds the machine API limit")
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return response, err
	}
	if response.OperationID != operationID || response.StepID != stepID {
		return response, errors.New("result response belongs to another step")
	}
	if resp.StatusCode == http.StatusOK && response.Status == status && response.PublicTLS == nil {
		return response, nil
	}
	if resp.StatusCode == http.StatusAccepted && status == statusSucceeded && response.Status == statusRunning && response.PublicTLS != nil {
		return response, nil
	}
	return response, errors.New("invalid result acknowledgement")
}

type retryAfterError struct {
	err   error
	after time.Duration
}

func (e *retryAfterError) Error() string {
	return fmt.Sprintf("%v (retry after %s)", e.err, e.after)
}

func (e *retryAfterError) Unwrap() error { return e.err }

// RetryAfter exposes central's bounded result-finalization backoff to either
// outbound daemon loop.
func (e *retryAfterError) RetryAfter() time.Duration { return e.after }

func retryDelay(err error) time.Duration {
	return ResultRetryDelay(err)
}

// ResultRetryDelay returns central's requested delay, or the ordinary
// transport retry delay when central did not provide one.
func ResultRetryDelay(err error) time.Duration {
	if after := ResultRetryAfter(err); after > 0 {
		return after
	}
	return 2 * time.Second
}

// ResultRetryAfter returns a result-finalization backoff carried by err.
func ResultRetryAfter(err error) time.Duration {
	var retry interface{ RetryAfter() time.Duration }
	if errors.As(err, &retry) {
		return retry.RetryAfter()
	}
	return 0
}

func retryAfter(value string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || seconds <= 0 {
		return 0
	}
	if seconds > int(maxResultRetryAfter/time.Second) {
		seconds = int(maxResultRetryAfter / time.Second)
	}
	return time.Duration(seconds) * time.Second
}

func resultRetryWait(now, retryAt time.Time) time.Duration {
	return ResultRetryWait(now, retryAt, targetHeartbeatInterval)
}

// ResultRetryWait caps a pending result delay so the caller can continue its
// own heartbeat cadence while withholding result redelivery.
func ResultRetryWait(now, retryAt time.Time, heartbeatInterval time.Duration) time.Duration {
	remaining := retryAt.Sub(now)
	if remaining <= 0 {
		return 0
	}
	if remaining > heartbeatInterval {
		return heartbeatInterval
	}
	return remaining
}

func resultBody(operationID, stepID, status, result string) ([]byte, error) {
	return json.Marshal(map[string]string{
		"operation_id": operationID,
		"step_id":      stepID,
		"status":       status,
		"result":       result,
	})
}

func mtlsClient(cfg Config, id *Identity) (*http.Client, error) {
	pemBytes, err := os.ReadFile(cfg.Files.CA)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("target: ca.pem contained no certificates")
	}
	serverName := cfg.ServerName
	if serverName == "" {
		serverName = instance.Current().TLSServerName
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: serverName,
	}
	if id != nil {
		tlsCfg.GetClientCertificate = id.GetClientCertificate
	}
	return &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}

func issuerClient(cfg Config, id *Identity) IssuerAuthority {
	if strings.TrimSpace(cfg.AuthorityAddr) == "" || id == nil {
		return nil
	}
	pemBytes, err := os.ReadFile(cfg.Files.CA)
	if err != nil {
		return nil
	}
	pool, err := authority.ServerTrustPool(pemBytes)
	if err != nil {
		return nil
	}
	parsed, err := url.Parse(cfg.AuthorityAddr)
	if err != nil || parsed.Hostname() == "" {
		return nil
	}
	serverName := parsed.Hostname()
	return authority.NewCertClient(cfg.AuthorityAddr, &tls.Config{
		MinVersion:           tls.VersionTLS13,
		RootCAs:              pool,
		ServerName:           serverName,
		GetClientCertificate: id.GetClientCertificate,
	}, filepath.Join(cfg.StateDir, "authority", "token.json"))
}

func sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
