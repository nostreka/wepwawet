package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/nostreka/wepwawet/internal/analytics"
	"github.com/nostreka/wepwawet/internal/authority"
	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
)

const analyticsCredentialPath = "wepwawet/providers/umami"

func openAnalyticsClient(ctx context.Context, client *authority.Client) (*analytics.Client, error) {
	baseURL := env("WEPWAWET_UMAMI_URL", "")
	if baseURL == "" {
		return nil, errors.New("WEPWAWET_UMAMI_URL is not configured")
	}
	credential, err := client.GetKV(ctx, analyticsCredentialPath)
	if err != nil {
		return nil, fmt.Errorf("read Umami credential: %w", err)
	}
	if credential["username"] == "" || credential["password"] == "" {
		return nil, errors.New("Umami credential has no username or password")
	}
	return analytics.NewClient(baseURL, credential["username"], credential["password"],
		&http.Client{Timeout: 15 * time.Second}), nil
}

func reconcileAnalyticsLoop(ctx context.Context, database *store.Store, authorityClient *authority.Client, log *slog.Logger) {
	reconcileAnalytics(ctx, database, authorityClient, log)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reconcileAnalytics(ctx, database, authorityClient, log)
		}
	}
}

func reconcileAnalytics(ctx context.Context, database *store.Store, authorityClient *authority.Client, log *slog.Logger) {
	websites, err := database.DesiredAnalytics()
	if err != nil {
		log.Warn("analytics catalog read failed", "error", err)
		return
	}
	if len(websites) == 0 {
		return
	}
	client, err := openAnalyticsClient(ctx, authorityClient)
	if err != nil {
		for _, website := range websites {
			if recordErr := database.RecordAnalyticsProblem(website, "provider_unavailable", problemDetail(err)); recordErr != nil {
				log.Warn("analytics problem record failed", "website", website.WebsiteID, "error", recordErr)
			}
		}
		return
	}
	for _, website := range websites {
		name := website.Deployment + "/" + website.Unit + "/" + website.Route
		lease := time.Now().Add(time.Minute).Unix()
		claimed, err := database.BeginAnalyticsReconciliation(website, lease)
		if err != nil {
			log.Warn("analytics reconciliation lease failed", "website", website.WebsiteID, "error", err)
			continue
		}
		if !claimed {
			continue
		}
		if err := client.Ensure(ctx, website.WebsiteID, name, website.CanonicalHost); err != nil {
			if recordErr := database.RecordClaimedAnalyticsProblem(website, lease, "provider_error", problemDetail(err)); recordErr != nil {
				log.Warn("analytics problem record failed", "website", website.WebsiteID, "error", recordErr)
			}
			continue
		}
		if err := database.RecordAnalyticsExact(website, lease); err != nil {
			log.Warn("analytics reconciliation record failed", "website", website.WebsiteID, "error", err)
		}
	}
}

func problemDetail(err error) string {
	detail := strings.Join(strings.Fields(err.Error()), " ")
	if len(detail) > 300 {
		detail = detail[:300]
	}
	return detail
}

func runAnalytics(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wepwawet analytics <adopt|purge> ...")
	}
	switch args[0] {
	case "adopt":
		return runAnalyticsAdopt(args[1:], stdout)
	case "purge":
		return runAnalyticsPurge(args[1:], stdout)
	default:
		return fmt.Errorf("unknown analytics command %q", args[0])
	}
}

// runAnalyticsAdopt retains one existing Umami website for an accepted route
// that has not opted into managed analytics yet, so the route keeps its history
// when it later declares analytics: umami. The operator names the exact
// identity; the service and canonical host come from the accepted route, and
// the provider must already serve that identity on that host.
func runAnalyticsAdopt(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("analytics adopt", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit identity")
	route := flags.String("route", "", "service.endpoint route binding")
	websiteID := flags.String("website-id", "", "exact existing Umami website id")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *deployment == "" || *unit == "" || *route == "" || *websiteID == "" {
		return errors.New("usage: wepwawet analytics adopt --deployment <name> --unit <name> --route <service.endpoint> --website-id <uuid>")
	}
	parsed, err := uuid.Parse(*websiteID)
	if err != nil || parsed.String() != *websiteID {
		return errors.New("--website-id must be an exact lowercase Umami website UUID")
	}
	identity := *deployment + "/" + *unit + "/" + *route

	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	authorityClient, err := openAuthority()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	service, canonicalHost, err := acceptedAnalyticsRoute(ctx, database, authorityClient, *deployment, *unit, *route)
	if err != nil {
		return err
	}
	provider, err := openAnalyticsClient(ctx, authorityClient)
	if err != nil {
		return err
	}
	website, err := provider.Lookup(ctx, *websiteID)
	if errors.Is(err, analytics.ErrWebsiteAbsent) {
		return fmt.Errorf("umami has no website %s; adoption retains an existing identity and never creates one", *websiteID)
	}
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(website.Domain), canonicalHost) {
		return fmt.Errorf("umami website %s serves domain %q, not the accepted canonical host %q of %s",
			*websiteID, website.Domain, canonicalHost, identity)
	}
	if err := database.AdoptAnalyticsWebsite(store.AnalyticsWebsite{
		Deployment: *deployment, Unit: *unit, Route: *route, Service: service,
		WebsiteID: *websiteID, CanonicalHost: canonicalHost,
	}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "analytics=%s website_id=%s adopted=true service=%s canonical_host=%s desired=false reconciliation=%s\n",
		identity, *websiteID, service, canonicalHost, store.AnalyticsPending)
	return nil
}

// acceptedAnalyticsRoute derives the service and canonical host of one accepted
// route binding. The accepted revision is the authority for both, so adoption
// can never attach an identity to a host the operator merely claims.
func acceptedAnalyticsRoute(ctx context.Context, database *store.Store, client *authority.Client,
	deployment, unit, route string) (service, canonicalHost string, err error) {
	repository, err := database.RepositoryByDeployment(deployment)
	if err != nil {
		return "", "", err
	}
	revision, err := database.DesiredRevision(repository.DeploymentID)
	if errors.Is(err, store.ErrNotFound) {
		return "", "", fmt.Errorf("deployment %s has no accepted desired revision", deployment)
	}
	if err != nil {
		return "", "", err
	}
	forgeClient, err := openForge(ctx, client)
	if err != nil {
		return "", "", err
	}
	document, err := forgeClient.File(ctx, repository.ProjectID, revision.CommitSHA, contract.DocumentName)
	if err != nil {
		return "", "", fmt.Errorf("fetch %s at %s: %w", contract.DocumentName, revision.CommitSHA, err)
	}
	// The desired revision was validated when it was accepted; decoding it is
	// enough to read the route it already declares.
	spec, err := contract.Decode(document)
	if err != nil {
		return "", "", err
	}
	declaredUnit, found := spec.Units[unit]
	if !found {
		return "", "", fmt.Errorf("unit %s is not declared in the desired revision of %s", unit, deployment)
	}
	if declaredUnit.State == contract.UnitRetired {
		return "", "", fmt.Errorf("unit %s/%s is retired and cannot adopt analytics", deployment, unit)
	}
	declared, found := declaredUnit.Routes[route]
	if !found {
		return "", "", fmt.Errorf("route %s is not declared on %s/%s in the desired revision", route, deployment, unit)
	}
	service, _, err = contract.ParseEndpointRef(route)
	if err != nil {
		return "", "", err
	}
	return service, declared.Host, nil
}

func runAnalyticsPurge(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("analytics purge", flag.ContinueOnError)
	deployment := flags.String("deployment", "", "deployment identity")
	unit := flags.String("unit", "", "unit identity")
	route := flags.String("route", "", "service.endpoint route binding")
	confirm := flags.String("confirm", "", "exact deployment/unit/service.endpoint identity")
	destroyHistory := flags.Bool("destroy-history", false, "confirm permanent deletion of all analytics history")
	if err := flags.Parse(args); err != nil {
		return err
	}
	identity := *deployment + "/" + *unit + "/" + *route
	if *deployment == "" || *unit == "" || *route == "" {
		return errors.New("--deployment, --unit and --route are required")
	}
	if *confirm != identity || !*destroyHistory {
		return fmt.Errorf("purge permanently destroys all analytics history; pass --confirm %s --destroy-history", identity)
	}
	database, err := openStore()
	if err != nil {
		return err
	}
	defer database.Close()
	authorityClient, err := openAuthority()
	if err != nil {
		return err
	}
	provider, err := openAnalyticsClient(context.Background(), authorityClient)
	if err != nil {
		return err
	}
	website, err := database.BeginAnalyticsPurge(*deployment, *unit, *route)
	if err != nil {
		return err
	}
	if err := provider.Delete(context.Background(), website.WebsiteID); err != nil {
		return err
	}
	if err := database.DeleteAnalyticsMapping(*deployment, *unit, *route, website.WebsiteID); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "analytics=%s website_id=%s purged=true history=destroyed\n", identity, website.WebsiteID)
	return nil
}
