package cli

import (
	"context"
	"strings"

	"github.com/nostreka/wepwawet/internal/activation"
	"github.com/nostreka/wepwawet/internal/store"
)

func openActivationService(ctx context.Context, database *store.Store) (*activation.Service, error) {
	client, err := openAuthority()
	if err != nil {
		return nil, err
	}
	forgeClient, err := openForge(ctx, client)
	if err != nil {
		return nil, err
	}
	scriptURL := env("WEPWAWET_UMAMI_SCRIPT_URL", "")
	if scriptURL == "" {
		if base := env("WEPWAWET_UMAMI_URL", ""); base != "" {
			scriptURL = strings.TrimRight(base, "/") + "/script.js"
		}
	}
	return &activation.Service{Store: database, Authority: client, Forge: forgeClient, AnalyticsScriptURL: scriptURL}, nil
}

// prepareActivation wires the operator environment for callers that need a
// prepared unit for rotation, backup or restore rather than ordinary activation.
func prepareActivation(ctx context.Context, database *store.Store, deployment, unit string) (*activation.Prepared, error) {
	service, err := openActivationService(ctx, database)
	if err != nil {
		return nil, err
	}
	return service.Prepare(ctx, deployment, unit)
}
