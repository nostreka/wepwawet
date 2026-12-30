//go:build !linux

package cli

import (
	"log/slog"

	"github.com/nostreka/wepwawet/internal/store"
)

// Only the Linux control plane hosts the release gateway and seed timers.
func listenInfraReceipts(*store.Store, *slog.Logger) func() { return func() {} }
