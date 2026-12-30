package executor

import (
	"context"
	"net/http"
	"time"
)

// observeExecutor owns only authenticated liveness and fresh readback. Run
// retains the single mutating lane, including retention and credential renewal.
// The returned stop cancels and joins the observer before the executor exits.
func observeExecutor(ctx context.Context, cfg Config, client *http.Client) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(executorHeartbeatInterval)
		defer ticker.Stop()
		for ctx.Err() == nil {
			// heartbeat bounds its own observation and delivery, so one sample
			// never consumes the shared client's thirty-minute download timeout.
			if err := heartbeat(ctx, cfg, client); err != nil && ctx.Err() == nil {
				cfg.Log.Warn("heartbeat failed", "error", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
