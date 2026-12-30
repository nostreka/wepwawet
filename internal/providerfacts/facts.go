// Package providerfacts defines the value-free provider state authenticated by
// a target heartbeat and consumed by platform adapters.
package providerfacts

import (
	"encoding/json"
	"errors"
	"strings"
)

const HeadscaleKeyResponseLimit = 4096

// HeadscaleKeyPath uses a capability version supported by Headscale 0.29.
const HeadscaleKeyPath = "/key?v=138"

func DecodeHeadscalePublicKey(raw []byte) (string, error) {
	key := strings.TrimSpace(string(raw))
	if strings.HasPrefix(key, "mkey:") {
		return key, nil
	}
	var response struct {
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &response); err == nil {
		key = strings.TrimSpace(response.PublicKey)
	}
	if !strings.HasPrefix(key, "mkey:") {
		return "", errors.New("response is not a Headscale public key")
	}
	return key, nil
}

type Facts struct {
	// ServiceRevisions means the daemon honors per-service Compose labels.
	ServiceRevisions bool         `json:"service_revisions,omitempty"`
	Mesh             Mesh         `json:"mesh,omitempty"`
	Caddy            Caddy        `json:"caddy,omitempty"`
	Headscale        Headscale    `json:"headscale,omitempty"`
	Backup           Backup       `json:"backup,omitempty"`
	OneDevWorker     OneDevWorker `json:"onedev_worker,omitempty"`
}

// OneDevWorker is the target-authenticated readback of the isolated build
// engine and agent. It intentionally contains no registration token.
type OneDevWorker struct {
	DockerReady         bool   `json:"docker_ready,omitempty"`
	Ready               bool   `json:"ready,omitempty"`
	ServerURL           string `json:"server_url,omitempty"`
	AgentImage          string `json:"agent_image,omitempty"`
	EngineImage         string `json:"engine_image,omitempty"`
	CacheMaxAge         string `json:"cache_max_age,omitempty"`
	CacheHighWaterBytes int64  `json:"cache_high_water_bytes,omitempty"`
}

// Backup is what a target's root Kopia broker is configured to capture beyond
// deployment coverage: the platform foundation sources and the recovery seed.
// The control plane plans those captures from the applied catalog; the target
// only declares which of them it holds.
type Backup struct {
	Foundations []string `json:"foundations,omitempty"`
}

type Mesh struct {
	NodeID     string `json:"node_id,omitempty"`
	ControlURL string `json:"control_url,omitempty"`
	Ready      bool   `json:"ready,omitempty"`
}

type Caddy struct {
	Version string `json:"version,omitempty"`
	Ready   bool   `json:"ready,omitempty"`
}

type Headscale struct {
	PublicKey string `json:"public_key,omitempty"`
	Ready     bool   `json:"ready,omitempty"`
}
