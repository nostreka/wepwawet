package cli

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/nostreka/wepwawet/internal/installationsecret"
	"github.com/nostreka/wepwawet/internal/store"
)

// Catches: the local-pull writer being disabled from a stale exact observation
// after the user executor has stopped heartbeating.
func TestInstallationExactRequiresFreshExecutor(t *testing.T) {
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	fresh := sql.NullString{String: now.Add(-10 * time.Second).Format(time.RFC3339Nano), Valid: true}
	installation := store.Installation{
		Application:    "demo",
		DesiredVersion: "v1", LiveVersion: "v1", SelectedVersion: "v1",
		DesiredSourceCommit: "source", LiveSourceCommit: "source", ObservedSourceCommit: "source",
		DesiredDigest: "sha256:bundle", LiveDigest: "sha256:bundle", ObservedDigest: "sha256:bundle",
		ObservedAt: fresh, ExecutorLastSeenAt: fresh,
	}
	if !installationExactAt(installation, now) {
		t.Fatal("fresh exact installation did not pass")
	}
	installation.ObservedDigest = ""
	if installationExactAt(installation, now) {
		t.Fatal("application without observed content passed the exact cutover gate")
	}
	installation.ObservedDigest = installation.DesiredDigest
	installation.ExecutorLastSeenAt.String = now.Add(-2 * time.Minute).Format(time.RFC3339Nano)
	if installationExactAt(installation, now) {
		t.Fatal("stale executor passed the exact cutover gate")
	}
}

// Catches: installation status --exact reporting an installation exact while
// a withdrawn alias, or an alias rebound to another secret, is still on disk.
func TestInstallationSecretLinesCompareWholeSets(t *testing.T) {
	installation := store.Installation{RequestedSecrets: map[string]string{"nostreka": "stalwart-2"}}
	desired := installationsecret.Desired{Step: store.InstallationSecretsStep{
		Secrets: map[string]store.InstallationSecretRequest{"nostreka": {Secret: "stalwart-2", Generation: 1}},
	}}
	live := store.InstallationSecrets{LiveSecrets: map[string]store.InstallationSecretState{
		"nostreka": {Secret: "stalwart-2", Generation: 1},
		"icloud":   {Secret: "icloud", Generation: 3},
	}}
	var out strings.Builder
	if writeInstallationSecretLines(&out, installation, desired, live) {
		t.Fatalf("withdrawn alias still held was reported exact:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "alias=icloud desired_secret=absent desired_generation=absent live_secret=icloud live_generation=3") {
		t.Fatalf("withdrawn alias not reported:\n%s", out.String())
	}
	delete(live.LiveSecrets, "icloud")
	live.LiveSecrets["nostreka"] = store.InstallationSecretState{Secret: "stalwart", Generation: 1}
	out.Reset()
	if writeInstallationSecretLines(&out, installation, desired, live) {
		t.Fatalf("rebound alias at the same generation was reported exact:\n%s", out.String())
	}
	live.LiveSecrets["nostreka"] = store.InstallationSecretState{Secret: "stalwart-2", Generation: 1}
	out.Reset()
	if !writeInstallationSecretLines(&out, installation, desired, live) {
		t.Fatalf("identical sets were not exact:\n%s", out.String())
	}
	if writeInstallationSecretLines(&out, store.Installation{}, installationsecret.Desired{}, live) {
		t.Fatal("material left after every alias was withdrawn was reported exact")
	}
}
