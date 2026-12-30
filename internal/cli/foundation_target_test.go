package cli_test

import (
	"testing"

	"github.com/nostreka/wepwawet/internal/cli"
)

var foundationFleet = map[string]string{
	"brokers": "willow,dogwood",
}

// Catches: placement validation trusting a well-formed heartbeat from a
// machine the applied backup module never claimed.
func TestFoundationTargetOutsideFleetIsRefused(t *testing.T) {
	err := cli.BackupTargetInFleet(foundationFleet, "echo")
	if err == nil {
		t.Fatal("an outside-fleet target was accepted")
	}
}

func TestFoundationTargetInsideFleetIsAccepted(t *testing.T) {
	if err := cli.BackupTargetInFleet(foundationFleet, "willow"); err != nil {
		t.Fatalf("the applied fleet member was refused: %v", err)
	}
}
