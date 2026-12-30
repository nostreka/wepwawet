package store_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/store"
	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: a second unit taking a target+protocol+port listener another still
// holds, a same-number claim under the other protocol being refused, or a
// retired declaration releasing the identity before the target withdraws.
func TestListenerClaimsRefuseCollisionAndHoldUntilRelease(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "wepwawet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateTarget("willow", []string{"compose", "public-ingress"}); err != nil {
		t.Fatal(err)
	}
	mailTok, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	otherTok, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	mail := bindDeployment(t, database, "mail", "nostreka/mail/deployment", 21, mailTok)
	other := bindDeployment(t, database, "edge", "nostreka/edge/deployment", 22, otherTok)

	tcp25 := []contract.Listener{{Protocol: contract.ProtocolTCP, Port: 25}}
	udp25 := []contract.Listener{{Protocol: contract.ProtocolUDP, Port: 25}}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: mail.DeploymentID,
		CommitSHA:    "mail-live",
		DocumentSHA:  "doc1",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "production", Target: "willow", State: store.UnitActive, Listeners: tcp25}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	held, err := database.HasListener("willow", contract.ProtocolTCP, 25, "mail", "production")
	if err != nil || !held {
		t.Fatalf("mail did not hold tcp/25: held=%v err=%v", held, err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: other.DeploymentID,
		CommitSHA:    "edge-tcp",
		DocumentSHA:  "doc2",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "production", Target: "willow", State: store.UnitActive, Listeners: tcp25}},
	}, nil); !errors.Is(err, store.ErrListenerHeld) {
		t.Fatalf("colliding tcp/25 accepted: %v", err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: other.DeploymentID,
		CommitSHA:    "edge-udp",
		DocumentSHA:  "doc3",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "production", Target: "willow", State: store.UnitActive, Listeners: udp25}},
	}, nil); err != nil {
		t.Fatalf("udp/25 should be a separate listener: %v", err)
	}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: mail.DeploymentID,
		CommitSHA:    "mail-ssh",
		DocumentSHA:  "doc4",
		Detail:       `{}`,
		Units: []store.Unit{{Name: "production", Target: "willow", State: store.UnitActive,
			Listeners: []contract.Listener{{Protocol: contract.ProtocolTCP, Port: 22}}}},
	}, nil); err == nil {
		t.Fatal("reserved tcp/22 was claimed")
	}

	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: mail.DeploymentID,
		CommitSHA:    "mail-retired",
		DocumentSHA:  "doc5",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "production", Target: "willow", State: store.UnitRetired, Listeners: tcp25}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	held, err = database.HasListener("willow", contract.ProtocolTCP, 25, "mail", "production")
	if err != nil || !held {
		t.Fatalf("retirement in desired state released tcp/25: held=%v err=%v", held, err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: other.DeploymentID,
		CommitSHA:    "edge-after-retire-desired",
		DocumentSHA:  "doc6",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "relay", Target: "willow", State: store.UnitActive, Listeners: tcp25}},
	}, nil); !errors.Is(err, store.ErrListenerHeld) {
		t.Fatalf("tcp/25 was free before target withdrawal: %v", err)
	}

	if err := database.ReleaseUnitListeners("willow", "mail", "production"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.AcceptRevision(store.RevisionInput{
		DeploymentID: mail.DeploymentID,
		CommitSHA:    "mail-reclaim",
		DocumentSHA:  "doc7",
		Detail:       `{}`,
		Units:        []store.Unit{{Name: "production", Target: "willow", State: store.UnitActive, Listeners: tcp25}},
	}, nil); err != nil {
		t.Fatalf("reactivating mail could not reclaim tcp/25: %v", err)
	}

	udp5353 := []contract.Listener{{Protocol: contract.ProtocolUDP, Port: 5353}}
	if err := database.ReconcileListeners("willow", "mail", "production", udp5353); err != nil {
		t.Fatal(err)
	}
	held, err = database.HasListener("willow", contract.ProtocolTCP, 25, "mail", "production")
	if err != nil || held {
		t.Fatalf("dropped tcp/25 still held after reconcile: held=%v err=%v", held, err)
	}
	held, err = database.HasListener("willow", contract.ProtocolUDP, 5353, "mail", "production")
	if err != nil || !held {
		t.Fatalf("reconcile did not keep the remaining listener: held=%v err=%v", held, err)
	}
}
