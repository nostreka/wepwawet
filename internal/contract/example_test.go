package contract_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
	"github.com/nostreka/wepwawet/internal/instance"
)

func TestHelloServiceExampleValidates(t *testing.T) {
	prefixes, err := instance.ParseMeshPrefixes("10.99.0.0/24")
	if err != nil {
		t.Fatalf("parse mesh prefixes: %v", err)
	}
	restore, err := instance.Override(instance.Config{
		PrivateDomain: "example.test",
		TrustDomain:   "example.test",
		TLSServerName: "deploy.example.test",
		Forge:         "github",
		RegistryHost:  "ghcr.io",
		MeshPrefixes:  prefixes,
	})
	if err != nil {
		t.Fatalf("override instance: %v", err)
	}
	defer restore()

	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "hello-service", "deployment.example.yaml"))
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	doc, err := contract.Validate(context.Background(), raw, "example-hello-wepwawet")
	if err != nil {
		t.Fatalf("validate hello-service example: %v", err)
	}
	if doc.Spec.Deployment != "example-hello-wepwawet" {
		t.Fatalf("unexpected deployment name %q", doc.Spec.Deployment)
	}
	if len(doc.Spec.Secrets) != 1 {
		t.Fatalf("expected 1 secret, got %d", len(doc.Spec.Secrets))
	}
	if len(doc.Spec.Units) != 1 || len(doc.Spec.Units["primary"].Routes) != 1 {
		t.Fatalf("expected 1 unit with 1 route")
	}
}
