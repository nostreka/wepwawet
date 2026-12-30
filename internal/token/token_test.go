package token_test

import (
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/token"
)

// Catches: the repository credential boundary accepting a token it should not,
// or rejecting the one it issued.
func TestIssueAndVerify(t *testing.T) {
	issued, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	id, secret, ok := token.Split(issued.Value)
	if !ok || id != issued.ID {
		t.Fatalf("issued token does not split into its own id")
	}
	if !token.Verify(issued.Verifier, secret) {
		t.Fatal("the issued secret does not verify against its own verifier")
	}

	other, err := token.New()
	if err != nil {
		t.Fatal(err)
	}
	_, otherSecret, _ := token.Split(other.Value)
	if token.Verify(issued.Verifier, otherSecret) {
		t.Fatal("another repository's secret verified")
	}
	if token.Verify(issued.Verifier, secret+"x") {
		t.Fatal("an extended secret verified")
	}
	if token.Verify("", secret) || token.Verify("$argon2id$v=19$broken", secret) {
		t.Fatal("a malformed verifier accepted a secret")
	}
	if _, _, ok := token.Split(strings.Replace(issued.Value, "wpw_", "xxx_", 1)); ok {
		t.Fatal("a foreign prefix was accepted")
	}
}
