package providerfacts

import "testing"

func TestDecodeHeadscalePublicKey(t *testing.T) {
	const key = "mkey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	responses := map[string]string{
		"headscale 0.26 JSON": `{"legacyPublicKey":"mkey:0000000000000000000000000000000000000000000000000000000000000000","publicKey":"` + key + `"}`,
		"legacy raw key":      key + "\n",
	}
	for name, response := range responses {
		t.Run(name, func(t *testing.T) {
			got, err := DecodeHeadscalePublicKey([]byte(response))
			if err != nil {
				t.Fatal(err)
			}
			if got != key {
				t.Fatalf("public key = %q, want %q", got, key)
			}
		})
	}
}
