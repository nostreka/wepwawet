package dns

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

// Catches: externally managed DNS accepting an unusable record, or not telling
// the operator which name has to resolve where.
func TestExternalChecksAndLogsRecords(t *testing.T) {
	var out bytes.Buffer
	external := External{Log: slog.New(slog.NewTextHandler(&out, nil))}
	recs := []Record{
		{Host: "hello.example.net", Exposure: "private", Answer: "100.64.0.21"},
		{Host: "www.example.com", Exposure: "public", IPv4: "192.0.2.1", IPv6: "2001:db8::1"},
	}
	if err := external.Validate(recs); err != nil {
		t.Fatal(err)
	}
	if err := external.Validate([]Record{{Host: "hello.example.net", Exposure: "private"}}); err == nil {
		t.Fatal("accepted a private route without an address")
	}
	if err := external.Apply(context.Background(), func() ([]Record, error) { return recs, nil }); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"hello.example.net=100.64.0.21", "www.example.com=192.0.2.1,2001:db8::1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("log %q lacks %s", out.String(), want)
		}
	}
}
