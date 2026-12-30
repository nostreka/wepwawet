package revision

import (
	"reflect"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches a random publication replacing its siblings or the HTTP route on a shared host.
func TestSharedHostImpact(t *testing.T) {
	const host = "mx.example.test"
	endpoints := map[string]contract.Endpoint{
		"web": {Protocol: "http", Port: 8080}, "imaps": {Protocol: "tcp", Port: 993}, "smtp": {Protocol: "tcp", Port: 25},
	}
	routes := map[string]contract.Route{}
	spec := &contract.Spec{
		Services: map[string]contract.Service{"mail": {Endpoints: endpoints}},
		Units: map[string]contract.Unit{
			"mx": {Routes: routes, Publications: map[string]contract.Publication{
				"mail.smtp":  {Host: host, Exposure: "public"},
				"mail.imaps": {Host: host, Exposure: "public"},
			}},
		},
	}
	project := func() map[string]any {
		return desiredImpactResources(contract.Result{}, spec)["route/"+host].State
	}
	if bindings := project()["bindings"].([]map[string]any); len(bindings) != 2 {
		t.Fatalf("publication bindings: %v", bindings)
	}
	routes["mail.web"] = contract.Route{Host: "web.example.test", Exposure: "public", Aliases: []string{host}}
	before := project()
	bindings := before["bindings"].([]map[string]any)
	if before["canonical_host"] != "web.example.test" || len(bindings) != 3 ||
		bindings[0]["port"] != 993 || bindings[1]["port"] != 25 || bindings[2]["endpoint"] != "mail.web" {
		t.Fatalf("shared host: %v", before)
	}
	for range 20 {
		if !reflect.DeepEqual(before, project()) {
			t.Fatal("unchanged host produced a different projection")
		}
	}
	endpoints["smtp"] = contract.Endpoint{Protocol: "tcp", Port: 2525}
	after := project()["bindings"].([]map[string]any)
	if len(after) != 3 || after[1]["port"] != 2525 || !reflect.DeepEqual(after[0], bindings[0]) || !reflect.DeepEqual(after[2], bindings[2]) {
		t.Fatalf("changed host: %v", after)
	}
}
