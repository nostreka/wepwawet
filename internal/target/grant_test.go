package target

import (
	"errors"
	"net/netip"
	"testing"
)

type fakeGrants struct {
	nets       map[string]GrantNetworkInfo
	containers map[string]string
	creates    []string
	removes    []string
	connects   []string
}

func (f *fakeGrants) ListGrantNetworks() ([]GrantNetworkInfo, error) {
	out := make([]GrantNetworkInfo, 0, len(f.nets))
	for _, net := range f.nets {
		out = append(out, net)
	}
	return out, nil
}

func (f *fakeGrants) CreateGrantNetwork(name, subnet string, labels map[string]string) error {
	if f.nets == nil {
		f.nets = map[string]GrantNetworkInfo{}
	}
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return err
	}
	f.nets[name] = GrantNetworkInfo{Name: name, Subnet: prefix, Labels: labels}
	f.creates = append(f.creates, name)
	return nil
}

func (f *fakeGrants) RemoveGrantNetwork(name string) error {
	delete(f.nets, name)
	f.removes = append(f.removes, name)
	return nil
}

func (f *fakeGrants) ConnectGrant(network, containerID, alias string) error {
	net, ok := f.nets[network]
	if !ok {
		return errors.New("missing network")
	}
	net.Members = append(net.Members, GrantMember{ID: containerID, Aliases: []string{alias}})
	f.nets[network] = net
	f.connects = append(f.connects, network+"/"+containerID+"/"+alias)
	return nil
}

func (f *fakeGrants) DisconnectGrant(network, containerID string) error {
	net := f.nets[network]
	kept := net.Members[:0]
	for _, member := range net.Members {
		if member.ID != containerID {
			kept = append(kept, member)
		}
	}
	net.Members = kept
	f.nets[network] = net
	return nil
}

func (f *fakeGrants) ContainerID(project, service string) (string, error) {
	return f.containers[project+"/"+service], nil
}

func testGrant(role string) GrantAttachment {
	identity := GrantIdentity("memory", "jamie", "agent", "runtime", "jamie", "memory")
	return GrantAttachment{
		Name:               GrantNetworkName(identity),
		ProviderAlias:      GrantProviderAlias(identity),
		Port:               19741,
		Role:               role,
		ProviderService:    "agent",
		ConsumerServices:   []string{"runtime"},
		ProducerDeployment: "memory",
		ProducerUnit:       "jamie",
		ProducerSecret:     "agent",
		ConsumerDeployment: "runtime",
		ConsumerUnit:       "jamie",
		ConsumerAlias:      "memory",
	}
}

// Catches: adding a consumer leaving the provider unattached, revoking a grant
// leaving the network behind, or pool exhaustion silently using Docker's
// default subnets.
func TestReconcileGrantsAddRemoveAndPoolExhaustion(t *testing.T) {
	grant := testGrant(GrantRoleConsumer)
	rt := &fakeGrants{containers: map[string]string{
		"runtime--jamie/runtime": "c-runtime",
		"memory--jamie/agent":    "c-agent",
	}}
	bundle := Bundle{
		Deployment: "runtime", Unit: "jamie",
		Grants: []GrantAttachment{grant},
	}
	if _, err := reconcileGrants(rt, defaultGrantPool, bundle); err != nil {
		t.Fatal(err)
	}
	if len(rt.creates) != 1 || rt.creates[0] != grant.Name {
		t.Fatalf("creates = %v", rt.creates)
	}
	if len(rt.connects) != 2 {
		t.Fatalf("connects = %v", rt.connects)
	}
	net := rt.nets[grant.Name]
	if len(net.Members) != 2 {
		t.Fatalf("members = %+v", net.Members)
	}

	revoked := bundle
	revoked.Grants = nil
	if _, err := reconcileGrants(rt, defaultGrantPool, revoked); err != nil {
		t.Fatal(err)
	}
	if _, still := rt.nets[grant.Name]; still {
		t.Fatal("revoked grant network was left in place")
	}
	if len(rt.removes) != 1 || rt.removes[0] != grant.Name {
		t.Fatalf("removes = %v", rt.removes)
	}

	tiny := GrantPool{Prefix: netip.MustParsePrefix("10.201.0.0/30"), Bits: 30}
	full := &fakeGrants{containers: rt.containers}
	if _, err := reconcileGrants(full, tiny, bundle); err != nil {
		t.Fatal(err)
	}
	second := bundle
	second.Grants = []GrantAttachment{testGrant(GrantRoleConsumer)}
	second.Grants[0].Name = "wepg-other"
	second.Grants[0].ConsumerAlias = "other"
	if _, err := reconcileGrants(full, tiny, second); !errors.Is(err, ErrGrantPoolExhausted) {
		t.Fatalf("pool exhaustion error = %v", err)
	}
	if _, created := full.nets["wepg-other"]; created {
		t.Fatal("exhausted pool created a grant network")
	}
}

// Catches: a producer activation whose snapshot predates a consumer grant
// destroying that consumer's network.
func TestProducerDoesNotRemoveConsumerGrantNetwork(t *testing.T) {
	grant := testGrant(GrantRoleConsumer)
	rt := &fakeGrants{containers: map[string]string{
		"runtime--jamie/runtime": "c-runtime",
		"memory--jamie/agent":    "c-agent",
	}}
	consumer := Bundle{
		Deployment: "runtime", Unit: "jamie",
		Grants: []GrantAttachment{grant},
	}
	if _, err := reconcileGrants(rt, defaultGrantPool, consumer); err != nil {
		t.Fatal(err)
	}
	if _, ok := rt.nets[grant.Name]; !ok {
		t.Fatal("consumer did not create the grant network")
	}
	producer := Bundle{Deployment: "memory", Unit: "jamie"}
	if _, err := reconcileGrants(rt, defaultGrantPool, producer); err != nil {
		t.Fatal(err)
	}
	if _, still := rt.nets[grant.Name]; !still {
		t.Fatal("producer removed a consumer-owned grant network")
	}
	if len(rt.removes) != 0 {
		t.Fatalf("producer removals = %v", rt.removes)
	}
}
