package target

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	labelGrantKind          = "com.wepwawet.kind"
	grantKindValue          = "grant"
	labelProducerDeployment = "com.wepwawet.producer_deployment"
	labelProducerUnit       = "com.wepwawet.producer_unit"
	labelProducerSecret     = "com.wepwawet.producer_secret"
	labelConsumerDeployment = "com.wepwawet.consumer_deployment"
	labelConsumerUnit       = "com.wepwawet.consumer_unit"
	labelConsumerAlias      = "com.wepwawet.consumer_alias"
)

// GrantPool is the daemon's dedicated small-subnet range for grant networks.
// The daemon never falls back to Docker's default address pools.
type GrantPool struct {
	Prefix netip.Prefix
	Bits   int
}

var defaultGrantPool = GrantPool{
	Prefix: netip.MustParsePrefix("10.201.0.0/16"),
	Bits:   28,
}

// ErrGrantPoolExhausted reports that every subnet in the dedicated pool is
// already allocated. The grant is refused rather than created on a default
// Docker subnet.
var ErrGrantPoolExhausted = errors.New("grant address pool exhausted")

// GrantMember is one container attached to a grant network.
type GrantMember struct {
	ID      string
	Aliases []string
}

// GrantNetworkInfo is the live view of one Wepwawet-owned grant network.
type GrantNetworkInfo struct {
	Name    string
	Subnet  netip.Prefix
	Labels  map[string]string
	Members []GrantMember
}

// GrantRuntime is the Docker surface grant reconciliation uses.
type GrantRuntime interface {
	ListGrantNetworks() ([]GrantNetworkInfo, error)
	CreateGrantNetwork(name, subnet string, labels map[string]string) error
	RemoveGrantNetwork(name string) error
	ConnectGrant(network, containerID, alias string) error
	DisconnectGrant(network, containerID string) error
	ContainerID(project, service string) (string, error)
}

// GrantIdentity is the canonical key of one concrete consumer grant. Both the
// network name and the provider alias are derived from it so either side of
// the grant can compute them without coordination.
func GrantIdentity(producerDeployment, producerUnit, producerSecret, consumerDeployment, consumerUnit, consumerAlias string) string {
	return strings.Join([]string{
		producerDeployment, producerUnit, producerSecret,
		consumerDeployment, consumerUnit, consumerAlias,
	}, "\x1f")
}

// GrantNetworkName is a collision-safe Docker network name derived from a
// concrete grant. It is not a logical export id and never appears in a
// deployment manifest.
func GrantNetworkName(identity string) string {
	sum := sha256.Sum256([]byte("wepwawet.grant.network|" + identity))
	return "wepg-" + hex.EncodeToString(sum[:8])
}

// GrantProviderAlias is a network-scoped DNS name for the provider service.
func GrantProviderAlias(identity string) string {
	sum := sha256.Sum256([]byte("wepwawet.grant.alias|" + identity))
	return "p-" + hex.EncodeToString(sum[:6])
}

func grantLabels(g GrantAttachment) map[string]string {
	return map[string]string{
		labelGrantKind:          grantKindValue,
		labelProducerDeployment: g.ProducerDeployment,
		labelProducerUnit:       g.ProducerUnit,
		labelProducerSecret:     g.ProducerSecret,
		labelConsumerDeployment: g.ConsumerDeployment,
		labelConsumerUnit:       g.ConsumerUnit,
		labelConsumerAlias:      g.ConsumerAlias,
	}
}

func grantInvolves(info GrantNetworkInfo, deployment, unit string) bool {
	return (info.Labels[labelProducerDeployment] == deployment && info.Labels[labelProducerUnit] == unit) ||
		(info.Labels[labelConsumerDeployment] == deployment && info.Labels[labelConsumerUnit] == unit)
}

func grantOwnedByConsumer(info GrantNetworkInfo, deployment, unit string) bool {
	return info.Labels[labelConsumerDeployment] == deployment && info.Labels[labelConsumerUnit] == unit
}

// ReconcileGrants converges grant networks for this unit: create and attach
// what the bundle names, and remove a network only when this unit is the
// consumer that no longer holds the grant. A producer snapshot must not
// destroy a network a later consumer created.
func ReconcileGrants(rt GrantRuntime, bundle Bundle) (pending []string, err error) {
	return reconcileGrants(rt, defaultGrantPool, bundle)
}

func reconcileGrants(rt GrantRuntime, pool GrantPool, bundle Bundle) (pending []string, err error) {
	if err := ensureGrantNetworks(rt, pool, bundle.Grants); err != nil {
		return nil, err
	}
	actual, err := rt.ListGrantNetworks()
	if err != nil {
		return nil, err
	}
	desired := map[string]GrantAttachment{}
	for _, grant := range bundle.Grants {
		desired[grant.Name] = grant
	}
	for _, grant := range bundle.Grants {
		miss, err := attachGrant(rt, bundle, grant)
		if err != nil {
			return pending, err
		}
		if miss != "" {
			pending = append(pending, miss)
		}
	}
	for _, net := range actual {
		if !grantInvolves(net, bundle.Deployment, bundle.Unit) {
			continue
		}
		if _, keep := desired[net.Name]; keep {
			continue
		}
		if !grantOwnedByConsumer(net, bundle.Deployment, bundle.Unit) {
			continue
		}
		if err := removeGrantNetwork(rt, net); err != nil {
			return pending, err
		}
	}
	return pending, nil
}

func ensureGrantNetworks(rt GrantRuntime, pool GrantPool, grants []GrantAttachment) error {
	if len(grants) == 0 {
		return nil
	}
	actual, err := rt.ListGrantNetworks()
	if err != nil {
		return err
	}
	existing := map[string]bool{}
	used := make([]netip.Prefix, 0, len(actual))
	for _, net := range actual {
		existing[net.Name] = true
		if net.Subnet.IsValid() {
			used = append(used, net.Subnet)
		}
	}
	for _, grant := range grants {
		if existing[grant.Name] {
			continue
		}
		subnet, err := nextGrantSubnet(pool, used)
		if err != nil {
			return err
		}
		if err := rt.CreateGrantNetwork(grant.Name, subnet.String(), grantLabels(grant)); err != nil {
			return err
		}
		existing[grant.Name] = true
		used = append(used, subnet)
	}
	return nil
}

func attachGrant(rt GrantRuntime, bundle Bundle, grant GrantAttachment) (pending string, err error) {
	switch grant.Role {
	case GrantRoleProvider:
		return attachProvider(rt, grant)
	case GrantRoleConsumer:
		for _, service := range grant.ConsumerServices {
			if _, err := connectLocal(rt, ProjectName(bundle.Deployment, bundle.Unit), service, grant.Name, ""); err != nil {
				return "", err
			}
		}
		return attachProvider(rt, grant)
	default:
		return "", fmt.Errorf("grant %s has unknown role %q", grant.Name, grant.Role)
	}
}

// attachProvider connects the provider container if it is already running.
// Missing is reported, not an error: the grant self-heals on the next producer
// activation, but the caller must surface it.
func attachProvider(rt GrantRuntime, grant GrantAttachment) (pending string, err error) {
	attached, err := connectLocal(rt, ProjectName(grant.ProducerDeployment, grant.ProducerUnit),
		grant.ProviderService, grant.Name, grant.ProviderAlias)
	if err != nil {
		return "", err
	}
	if attached || grant.ProviderService == "" {
		return "", nil
	}
	return ProjectName(grant.ProducerDeployment, grant.ProducerUnit) + "/" + grant.ProviderService, nil
}

func attachGrantProviders(rt GrantRuntime, grants []GrantAttachment) (pending []string, err error) {
	for _, grant := range grants {
		miss, err := attachProvider(rt, grant)
		if err != nil {
			return pending, err
		}
		if miss != "" {
			pending = append(pending, miss)
		}
	}
	return pending, nil
}

func connectLocal(rt GrantRuntime, project, service, network, alias string) (attached bool, err error) {
	if service == "" {
		return false, nil
	}
	id, err := rt.ContainerID(project, service)
	if err != nil {
		return false, err
	}
	if id == "" {
		return false, nil
	}
	return true, rt.ConnectGrant(network, id, alias)
}

func removeGrantNetwork(rt GrantRuntime, net GrantNetworkInfo) error {
	for _, member := range net.Members {
		if err := rt.DisconnectGrant(net.Name, member.ID); err != nil {
			return err
		}
	}
	return rt.RemoveGrantNetwork(net.Name)
}

// CleanupUnitGrants removes every grant network this unit still owns as a
// consumer, and leaves producer-side networks for the consumer to revoke.
func CleanupUnitGrants(rt GrantRuntime, deployment, unit string) error {
	actual, err := rt.ListGrantNetworks()
	if err != nil {
		return err
	}
	for _, net := range actual {
		if !grantOwnedByConsumer(net, deployment, unit) {
			continue
		}
		if err := removeGrantNetwork(rt, net); err != nil {
			return err
		}
	}
	return nil
}

func nextGrantSubnet(pool GrantPool, used []netip.Prefix) (netip.Prefix, error) {
	if !pool.Prefix.IsValid() || pool.Bits < pool.Prefix.Bits() || pool.Bits > 32 || !pool.Prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("grant address pool is not a usable IPv4 range")
	}
	step := uint32(1) << (32 - pool.Bits)
	base := ipv4Uint32(pool.Prefix.Addr())
	end := base + uint32(1)<<(32-pool.Prefix.Bits())
	for ip := base; ip < end; ip += step {
		prefix := netip.PrefixFrom(uint32IPv4(ip), pool.Bits)
		if subnetTaken(prefix, used) {
			continue
		}
		return prefix, nil
	}
	return netip.Prefix{}, ErrGrantPoolExhausted
}

func subnetTaken(candidate netip.Prefix, used []netip.Prefix) bool {
	for _, existing := range used {
		if existing.Overlaps(candidate) {
			return true
		}
	}
	return false
}

func ipv4Uint32(addr netip.Addr) uint32 {
	octets := addr.As4()
	return uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
}

func uint32IPv4(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
