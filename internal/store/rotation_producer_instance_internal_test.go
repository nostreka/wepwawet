package store

import "testing"

// Catches: rotation stamping a consumer binding by producer deployment and
// secret alone. A unit-scoped export has one credential per instance, so
// matching without the instance would mark a consumer of a sibling unit as
// rotated — it would be redeployed at a generation it does not hold, and the
// real consumer of the rotated instance would keep the superseded value.
func TestRotatedBindingMatchesOneProducerInstance(t *testing.T) {
	for _, testCase := range []struct {
		name                  string
		producerUnit          string
		authorityProducerUnit string
		want                  bool
	}{
		{name: "same instance", producerUnit: "jamie", authorityProducerUnit: "jamie", want: true},
		{name: "sibling instance", producerUnit: "jamie", authorityProducerUnit: "lee"},
		{name: "unqualified consumer of a unit-scoped export", producerUnit: "jamie"},
		{name: "qualified consumer of a deployment-scoped export", authorityProducerUnit: "jamie"},
		{name: "deployment-scoped on both sides", want: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			got := rotatedBinding(RotationRoleConsumer, "consumer", "producer", "bridge-token",
				testCase.producerUnit, "tetra-token", "producer", "bridge-token",
				testCase.authorityProducerUnit)
			if got != testCase.want {
				t.Fatalf("rotatedBinding = %v, want %v", got, testCase.want)
			}
		})
	}
}
