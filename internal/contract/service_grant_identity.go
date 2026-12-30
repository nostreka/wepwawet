package contract

import (
	"crypto/sha256"
	"encoding/hex"
)

func ServiceGrantProject(id string) string          { return "wepsg-" + ServiceGrantHash(id) }
func ServiceGrantConsumerNetwork(id string) string  { return "wepsgc-" + ServiceGrantHash(id) }
func ServiceGrantTransportNetwork(id string) string { return "wepsgt-" + ServiceGrantHash(id) }
func ServiceGrantProviderNetwork(id string) string  { return "wepsgp-" + ServiceGrantHash(id) }

func ServiceGrantHash(id string) string {
	sum := sha256.Sum256([]byte("wepwawet.service-grant|" + id))
	return hex.EncodeToString(sum[:8])
}
