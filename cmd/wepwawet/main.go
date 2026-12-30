// Command wepwawet is the Nostreka deployment control plane.
package main

import (
	"os"

	"github.com/nostreka/wepwawet/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
