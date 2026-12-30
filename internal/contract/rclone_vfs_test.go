package contract_test

import (
	"context"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

// Catches: allowing rclone FUSE accidentally admits another device/capability,
// a host bind, or loses the required device/AppArmor settings during rendering.
func TestRcloneVFSMount(t *testing.T) {
	document := withSpec("") + `    x-wepwawet-rclone-vfs: true
    cap_add: [SYS_ADMIN]
    devices: [/dev/fuse:/dev/fuse:rwm]
    security_opt: [apparmor:unconfined]
`
	valid, err := contract.Validate(context.Background(), []byte(document), "proof")
	if err != nil {
		t.Fatal(err)
	}
	project, err := valid.Unit("")
	if err != nil {
		t.Fatal(err)
	}
	service := project.Services["api"]
	if len(service.Devices) != 1 || service.Devices[0].Source != "/dev/fuse" ||
		len(service.CapAdd) != 1 || service.CapAdd[0] != "SYS_ADMIN" ||
		len(service.SecurityOpt) != 1 || service.SecurityOpt[0] != "apparmor:unconfined" {
		t.Fatal("FUSE settings did not survive rendering")
	}
	for _, options := range []string{
		"[apparmor:unconfined, no-new-privileges:true]",
		"[no-new-privileges:true, apparmor:unconfined]",
	} {
		hardened := strings.Replace(document, "[apparmor:unconfined]", options, 1)
		if _, err := contract.Validate(context.Background(), []byte(hardened), "proof"); err != nil {
			t.Fatal(err)
		}
	}
	for _, invalid := range []string{
		strings.Replace(document, "x-wepwawet-rclone-vfs: true", "x-wepwawet-rclone-vfs: false", 1),
		strings.Replace(document, "[SYS_ADMIN]", "[SYS_ADMIN, NET_ADMIN]", 1),
		strings.Replace(document, "/dev/fuse:/dev/fuse:rwm", "/dev/sda:/dev/fuse:rwm", 1),
		strings.Replace(document, "[apparmor:unconfined]", "[apparmor:unconfined, seccomp:unconfined]", 1),
		document + "    volumes: [/:/host]\n",
		document + "    pid: host\n",
		document + "    privileged: true\n",
		document + "    network_mode: none\n",
	} {
		if _, err := contract.Validate(context.Background(), []byte(invalid), "proof"); err == nil {
			t.Fatalf("accepted widened FUSE shape: %s", invalid)
		}
	}
}
