package apppackage

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// Catches: a running package's TCP/UDP sockets being assigned to the selected
// revision or confused with an unreadable, stopped, or listener-free process.
func TestObserveRuntimeIngress(t *testing.T) {
	if os.Getenv("WEP_INGRESS_TEST_HELPER") == "1" {
		tcp, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		fmt.Fprintln(os.Stdout, tcp.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port)
		input := bufio.NewScanner(os.Stdin)
		input.Scan()
		tcp.Close()
		udp.Close()
		fmt.Fprintln(os.Stdout, "closed")
		input.Scan()
		return
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("process observation requires Linux or macOS")
	}
	root := t.TempDir()
	observeIngress := func(root string) Ingress {
		scan, err := scanNow()
		if err != nil {
			t.Fatal(err)
		}
		return scan.Ingress(context.Background(), root)
	}
	if got := observeIngress(root); got.Status != "not-running" || got.Processes == nil || got.Listeners != nil {
		t.Fatalf("not running: %+v", got)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=^TestObserveRuntimeIngress$", filepath.Join(root, "releases", "1.0.0", "worker"))
	command.Env = append(os.Environ(), "WEP_INGRESS_TEST_HELPER=1")
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		if command.ProcessState == nil {
			command.Process.Kill()
			command.Wait()
		}
	})
	reader := bufio.NewReader(output)
	var tcpPort, udpPort int
	if _, err := fmt.Fscanln(reader, &tcpPort, &udpPort); err != nil {
		t.Fatal(err)
	}
	got := observeIngress(root)
	if got.Status != "observed" || len(got.Processes) != 1 || got.Processes[0].PID != command.Process.Pid || got.Processes[0].Version != "1.0.0" {
		t.Fatalf("running identity: %+v", got)
	}
	want := map[Listener]bool{{PID: command.Process.Pid, Transport: "tcp", Address: "127.0.0.1", Port: tcpPort}: true, {PID: command.Process.Pid, Transport: "udp", Address: "127.0.0.1", Port: udpPort}: true}
	if len(got.Listeners) != len(want) {
		t.Fatalf("listeners: %+v", got)
	}
	for _, listener := range got.Listeners {
		if !want[listener] {
			t.Fatalf("unexpected listener: %+v", listener)
		}
	}
	fmt.Fprintln(input, "close")
	var closed string
	if _, err := fmt.Fscanln(reader, &closed); err != nil || closed != "closed" {
		t.Fatalf("closing listeners: %q %v", closed, err)
	}
	if got := observeIngress(root); got.Status != "observed" || got.Listeners == nil || len(got.Listeners) != 0 || len(got.Processes) != 1 {
		t.Fatalf("observed empty: %+v", got)
	}
	input.Close()
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
}
