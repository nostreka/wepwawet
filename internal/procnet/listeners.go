// Package procnet reads the TCP listeners and unconnected UDP sockets of a
// Linux network namespace from procfs.
package procnet

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Listener struct {
	Inode, Transport, Address string
	Port                      int
}

// Listeners reads the named socket tables from a process's net directory.
func Listeners(dir string, tables ...string) ([]Listener, error) {
	listeners := []Listener{}
	for _, table := range tables {
		raw, err := os.ReadFile(filepath.Join(dir, table))
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(raw), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) < 10 {
				return nil, fmt.Errorf("invalid socket table")
			}
			// UDP 07 is unconnected/bound; connected datagram clients are not ingress listeners.
			if strings.HasPrefix(table, "tcp") && fields[3] != "0A" || strings.HasPrefix(table, "udp") && fields[3] != "07" {
				continue
			}
			address, port, err := procSocketAddress(fields[1])
			if err != nil {
				return nil, err
			}
			listeners = append(listeners, Listener{Inode: fields[9], Transport: table[:3], Address: address, Port: port})
		}
	}
	return listeners, nil
}

func procSocketAddress(value string) (string, int, error) {
	host, portText, ok := strings.Cut(value, ":")
	if !ok {
		return "", 0, fmt.Errorf("invalid socket address")
	}
	bytes, err := hex.DecodeString(host)
	if err != nil || len(bytes) != 4 && len(bytes) != 16 {
		return "", 0, fmt.Errorf("invalid socket IP")
	}
	// procfs writes each native-endian 32-bit word in hexadecimal.
	if binary.NativeEndian.Uint32([]byte{1, 0, 0, 0}) == 1 {
		for i := 0; i < len(bytes); i += 4 {
			bytes[i], bytes[i+1], bytes[i+2], bytes[i+3] = bytes[i+3], bytes[i+2], bytes[i+1], bytes[i]
		}
	}
	port, err := strconv.ParseUint(portText, 16, 16)
	if err != nil {
		return "", 0, err
	}
	return net.IP(bytes).String(), int(port), nil
}
