package cli

import (
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os/user"
	"strconv"
	"time"

	"github.com/nostreka/wepwawet/internal/infra"
	"github.com/nostreka/wepwawet/internal/store"
	"golang.org/x/sys/unix"
)

// The release gateway and recovery seed run on the control plane itself,
// under separate accounts without user executor installations. The abstract
// socket carries observations only. It has no filesystem or TCP listener.
func listenInfraReceipts(db *store.Store, log *slog.Logger) func() {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@wepwawet.infra-receipts.v1", Net: "unix"})
	if err != nil {
		log.Warn("local infrastructure receipts unavailable")
		return func() {}
	}
	subjects := map[uint32]string{0: "root"}
	if operatorName := infra.Operator(); operatorName != "" {
		if operator, err := user.Lookup(operatorName); err == nil {
			if uid, err := strconv.ParseUint(operator.Uid, 10, 32); err == nil && uid != 0 {
				subjects[uint32(uid)] = operatorName
			}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.AcceptUnix()
			if err != nil {
				return
			}
			receiveInfra(conn, db, subjects)
		}
	}()
	return func() { l.Close(); <-done }
}

func receiveInfra(c *net.UnixConn, db *store.Store, subjects map[uint32]string) {
	defer c.Close()
	if c.SetDeadline(time.Now().Add(time.Second)) != nil {
		return
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	var cred *unix.Ucred
	if err = raw.Control(func(fd uintptr) { cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || cred == nil {
		return
	}
	subject, known := subjects[cred.Uid]
	if !known {
		return
	}
	body, err := io.ReadAll(io.LimitReader(c, (64<<10)+1))
	var e infra.Event
	if err != nil || len(body) > 64<<10 || json.Unmarshal(body, &e) != nil {
		return
	}
	if db.RecordLocalInfraEvent(subject, e) == nil {
		_, _ = io.WriteString(c, "OK")
	}
}
