//go:build with_gvisor && linux

package packet

import (
	"net"

	"golang.org/x/sys/unix"
)

// becomeUser gives the calling thread, locked, the file system identity
// of uid and gid, which a bind creates its socket with.
func becomeUser(uid, gid int) error {
	if err := unix.Setfsgid(gid); err != nil {
		return err
	}
	return unix.Setfsuid(uid)
}

// becomeRoot gives the calling thread root's file system identity again.
func becomeRoot() error {
	if err := unix.Setfsuid(0); err != nil {
		return err
	}
	return unix.Setfsgid(0)
}

// peerUID is the user of conn's peer.
func peerUID(conn *net.UnixConn) (int, bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var uid int
	var ok bool
	_ = raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			uid, ok = int(cred.Uid), true
		}
	})
	return uid, ok
}
