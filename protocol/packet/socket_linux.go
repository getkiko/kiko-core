//go:build with_gvisor && linux

package packet

import (
	"net"

	"golang.org/x/sys/unix"
)

// chmodNoFollow leaves the mode the umask gave the socket (0600): Linux
// cannot change a link's mode, and secureSocket checks it.
func chmodNoFollow(string) error { return nil }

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
