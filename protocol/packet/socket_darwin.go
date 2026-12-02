//go:build with_gvisor && darwin

package packet

import (
	"net"

	"golang.org/x/sys/unix"
)

// kauthNone undoes a thread's identity (KAUTH_UID_NONE, KAUTH_GID_NONE).
const kauthNone = ^uint32(0) - 100

// becomeUser gives the calling thread, locked, the identity of uid and
// gid (pthread_setugid_np's settid), and restore gives it the process's
// back.
func becomeUser(uid, gid int) (restore func() error, err error) {
	restore = func() error {
		if _, _, errno := unix.Syscall(unix.SYS_SETTID, uintptr(kauthNone), uintptr(kauthNone), 0); errno != 0 {
			return errno
		}
		return nil
	}
	if _, _, errno := unix.Syscall(unix.SYS_SETTID, uintptr(uid), uintptr(gid), 0); errno != 0 {
		return nil, errno
	}
	return restore, nil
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
		if cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED); err == nil {
			uid, ok = int(cred.Uid), true
		}
	})
	return uid, ok
}
