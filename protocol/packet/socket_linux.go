//go:build with_gvisor && linux

package packet

import (
	"net"

	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

// becomeUser gives the calling thread, locked, the file system identity
// of uid and gid, which a bind creates its socket with, and checks that
// it has it; restore gives the thread the identity it had back.
func becomeUser(uid, gid int) (restore func() error, err error) {
	previousGID, err := unix.SetfsgidRetGid(gid)
	if err != nil {
		return nil, err
	}
	previousUID, err := unix.SetfsuidRetUid(uid)
	restore = func() error {
		if _, err := unix.SetfsuidRetUid(previousUID); err != nil {
			return err
		}
		if _, err := unix.SetfsgidRetGid(previousGID); err != nil {
			return err
		}
		// Asking with -1 changes nothing and tells the identity now.
		if now, _ := unix.SetfsuidRetUid(-1); now != previousUID {
			return E.New("file system user still ", now)
		}
		if now, _ := unix.SetfsgidRetGid(-1); now != previousGID {
			return E.New("file system group still ", now)
		}
		return nil
	}
	if err != nil {
		return restore, err
	}
	if now, _ := unix.SetfsuidRetUid(-1); now != uid {
		return restore, E.New("file system user is ", now, ", not ", uid)
	}
	if now, _ := unix.SetfsgidRetGid(-1); now != gid {
		return restore, E.New("file system group is ", now, ", not ", gid)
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
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			uid, ok = int(cred.Uid), true
		}
	})
	return uid, ok
}
