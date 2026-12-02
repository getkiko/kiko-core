//go:build with_gvisor && (darwin || linux)

package packet

import (
	"net"
	"os"
	"sync"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

// supported reports whether the platform has the packet inbound: it
// knows a socket peer's user.
const supported = true

// umask guards the process's umask while a socket is made.
var umask sync.Mutex

// bindSocket listens on path, the socket made readable and writable by
// its owner alone (0600) from the start.
func bindSocket(path string) (*net.UnixListener, error) {
	umask.Lock()
	old := syscall.Umask(0o177)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	umask.Unlock()
	return listener, err
}

// secureSocket makes the socket at path, the one just bound, 0600 and
// gives it to uid and gid (not when -1), without following a link; it
// fails when what is at path is no socket or changed meanwhile.
func secureSocket(path string, uid, gid int) error {
	before, err := socketAt(path)
	if err != nil {
		return err
	}
	if err = chmodNoFollow(path); err != nil {
		return err
	}
	if uid >= 0 {
		if err = os.Lchown(path, uid, gid); err != nil {
			return err
		}
	}
	after, err := socketAt(path)
	if err != nil {
		return err
	}
	if after.Dev != before.Dev || after.Ino != before.Ino || after.Mode&0o777 != 0o600 ||
		uid >= 0 && int(after.Uid) != uid {
		return E.New("the socket changed while it was made")
	}
	return nil
}

// socketAt is the socket at path, not following a link.
func socketAt(path string) (*syscall.Stat_t, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSocket == 0 {
		return nil, E.New(path, " is not a socket")
	}
	return stat, nil
}

// ownerOf is the user and group a folder's info belongs to.
func ownerOf(info os.FileInfo) (int, int, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(stat.Uid), int(stat.Gid), true
}
