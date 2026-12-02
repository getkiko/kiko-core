//go:build with_gvisor && (darwin || linux)

package packet

import (
	"net"
	"os"
	"runtime"
	"syscall"
)

// supported reports whether the platform has the packet inbound: it
// knows a socket peer's user.
const supported = true

// bindIdentity is the user and group a process of effective user euid
// binds a socket in a folder of folderUID and folderGID as: root binds as
// the folder's owner, so that the socket is the owner's from the start
// and nothing is done to its path afterwards; any other user, or root in
// root's folder, binds as itself (as false).
func bindIdentity(euid, folderUID, folderGID int) (uid, gid int, as bool) {
	if euid != 0 || folderUID == 0 {
		return 0, 0, false
	}
	return folderUID, folderGID, true
}

// bindSocket listens on path in folder, as bindIdentity says, and is the
// user the socket belongs to. The socket's mode is the process's umask's;
// the peers are told by their user, which must be that one or root.
func bindSocket(path string, folder os.FileInfo) (*net.UnixListener, int, error) {
	euid := os.Geteuid()
	uid, gid, as := 0, 0, false
	if stat, ok := folder.Sys().(*syscall.Stat_t); ok {
		uid, gid, as = bindIdentity(euid, int(stat.Uid), int(stat.Gid))
	}
	if !as {
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		return listener, euid, err
	}
	type result struct {
		listener *net.UnixListener
		err      error
	}
	done := make(chan result, 1)
	go func() {
		// The thread takes the folder owner's identity for the bind
		// alone; a thread that cannot become root again is left locked,
		// so that it ends with the goroutine.
		runtime.LockOSThread()
		if err := becomeUser(uid, gid); err != nil {
			if becomeRoot() == nil {
				runtime.UnlockOSThread()
			}
			done <- result{err: err}
			return
		}
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if rootErr := becomeRoot(); rootErr != nil {
			if listener != nil {
				listener.Close()
			}
			done <- result{err: rootErr}
			return
		}
		runtime.UnlockOSThread()
		done <- result{listener, err}
	}()
	r := <-done
	return r.listener, uid, r.err
}
