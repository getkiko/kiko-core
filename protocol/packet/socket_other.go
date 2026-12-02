//go:build with_gvisor && !darwin && !linux

package packet

import (
	"net"
	"os"
)

// supported is false: the platform does not tell a socket peer's user,
// which the inbound requires.
const supported = false

func bindSocket(string) (*net.UnixListener, error) { return nil, errUnsupported }

func secureSocket(string, int, int) error { return errUnsupported }

func peerUID(*net.UnixConn) (int, bool) { return 0, false }

func ownerOf(os.FileInfo) (int, int, bool) { return 0, 0, false }
