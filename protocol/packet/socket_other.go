//go:build with_gvisor && !darwin && !linux

package packet

import (
	"net"
	"os"
)

// supported is false: the platform does not tell a socket peer's user,
// which the inbound requires.
const supported = false

func bindSocket(string, os.FileInfo) (*net.UnixListener, int, bool, error) {
	return nil, 0, false, errUnsupported
}

func peerUID(*net.UnixConn) (int, bool) { return 0, false }
