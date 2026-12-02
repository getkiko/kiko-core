//go:build with_gvisor && !darwin && !linux

package packet

import "net"

// peerUID is unknown here: any peer the socket's permissions let in may
// connect.
func peerUID(*net.UnixConn) (int, bool) { return 0, false }

// ownerOf is unknown here.
func ownerOf(string) (int, int, bool) { return 0, 0, false }
