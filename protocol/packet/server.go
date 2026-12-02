//go:build with_gvisor

package packet

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
)

// The socket's protocol. A peer connects and sends the hello, "KPKT" and
// the version; the inbound answers with the same and the peer is live,
// the one whose packets the inbound takes and to which it sends, any
// peer before it closed. A connection closed before its hello changes
// nothing. Then each way, each IP packet is a frame: its length (2
// bytes, big-endian) and the packet.
const (
	helloMagic   = "KPKT"
	helloVersion = 1
	// helloTimeout is how long a connection has to send its hello.
	helloTimeout = 5 * time.Second
	// queueSize is how many frames wait for the peer; more are dropped,
	// as a link drops packets it cannot send.
	queueSize = 1024
)

var hello = append([]byte(helloMagic), helloVersion)

// server listens on the socket and serves its peers.
type server struct {
	path     string
	device   *device
	logger   log.ContextLogger
	listener *net.UnixListener
	// owner is the user the socket belongs to; only it and root may be
	// peers.
	owner  int
	access sync.Mutex
	conns  map[net.Conn]bool
	closed bool
	done   sync.WaitGroup
}

// listen listens on path, replacing a socket left there, readable and
// writable by its folder's owner alone (0600).
func listen(path string, device *device, logger log.ContextLogger) (*server, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, E.New("listen ", path, ": not a socket")
		}
		_ = os.Remove(path)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, E.Cause(err, "listen ", path)
	}
	listener.SetUnlinkOnClose(true)
	s := &server{path: path, device: device, logger: logger, listener: listener, owner: os.Getuid(), conns: map[net.Conn]bool{}}
	if err = os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, E.Cause(err, "chmod ", path)
	}
	if runtime.GOOS != "windows" {
		if uid, gid, ok := ownerOf(filepath.Dir(path)); ok {
			if err = os.Chown(path, uid, gid); err == nil {
				s.owner = uid
			} else if !os.IsPermission(err) {
				logger.Warn("chown ", path, ": ", err)
			}
		}
	}
	s.done.Add(1)
	go s.accept()
	return s, nil
}

func (s *server) accept() {
	defer s.done.Done()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			return
		}
		s.access.Lock()
		if s.closed {
			s.access.Unlock()
			conn.Close()
			return
		}
		s.conns[conn] = true
		s.access.Unlock()
		go s.serve(conn)
	}
}

// serve serves a peer from its hello until its connection ends.
func (s *server) serve(conn *net.UnixConn) {
	defer func() {
		s.access.Lock()
		delete(s.conns, conn)
		s.access.Unlock()
		conn.Close()
	}()
	if uid, ok := peerUID(conn); ok && uid != 0 && uid != s.owner {
		s.logger.Warn("refused peer of user ", uid)
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(helloTimeout))
	reader := bufio.NewReaderSize(conn, 64<<10)
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, hello) {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if _, err := conn.Write(hello); err != nil {
		return
	}
	p := newPeer(conn)
	s.device.setPeer(p)
	defer func() {
		s.device.dropPeer(p)
		p.close()
	}()
	var length [2]byte
	packet := make([]byte, maxPacket)
	for {
		if _, err := io.ReadFull(reader, length[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(reader, packet[:n]); err != nil {
			return
		}
		if n > int(s.device.mtu) {
			continue
		}
		s.device.deliver(append([]byte(nil), packet[:n]...))
	}
}

// Close stops listening, closes the peers and removes the socket.
func (s *server) Close() error {
	s.access.Lock()
	s.closed = true
	conns := s.conns
	s.conns = map[net.Conn]bool{}
	s.access.Unlock()
	err := s.listener.Close()
	for conn := range conns {
		conn.Close()
	}
	s.device.setPeer(nil)
	s.done.Wait()
	return err
}

// peer is a live peer: its frames wait in a queue its writer drains.
type peer struct {
	conn  net.Conn
	queue chan []byte
	done  chan struct{}
	once  sync.Once
}

func newPeer(conn net.Conn) *peer {
	p := &peer{conn: conn, queue: make(chan []byte, queueSize), done: make(chan struct{})}
	go p.write()
	return p
}

// enqueue queues a frame, dropping it when the queue is full.
func (p *peer) enqueue(frame []byte) {
	select {
	case p.queue <- frame:
	default:
	}
}

func (p *peer) write() {
	writer := bufio.NewWriterSize(p.conn, 64<<10)
	for {
		select {
		case <-p.done:
			return
		case frame := <-p.queue:
			if _, err := writer.Write(frame); err != nil {
				p.close()
				return
			}
			if len(p.queue) == 0 {
				if err := writer.Flush(); err != nil {
					p.close()
					return
				}
			}
		}
	}
}

func (p *peer) close() {
	p.once.Do(func() {
		close(p.done)
		p.conn.Close()
	})
}
