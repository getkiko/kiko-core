//go:build with_gvisor

package packet

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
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
	// done counts the accept loop and the connections served.
	done sync.WaitGroup
}

// listening are the socket paths the process's packet inbounds listen on.
var listening struct {
	sync.Mutex
	paths map[string]bool
}

// replaceLeftover removes a socket left at path that nothing answers:
// dialling it is refused or finds nothing; it fails for anything else at
// the path, a socket that answers and any other dial error.
func replaceLeftover(path string) error {
	left, err := os.Lstat(path)
	if err != nil {
		return nil
	}
	if left.Mode()&os.ModeSocket == 0 {
		return E.New("not a socket")
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	switch {
	case err == nil:
		conn.Close()
		return E.New("the socket is in use")
	case errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT):
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	default:
		return E.Cause(err, "the socket left there")
	}
}

// listen listens on path, a socket in a real folder no other user may
// write to. Run as root, it binds as the folder's owner, so the socket is
// the owner's from the start and nothing is done to the path after it is
// bound; else it binds as the process's user. Its mode is the umask's:
// who may be a peer is told by the peer's user (the socket's owner or
// root). A socket left at the path is replaced when nothing answers it.
func listen(path string, device *device, logger log.ContextLogger) (*server, error) {
	path = filepath.Clean(path)
	folder := filepath.Dir(path)
	info, err := os.Lstat(folder)
	switch {
	case err != nil:
		return nil, E.Cause(err, "listen ", path)
	case !info.IsDir():
		return nil, E.New("listen ", path, ": ", folder, " is not a folder")
	case info.Mode().Perm()&0o022 != 0:
		return nil, E.New("listen ", path, ": ", folder, " is writable by other users")
	}
	listening.Lock()
	if listening.paths[path] {
		listening.Unlock()
		return nil, E.New("listen ", path, ": another packet inbound listens there")
	}
	if listening.paths == nil {
		listening.paths = map[string]bool{}
	}
	listening.paths[path] = true
	listening.Unlock()
	release := func() {
		listening.Lock()
		delete(listening.paths, path)
		listening.Unlock()
	}
	listener, owner, unlink, err := bindSocket(path, info)
	if err != nil {
		release()
		return nil, E.Cause(err, "listen ", path)
	}
	// A socket bound as the folder's owner stays when the inbound closes:
	// root removes nothing at the path, and the next start replaces it.
	listener.SetUnlinkOnClose(unlink)
	s := &server{path: path, device: device, logger: logger, listener: listener, owner: owner, conns: map[net.Conn]bool{}}
	s.done.Add(1)
	go s.accept()
	return s, nil
}

func (s *server) accept() {
	defer s.done.Done()
	backoff := 5 * time.Millisecond
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			s.access.Lock()
			closed := s.closed
			s.access.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of descriptors or the like: try again a little later.
			s.logger.Warn("accept: ", err)
			time.Sleep(backoff)
			backoff = min(backoff*2, time.Second)
			continue
		}
		backoff = 5 * time.Millisecond
		s.access.Lock()
		if s.closed {
			s.access.Unlock()
			conn.Close()
			return
		}
		s.conns[conn] = true
		s.done.Add(1)
		s.access.Unlock()
		go s.serve(conn)
	}
}

// serve serves a peer from its hello until its connection ends.
func (s *server) serve(conn *net.UnixConn) {
	defer s.done.Done()
	defer func() {
		s.access.Lock()
		delete(s.conns, conn)
		s.access.Unlock()
		conn.Close()
	}()
	// The peer's user must be known: the socket's owner or root.
	uid, ok := peerUID(conn)
	if !ok {
		s.logger.Warn("refused a peer whose user is unknown")
		return
	}
	if uid != 0 && uid != s.owner {
		s.logger.Warn("refused a peer of user ", uid)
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
	for {
		if _, err := io.ReadFull(reader, length[:]); err != nil {
			return
		}
		packet := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(reader, packet); err != nil {
			return
		}
		if len(packet) <= int(s.device.mtu) {
			s.device.deliver(packet)
		}
	}
}

// Close stops listening, closes the peers, waits for their connections
// to end and removes the socket.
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
	s.device.close()
	s.done.Wait()
	listening.Lock()
	delete(listening.paths, s.path)
	listening.Unlock()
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
