//go:build with_gvisor

package box_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/require"
)

// packetPeer is the far end of a packet inbound: a gVisor stack at
// 10.9.0.2 whose link is the inbound's socket.
type packetPeer struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	conn   net.Conn
	closed chan struct{}
}

// dialPacket connects a peer to the packet inbound at path and sends the
// hello.
func dialPacket(t *testing.T, path string) *packetPeer {
	t.Helper()
	conn, err := net.Dial("unix", path)
	require.NoError(t, err)
	_, err = conn.Write([]byte("KPKT\x01"))
	require.NoError(t, err)
	ack := make([]byte, 5)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = io.ReadFull(conn, ack)
	require.NoError(t, err)
	require.Equal(t, "KPKT\x01", string(ack))
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	link := channel.New(512, 1500, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	require.Nil(t, s.CreateNIC(1, link))
	require.Nil(t, s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 9, 0, 2}), PrefixLen: 24}}, stack.AddressProperties{}))
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	p := &packetPeer{stack: s, link: link, conn: conn, closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	var writes sync.Mutex
	go func() {
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := stack.PayloadSince(pkt.NetworkHeader())
			data := view.AsSlice()
			frame := make([]byte, 2+len(data))
			binary.BigEndian.PutUint16(frame, uint16(len(data)))
			copy(frame[2:], data)
			view.Release()
			pkt.DecRef()
			writes.Lock()
			_, _ = conn.Write(frame)
			writes.Unlock()
		}
	}()
	go func() {
		defer close(p.closed)
		defer cancel()
		var length [2]byte
		for {
			if _, err := io.ReadFull(conn, length[:]); err != nil {
				return
			}
			packet := make([]byte, binary.BigEndian.Uint16(length[:]))
			if _, err := io.ReadFull(conn, packet); err != nil {
				return
			}
			link.InjectInbound(ipv4.ProtocolNumber, stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)}))
		}
	}()
	t.Cleanup(func() {
		conn.Close()
		cancel()
		s.Close()
	})
	return p
}

// echo connects through the peer to address and checks an echo.
func (p *packetPeer) echo(t *testing.T, address [4]byte, port uint16) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, p.stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address), Port: port}, ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	reply := make([]byte, 4)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "ping", string(reply))
}

// packetSocket is a socket path in a short temporary folder: a unix
// socket's path is limited to about 100 bytes.
func packetSocket(t *testing.T) string {
	dir, err := os.MkdirTemp("/tmp", "pkt")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "kiko.sock")
}

func packetInbound(path string) string {
	return `{"type": "packet", "tag": "pkt", "listen": "` + path + `", "address": ["10.9.0.1/24"]}`
}

// packetConfig routes 198.18.5.5 to the echo server at 127.0.0.1, refuses
// 198.51.100.8 before any sniffing and 198.51.100.7 after it (as Kiko
// orders a virtual machine's rule), and answers DNS for probe.test with
// NXDOMAIN.
func packetConfig(echoPort string, inbounds ...string) string {
	return `{
  "log": {"disabled": true},
  "dns": {
    "servers": [{"type": "local", "tag": "dns-local"}],
    "rules": [
      {"domain": ["probe.test"], "action": "predefined", "rcode": "NXDOMAIN"},
      {"domain": ["big.test"], "action": "predefined", "answer": [` + bigAnswer() + `]}
    ],
    "final": "dns-local"
  },
  "inbounds": [` + strings.Join(inbounds, ",") + `],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [
      {"ip_cidr": ["198.51.100.8/32"], "action": "reject"},
      {"action": "sniff"},
      {"protocol": "dns", "action": "hijack-dns"},
      {"ip_cidr": ["198.51.100.7/32"], "action": "reject"},
      {"ip_cidr": ["198.18.5.5/32"], "action": "route", "outbound": "direct", "override_address": "127.0.0.1", "override_port": ` + echoPort + `}
    ],
    "final": "direct"
  }
}`
}

func echoPort(t *testing.T) string {
	address := startEchoServer(t)
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	return port
}

// A peer's TCP flows go through the router; DNS to any address is
// sniffed and answered by the router; a refused destination gets a
// reset at once when refused before any sniffing (a TCP flow is judged
// on its SYN); refused after sniffing, the connection the stack accepted
// for the sniff closes, as a TUN inbound's does.
func TestPacketInbound(t *testing.T) {
	path := packetSocket(t)
	startLiveBox(t, packetConfig(echoPort(t), packetInbound(path)))
	// The socket is the user's that made it (not root here); who may be a
	// peer is told by the peer's user.
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSocket)
	require.Equal(t, uint32(os.Getuid()), info.Sys().(*syscall.Stat_t).Uid)

	p := dialPacket(t, path)
	p.echo(t, [4]byte{198, 18, 5, 5}, 7)

	udpConn, err := gonet.DialUDP(p.stack, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 9, 0, 53}), Port: 53}, ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()
	query := new(dns.Msg)
	query.SetQuestion("probe.test.", dns.TypeA)
	raw, err := query.Pack()
	require.NoError(t, err)
	_, err = udpConn.Write(raw)
	require.NoError(t, err)
	require.NoError(t, udpConn.SetReadDeadline(time.Now().Add(5*time.Second)))
	answer := make([]byte, 512)
	n, err := udpConn.Read(answer)
	require.NoError(t, err)
	var response dns.Msg
	require.NoError(t, response.Unpack(answer[:n]))
	require.Equal(t, dns.RcodeNameError, response.Rcode)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	_, err = gonet.DialContextTCP(ctx, p.stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 8}), Port: 80}, ipv4.ProtocolNumber)
	require.Error(t, err)
	require.False(t, errors.Is(err, context.DeadlineExceeded), err)
	require.Less(t, time.Since(started), 4*time.Second)
	require.Contains(t, err.Error(), "refused")

	sniffed, err := gonet.DialContextTCP(ctx, p.stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 7}), Port: 80}, ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer sniffed.Close()
	require.NoError(t, sniffed.SetReadDeadline(time.Now().Add(5*time.Second)))
	started = time.Now()
	_, err = sniffed.Read(make([]byte, 16))
	require.Error(t, err)
	require.False(t, errors.Is(err, os.ErrDeadlineExceeded), err)
	require.Less(t, time.Since(started), 4*time.Second)
}

// One peer is live: a new one after its hello takes over and the one
// before is closed; a connection closed before its hello changes nothing.
func TestPacketInboundOnePeer(t *testing.T) {
	path := packetSocket(t)
	startLiveBox(t, packetConfig(echoPort(t), packetInbound(path)))
	first := dialPacket(t, path)
	first.echo(t, [4]byte{198, 18, 5, 5}, 7)

	probe, err := net.Dial("unix", path)
	require.NoError(t, err)
	probe.Close()
	half, err := net.Dial("unix", path)
	require.NoError(t, err)
	_, _ = half.Write([]byte("KP"))
	half.Close()
	first.echo(t, [4]byte{198, 18, 5, 5}, 7)

	second := dialPacket(t, path)
	select {
	case <-first.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the first peer stays open")
	}
	second.echo(t, [4]byte{198, 18, 5, 5}, 7)

	bad, err := net.Dial("unix", path)
	require.NoError(t, err)
	defer bad.Close()
	_, _ = bad.Write([]byte("XXXX\x01"))
	require.NoError(t, bad.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = bad.Read(make([]byte, 5))
	require.Error(t, err)
	second.echo(t, [4]byte{198, 18, 5, 5}, 7)
}

// A live apply adds the inbound, leaves it running when unchanged and
// removes it with its socket and peers.
func TestPacketInboundLive(t *testing.T) {
	path := packetSocket(t)
	port := echoPort(t)
	ctx, instance := startLiveBox(t, packetConfig(port))
	result, err := applyLive(t, ctx, packetConfig(port, packetInbound(path)))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	added, loaded := instance.Inbound().Get("pkt")
	require.True(t, loaded)
	p := dialPacket(t, path)
	p.echo(t, [4]byte{198, 18, 5, 5}, 7)

	result, err = applyLive(t, ctx, packetConfig(port, packetInbound(path)))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	same, _ := instance.Inbound().Get("pkt")
	require.Same(t, added, same)
	p.echo(t, [4]byte{198, 18, 5, 5}, 7)

	result, err = applyLive(t, ctx, packetConfig(port))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	_, loaded = instance.Inbound().Get("pkt")
	require.False(t, loaded)
	select {
	case <-p.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the peer stays open")
	}
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err), err)
}

// bigAnswer is a DNS answer of about 2.5 KB, more than one packet holds.
func bigAnswer() string {
	var records []string
	for i := range 12 {
		records = append(records, `"big.test. IN TXT \"`+strings.Repeat(string(rune('a'+i)), 200)+`\""`)
	}
	return strings.Join(records, ",")
}

// A reply larger than the MTU reaches the peer in IPv4 fragments.
func TestPacketInboundFragments(t *testing.T) {
	path := packetSocket(t)
	startLiveBox(t, packetConfig(echoPort(t), packetInbound(path)))
	p := dialPacket(t, path)
	udpConn, err := gonet.DialUDP(p.stack, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 9, 0, 53}), Port: 53}, ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer udpConn.Close()
	query := new(dns.Msg)
	query.SetQuestion("big.test.", dns.TypeTXT)
	query.SetEdns0(4096, false)
	raw, err := query.Pack()
	require.NoError(t, err)
	_, err = udpConn.Write(raw)
	require.NoError(t, err)
	require.NoError(t, udpConn.SetReadDeadline(time.Now().Add(5*time.Second)))
	answer := make([]byte, 8192)
	n, err := udpConn.Read(answer)
	require.NoError(t, err)
	require.Greater(t, n, 1500)
	var response dns.Msg
	require.NoError(t, response.Unpack(answer[:n]))
	require.Len(t, response.Answer, 12)
}

// The socket's folder must be a real folder no other user writes to; a
// link at the socket's path, or a socket still answering, is refused.
func TestPacketInboundListenPath(t *testing.T) {
	start := func(path string) error {
		ctx := include.Context(context.Background())
		options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(packetConfig("1", packetInbound(path))))
		require.NoError(t, err)
		instance, err := box.New(box.Options{Context: ctx, Options: options})
		if err != nil {
			return err
		}
		defer instance.Close()
		return instance.Start()
	}
	dir, err := os.MkdirTemp("/tmp", "pkt")
	require.NoError(t, err)
	defer os.RemoveAll(dir)

	real := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(real, 0o700))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(real, link))
	require.ErrorContains(t, start(filepath.Join(link, "kiko.sock")), "not a folder")

	victim := filepath.Join(dir, "victim")
	require.NoError(t, os.WriteFile(victim, []byte("x"), 0o644))
	require.NoError(t, os.Symlink(victim, filepath.Join(real, "kiko.sock")))
	require.ErrorContains(t, start(filepath.Join(real, "kiko.sock")), "not a socket")
	info, err := os.Stat(victim)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	require.NoError(t, os.Remove(filepath.Join(real, "kiko.sock")))

	open := filepath.Join(dir, "open")
	require.NoError(t, os.Mkdir(open, 0o777))
	require.NoError(t, os.Chmod(open, 0o777))
	require.ErrorContains(t, start(filepath.Join(open, "kiko.sock")), "writable by other users")

	busy, err := net.Listen("unix", filepath.Join(real, "kiko.sock"))
	require.NoError(t, err)
	require.ErrorContains(t, start(filepath.Join(real, "kiko.sock")), "in use")
	busy.(*net.UnixListener).SetUnlinkOnClose(false)
	busy.Close()
	// A socket left behind that no longer answers is replaced.
	require.NoError(t, start(filepath.Join(real, "kiko.sock")))

	// Two packet inbounds on one socket, an IPv6 address under 1280.
	path := filepath.Join(real, "kiko.sock")
	twice := strings.Replace(packetConfig("1", packetInbound(path), packetInbound(path)), `"tag": "pkt"`, `"tag": "pkt2"`, 1)
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(twice))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	err = instance.Start()
	instance.Close()
	require.Error(t, err)
	small := strings.Replace(packetInbound(path), `"address": ["10.9.0.1/24"]`, `"address": ["fd00::1/64"], "mtu": 1200`, 1)
	options, err = json.UnmarshalExtendedContext[option.Options](ctx, []byte(packetConfig("1", small)))
	require.NoError(t, err)
	_, err = box.New(box.Options{Context: ctx, Options: options})
	require.ErrorContains(t, err, "1280")
}
