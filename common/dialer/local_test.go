package dialer

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestIsLoopbackOrUnspecified(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "127.255.255.254", "0.0.0.0", "0.1.2.3", "::1", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0"} {
		require.True(t, IsLoopbackOrUnspecified(netip.MustParseAddr(address)), address)
	}
	// Local networks, link-local and public addresses stay allowed.
	for _, address := range []string{"192.168.1.1", "10.0.0.1", "172.16.0.1", "169.254.1.1", "8.8.8.8", "1.0.0.1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:192.168.1.1"} {
		require.False(t, IsLoopbackOrUnspecified(netip.MustParseAddr(address)), address)
	}
}

// recordingNetworkDialer records the addresses it is asked to dial and
// listens on real sockets.
type recordingNetworkDialer struct {
	addresses [][]netip.Addr
}

func (d *recordingNetworkDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.DialParallelNetwork(ctx, network, destination, []netip.Addr{destination.Addr}, nil, 0)
}

func (d *recordingNetworkDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

func (d *recordingNetworkDialer) DialParallelNetwork(_ context.Context, _ string, _ M.Socksaddr, addresses []netip.Addr, _ *C.NetworkStrategy, _ time.Duration) (net.Conn, error) {
	d.addresses = append(d.addresses, addresses)
	conn, _ := net.Pipe()
	return conn, nil
}

func (d *recordingNetworkDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr, _ *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	d.addresses = append(d.addresses, addresses)
	conn, err := d.ListenPacket(ctx, destination)
	return conn, firstAddress(addresses), err
}

func firstAddress(addresses []netip.Addr) netip.Addr {
	if len(addresses) == 0 {
		return netip.Addr{}
	}
	return addresses[0]
}

const refusedByOutbound = "refuses addresses of this computer"

// The dials with resolved addresses pass on only those that are not
// refused, and fail when none is left.
func TestAddressRefusingDialerNetworkDials(t *testing.T) {
	loopback, remote := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")
	named := M.ParseSocksaddr("mixed.test:443")
	for _, test := range []struct {
		name        string
		destination M.Socksaddr
		addresses   []netip.Addr
		allowed     []netip.Addr
	}{
		{"mixed", named, []netip.Addr{loopback, remote}, []netip.Addr{remote}},
		{"allowed", named, []netip.Addr{remote}, []netip.Addr{remote}},
		{"all refused", named, []netip.Addr{loopback, netip.MustParseAddr("::1")}, nil},
		{"mapped", named, []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}, nil},
		{"address only", M.SocksaddrFrom(remote, 443), nil, []netip.Addr{remote}},
		{"refused address only", M.SocksaddrFrom(loopback, 443), nil, nil},
	} {
		upstream := &recordingNetworkDialer{}
		dialer := newAddressRefusingDialer(upstream, IsLoopbackOrUnspecified)
		conn, err := dialer.DialParallelNetwork(context.Background(), N.NetworkTCP, test.destination, test.addresses, nil, 0)
		packetConn, address, packetErr := dialer.ListenSerialNetworkPacket(context.Background(), test.destination, test.addresses, nil)
		if test.allowed == nil {
			require.ErrorContains(t, err, refusedByOutbound, test.name)
			require.ErrorContains(t, packetErr, refusedByOutbound, test.name)
			require.Empty(t, upstream.addresses, test.name)
			continue
		}
		require.NoError(t, err, test.name)
		require.NoError(t, packetErr, test.name)
		conn.Close()
		packetConn.Close()
		require.Equal(t, remote, address, test.name)
		require.Equal(t, [][]netip.Addr{test.allowed, test.allowed}, upstream.addresses, test.name)
	}
	// A name nobody resolved is refused, not left to the system.
	dialer := newAddressRefusingDialer(&recordingNetworkDialer{}, IsLoopbackOrUnspecified)
	_, err := dialer.DialParallelNetwork(context.Background(), N.NetworkTCP, named, nil, nil, 0)
	require.ErrorContains(t, err, refusedByOutbound)
}

// Batch writes reach the socket through the check of each packet: the
// batch writer of the socket below must not be found.
func TestAddressRefusingPacketConnBatchWrites(t *testing.T) {
	receiver, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer receiver.Close()
	local := M.SocksaddrFromNet(receiver.LocalAddr())
	dialer := newAddressRefusingDialer(&recordingNetworkDialer{}, IsLoopbackOrUnspecified)
	listeners := map[string]func() (net.PacketConn, error){
		"ListenPacket": func() (net.PacketConn, error) {
			return dialer.ListenPacket(context.Background(), M.ParseSocksaddr("192.0.2.1:53"))
		},
		"ListenSerialNetworkPacket": func() (net.PacketConn, error) {
			conn, _, listenErr := dialer.ListenSerialNetworkPacket(context.Background(), M.ParseSocksaddr("192.0.2.1:53"), nil, nil)
			return conn, listenErr
		},
	}
	for name, listen := range listeners {
		conn, listenErr := listen()
		require.NoError(t, listenErr, name)
		packetConn := bufio.NewPacketConn(conn)
		_, created := bufio.CreatePacketBatchWriter(packetConn)
		require.False(t, created, name)
		_, created = bufio.CreateConnectedPacketBatchWriter(packetConn)
		require.False(t, created, name)
		err = bufio.NewPacketBatchWriter(packetConn).WritePacketBatch([]*buf.Buffer{buf.As([]byte("ping"))}, []M.Socksaddr{local})
		require.ErrorContains(t, err, refusedByOutbound, name)
		_, err = conn.WriteTo([]byte("ping"), receiver.LocalAddr())
		require.ErrorContains(t, err, refusedByOutbound, name)
		conn.Close()
	}
	require.NoError(t, receiver.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, _, err = receiver.ReadFrom(make([]byte, 16))
	require.Error(t, err, "a refused packet arrived")
}
