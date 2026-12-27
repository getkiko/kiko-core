package box_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

const refusedLocal = "refuses addresses of this computer"

func directLocalConfig(refuse bool) string {
	return `{
  "log": {"disabled": true},
  "dns": {
    "servers": [
      {"type": "hosts", "tag": "hosts", "predefined": {"loop.test": "127.0.0.1", "loop6.test": "::1"}}
    ],
    "final": "hosts"
  },
  "outbounds": [
    {"type": "direct", "tag": "d", "refuse_local": ` + strconv.FormatBool(refuse) + `, "domain_resolver": "hosts"}
  ],
  "route": {"final": "d"}
}`
}

// localAddresses are the addresses of this computer's interfaces, other
// than loopback.
func localAddresses(t *testing.T) []netip.Addr {
	t.Helper()
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	var addresses []netip.Addr
	for _, networkInterface := range interfaces {
		interfaceAddresses, addrErr := networkInterface.Addrs()
		require.NoError(t, addrErr)
		for _, address := range interfaceAddresses {
			prefix, isPrefix := address.(*net.IPNet)
			if !isPrefix || prefix.IP.IsLoopback() {
				continue
			}
			addr, _ := netip.AddrFromSlice(prefix.IP)
			addr = addr.Unmap()
			if addr.Is6() && addr.IsLinkLocalUnicast() {
				addr = addr.WithZone(networkInterface.Name)
			}
			addresses = append(addresses, addr)
		}
	}
	return addresses
}

func dialDirect(t *testing.T, outbound N.Dialer, destination M.Socksaddr) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, destination)
	if err == nil {
		conn.Close()
	}
	return err
}

func requireRefusedLocal(t *testing.T, outbound N.Dialer, destination M.Socksaddr) {
	t.Helper()
	err := dialDirect(t, outbound, destination)
	require.Error(t, err, destination.String())
	require.Contains(t, err.Error(), refusedLocal, destination.String())
}

func requireNotRefusedLocal(t *testing.T, outbound N.Dialer, destination M.Socksaddr) {
	t.Helper()
	err := dialDirect(t, outbound, destination)
	if err != nil {
		require.NotContains(t, err.Error(), refusedLocal, destination.String())
	}
}

func TestDirectRefuseLocal(t *testing.T) {
	echo := startEchoServer(t)
	_, portString, _ := net.SplitHostPort(echo)
	port, _ := strconv.Atoi(portString)
	ctx, instance := startLiveBox(t, directLocalConfig(true))
	outbound := dialer.NewDetour(instance.Outbound(), "d", true)
	// Loopback and unspecified, by name and by address.
	for _, destination := range []string{"loop.test", "loop6.test", "127.0.0.1", "127.1.2.3", "::ffff:127.0.0.1", "0.0.0.0", "::1", "::"} {
		requireRefusedLocal(t, outbound, M.ParseSocksaddrHostPort(destination, uint16(port)))
	}
	// Multicast.
	for _, destination := range []string{"224.0.0.251", "239.255.255.250", "ff02::fb"} {
		requireRefusedLocal(t, outbound, M.ParseSocksaddrHostPort(destination, 5353))
	}
	// Every interface address of this computer: LAN, bridges, tunnels, and
	// IPv6 link-local ones.
	local := localAddresses(t)
	t.Run("interfaces", func(t *testing.T) {
		if len(local) == 0 {
			t.Skip("no interface address but loopback")
		}
		for _, addr := range local {
			requireRefusedLocal(t, outbound, M.SocksaddrFrom(addr, uint16(port)))
		}
	})
	// UDP: an unconnected socket refuses each packet to this computer, as
	// net.PacketConn and as N.PacketConn.
	packetConn, err := outbound.ListenPacket(context.Background(), M.ParseSocksaddr("192.0.2.1:53"))
	require.NoError(t, err)
	defer packetConn.Close()
	_, err = packetConn.WriteTo([]byte("ping"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	require.ErrorContains(t, err, refusedLocal)
	// The outbound itself, without the detour's pinning wrapper.
	direct, _ := instance.Outbound().Outbound("d")
	directPacketConn, err := direct.ListenPacket(context.Background(), M.ParseSocksaddr("192.0.2.1:53"))
	require.NoError(t, err)
	defer directPacketConn.Close()
	natPacketConn, isPacketConn := directPacketConn.(N.PacketConn)
	require.True(t, isPacketConn)
	err = natPacketConn.WritePacket(buf.As([]byte("ping")), M.ParseSocksaddr("127.0.0.1:53"))
	require.ErrorContains(t, err, refusedLocal)
	// Reads take the read waiter that they take without refuse_local.
	readWaiter, _ := bufio.CreatePacketReadWaiter(natPacketConn)
	_, plainInstance := startLiveBox(t, directLocalConfig(false))
	plainDirect, _ := plainInstance.Outbound().Outbound("d")
	plainPacketConn, err := plainDirect.ListenPacket(context.Background(), M.ParseSocksaddr("192.0.2.1:53"))
	require.NoError(t, err)
	defer plainPacketConn.Close()
	plainReadWaiter, _ := bufio.CreatePacketReadWaiter(bufio.NewPacketConn(plainPacketConn))
	require.Equal(t, fmt.Sprintf("%T", plainReadWaiter), fmt.Sprintf("%T", readWaiter))
	_, err = outbound.ListenPacket(context.Background(), M.ParseSocksaddr("127.0.0.1:53"))
	require.ErrorContains(t, err, refusedLocal)
	// The router dials the outbound with the addresses it resolved, if any.
	networkDialer, isNetworkDialer := direct.(dialer.ParallelNetworkDialer)
	require.True(t, isNetworkDialer)
	loopback := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	for _, addresses := range [][]netip.Addr{nil, loopback} {
		for _, destination := range []string{"loop.test", "127.0.0.1"} {
			address := M.ParseSocksaddrHostPort(destination, uint16(port))
			_, err = networkDialer.DialParallelNetwork(context.Background(), N.NetworkTCP, address, addresses, nil, 0)
			require.ErrorContains(t, err, refusedLocal, destination)
			_, _, err = networkDialer.ListenSerialNetworkPacket(context.Background(), address, addresses, nil)
			require.ErrorContains(t, err, refusedLocal, destination)
		}
	}
	// Batch writes of such a connection check each packet too.
	batchPacketConn, _, err := networkDialer.ListenSerialNetworkPacket(context.Background(), M.ParseSocksaddr("192.0.2.1:53"), nil, nil)
	require.NoError(t, err)
	defer batchPacketConn.Close()
	batchWriter := bufio.NewPacketBatchWriter(bufio.NewPacketConn(batchPacketConn))
	err = batchWriter.WritePacketBatch([]*buf.Buffer{buf.As([]byte("ping"))}, []M.Socksaddr{M.ParseSocksaddr("127.0.0.1:53")})
	require.ErrorContains(t, err, refusedLocal)

	// Other hosts stay allowed: of the local network, link-local, public.
	for _, destination := range []string{"192.0.2.1", "169.254.77.77", "10.255.255.254", "100.127.255.254"} {
		addr := netip.MustParseAddr(destination)
		if !containsAddr(local, addr) {
			requireNotRefusedLocal(t, outbound, M.SocksaddrFrom(addr, 9))
		}
	}

	// An address that an interface gains later is refused; a link-local one
	// with a zone only on that interface.
	finder := service.FromContext[adapter.NetworkManager](ctx).InterfaceFinder()
	added := netip.MustParseAddr("192.0.2.77")
	linkLocal := netip.MustParseAddr("fe80::7:7")
	requireNotRefusedLocal(t, outbound, M.SocksaddrFrom(added, 9))
	finder.(*control.DefaultInterfaceFinder).UpdateInterfaces(append(append([]control.Interface(nil), finder.Interfaces()...), control.Interface{
		Index: 9999, Name: "test0", Addresses: []netip.Prefix{netip.PrefixFrom(added, 24), netip.PrefixFrom(linkLocal, 64)},
	}))
	eventuallyRefusedLocal(t, outbound, M.SocksaddrFrom(added, 9), true)
	for _, zone := range []string{"", "test0", "9999"} {
		requireRefusedLocal(t, outbound, M.SocksaddrFrom(linkLocal.WithZone(zone), 9))
	}
	// The same link-local address on another link is another host.
	requireNotRefusedLocal(t, outbound, M.SocksaddrFrom(linkLocal.WithZone("other0"), 9))
	// The interface monitor reads the interfaces with Update on network
	// changes: the injected interface is gone again.
	require.NoError(t, finder.Update())
	eventuallyRefusedLocal(t, outbound, M.SocksaddrFrom(added, 9), false)
}

// eventuallyRefusedLocal waits until dialing destination is refused, or is
// not: the interface finder's callbacks need not run synchronously.
func eventuallyRefusedLocal(t *testing.T, outbound N.Dialer, destination M.Socksaddr, refused bool) {
	t.Helper()
	require.Eventually(t, func() bool {
		err := dialDirect(t, outbound, destination)
		return (err != nil && strings.Contains(err.Error(), refusedLocal)) == refused
	}, 5*time.Second, 10*time.Millisecond, destination.String())
}

func containsAddr(addresses []netip.Addr, addr netip.Addr) bool {
	for _, it := range addresses {
		if it.WithZone("") == addr {
			return true
		}
	}
	return false
}

func TestDirectLocalAllowedByDefault(t *testing.T) {
	echo := startEchoServer(t)
	_, portString, _ := net.SplitHostPort(echo)
	port, _ := strconv.Atoi(portString)
	_, instance := startLiveBox(t, directLocalConfig(false))
	outbound := dialer.NewDetour(instance.Outbound(), "d", true)
	require.NoError(t, dialDirect(t, outbound, M.ParseSocksaddrHostPort("loop.test", uint16(port))))
	require.NoError(t, dialDirect(t, outbound, M.ParseSocksaddrHostPort("127.0.0.1", uint16(port))))
}

func TestLiveApplyDirectRefuseLocal(t *testing.T) {
	echo := startEchoServer(t)
	_, portString, _ := net.SplitHostPort(echo)
	port, _ := strconv.Atoi(portString)
	config := directLocalConfig(false)
	ctx, instance := startLiveBox(t, config)
	old, _ := instance.Outbound().Outbound("d")
	outbound := dialer.NewDetour(instance.Outbound(), "d", true)
	destination := M.ParseSocksaddrHostPort("loop.test", uint16(port))
	require.NoError(t, dialDirect(t, outbound, destination))
	result, err := applyLive(t, ctx, strings.Replace(config, `"refuse_local": false`, `"refuse_local": true`, 1))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	current, _ := instance.Outbound().Outbound("d")
	require.NotSame(t, old, current)
	requireRefusedLocal(t, outbound, destination)
	// The new outbound knows this computer's interface addresses.
	if local := localAddresses(t); len(local) > 0 {
		requireRefusedLocal(t, outbound, M.SocksaddrFrom(local[0], uint16(port)))
	}
}

// Connections routed to the outbound: the name resolved by the outbound,
// or by a resolve rule action before the outbound dials the addresses.
func TestDirectRefuseLocalRouted(t *testing.T) {
	echo := startEchoServer(t)
	_, port, _ := net.SplitHostPort(echo)
	for _, rules := range []string{`[]`, `[{"action": "resolve"}]`} {
		proxyPort := freePort(t)
		config := withInbounds(directLocalConfig(true), mixedInbound("in", proxyPort, ""))
		config = strings.Replace(config, `"route": {"final": "d"}`, `"route": {"rules": `+rules+`, "final": "d"}`, 1)
		_, _ = startLiveBox(t, config)
		conn := connectThrough(t, proxyPort, "loop.test:"+port)
		require.NotNil(t, conn, rules)
		// The refusal may close the tunnel before this write.
		_, _ = conn.Write([]byte("ping"))
		require.NotContains(t, readUntilClosed(t, conn), "ping", rules)
		conn.Close()
	}
}
