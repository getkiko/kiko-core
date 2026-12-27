package dialer

import (
	"context"
	"net"
	"net/netip"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	_ ParallelNetworkDialer = (*addressRefusingDialer)(nil)
	_ N.NetPacketConn       = (*addressRefusingPacketConn)(nil)
)

// IsLoopbackOrUnspecified reports whether addr is in 127.0.0.0/8, 0.0.0.0/8,
// ::1/128 or ::/128, IPv4-mapped forms included.
func IsLoopbackOrUnspecified(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.Is4() {
		first := addr.As4()[0]
		return first == 127 || first == 0
	}
	return addr.IsLoopback() || addr.IsUnspecified()
}

// addressRefusingDialer refuses destinations for which refuse is true. It
// sits under the resolving dialer, so it sees the addresses that names
// resolved to; a name reaching it unresolved is refused.
type addressRefusingDialer struct {
	dialer ParallelNetworkDialer
	refuse func(addr netip.Addr) bool
}

func newAddressRefusingDialer(dialer ParallelNetworkDialer, refuse func(addr netip.Addr) bool) *addressRefusingDialer {
	return &addressRefusingDialer{dialer: dialer, refuse: refuse}
}

func (d *addressRefusingDialer) check(destination M.Socksaddr) error {
	if !destination.Addr.IsValid() {
		return E.New("refused connection to unresolved ", destination, ": the outbound refuses addresses of this computer")
	}
	if d.refuse(destination.Addr) {
		return E.New("refused connection to ", destination.Addr, ": the outbound refuses addresses of this computer")
	}
	return nil
}

func (d *addressRefusingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	err := d.check(destination)
	if err != nil {
		return nil, err
	}
	return d.dialer.DialContext(ctx, network, destination)
}

// allowed returns the addresses out of destinationAddresses that are not
// refused, and why the others are.
func (d *addressRefusingDialer) allowed(destination M.Socksaddr, destinationAddresses []netip.Addr) ([]netip.Addr, []error) {
	var (
		addresses []netip.Addr
		refused   []error
	)
	for _, address := range destinationAddresses {
		err := d.check(M.SocksaddrFrom(address, destination.Port))
		if err != nil {
			refused = append(refused, err)
			continue
		}
		addresses = append(addresses, address)
	}
	return addresses, refused
}

func (d *addressRefusingDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	if len(destinationAddresses) == 0 {
		destinationAddresses = []netip.Addr{destination.Addr}
	}
	addresses, refused := d.allowed(destination, destinationAddresses)
	if len(addresses) == 0 {
		return nil, E.Errors(refused...)
	}
	conn, err := d.dialer.DialParallelNetwork(ctx, network, destination, addresses, strategy, fallbackDelay)
	if err != nil {
		return nil, E.Errors(append(refused, err)...)
	}
	return conn, nil
}

func (d *addressRefusingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if destination.Addr.IsValid() {
		err := d.check(destination)
		if err != nil {
			return nil, err
		}
	}
	conn, err := d.dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return newAddressRefusingPacketConn(conn, d), nil
}

func (d *addressRefusingDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	if len(destinationAddresses) == 0 && destination.Addr.IsValid() {
		destinationAddresses = []netip.Addr{destination.Addr}
	}
	addresses, refused := d.allowed(destination, destinationAddresses)
	if len(refused) > 0 && len(addresses) == 0 {
		return nil, netip.Addr{}, E.Errors(refused...)
	}
	conn, destinationAddress, err := d.dialer.ListenSerialNetworkPacket(ctx, destination, addresses, strategy)
	if err != nil {
		return nil, netip.Addr{}, E.Errors(append(refused, err)...)
	}
	return newAddressRefusingPacketConn(conn, d), destinationAddress, nil
}

func (d *addressRefusingDialer) Upstream() any {
	return d.dialer
}

// addressRefusingPacketConn checks each packet: an unconnected socket sends
// to any destination. Reads go to the socket's own read waiters; writes
// stay here.
type addressRefusingPacketConn struct {
	N.NetPacketConn
	dialer *addressRefusingDialer
}

func newAddressRefusingPacketConn(conn net.PacketConn, dialer *addressRefusingDialer) *addressRefusingPacketConn {
	return &addressRefusingPacketConn{bufio.NewPacketConn(conn), dialer}
}

func (c *addressRefusingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	err := c.dialer.check(M.SocksaddrFromNet(addr))
	if err != nil {
		return 0, err
	}
	return c.NetPacketConn.WriteTo(p, addr)
}

func (c *addressRefusingPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	err := c.dialer.check(destination)
	if err != nil {
		buffer.Release()
		return err
	}
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *addressRefusingPacketConn) Upstream() any {
	return c.NetPacketConn
}

func (c *addressRefusingPacketConn) ReaderReplaceable() bool {
	return true
}
