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
	_ ParallelInterfaceDialer = (*addressRefusingDialer)(nil)
	_ N.NetPacketConn         = (*addressRefusingPacketConn)(nil)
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
	dialer ParallelInterfaceDialer
	refuse func(addr netip.Addr) bool
}

func newAddressRefusingDialer(dialer ParallelInterfaceDialer, refuse func(addr netip.Addr) bool) *addressRefusingDialer {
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

func (d *addressRefusingDialer) DialParallelInterface(ctx context.Context, network string, destination M.Socksaddr, strategy *C.NetworkStrategy, interfaceType []C.InterfaceType, fallbackInterfaceType []C.InterfaceType, fallbackDelay time.Duration) (net.Conn, error) {
	err := d.check(destination)
	if err != nil {
		return nil, err
	}
	return d.dialer.DialParallelInterface(ctx, network, destination, strategy, interfaceType, fallbackInterfaceType, fallbackDelay)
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

func (d *addressRefusingDialer) ListenSerialInterfacePacket(ctx context.Context, destination M.Socksaddr, strategy *C.NetworkStrategy, interfaceType []C.InterfaceType, fallbackInterfaceType []C.InterfaceType, fallbackDelay time.Duration) (net.PacketConn, error) {
	if destination.Addr.IsValid() {
		err := d.check(destination)
		if err != nil {
			return nil, err
		}
	}
	conn, err := d.dialer.ListenSerialInterfacePacket(ctx, destination, strategy, interfaceType, fallbackInterfaceType, fallbackDelay)
	if err != nil {
		return nil, err
	}
	return newAddressRefusingPacketConn(conn, d), nil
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
