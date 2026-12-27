package direct

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/ping"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.DirectOutboundOptions](registry, C.TypeDirect, NewOutbound)
}

var (
	_ N.ParallelDialer                   = (*Outbound)(nil)
	_ dialer.ParallelNetworkDialer       = (*Outbound)(nil)
	_ dialer.PacketDialerWithDestination = (*Outbound)(nil)
	_ dialer.DirectDialer                = (*Outbound)(nil)
	_ adapter.FlowOutbound               = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener    = (*Outbound)(nil)
)

type parallelResolveDialer interface {
	dialer.ParallelNetworkDialer
	dialer.PacketDialerWithDestination
}

type Outbound struct {
	outbound.Adapter
	ctx            context.Context
	logger         logger.ContextLogger
	network        adapter.NetworkManager
	dialer         parallelResolveDialer
	domainStrategy C.DomainStrategy
	isEmpty        bool
	refuseLocal    bool
	// localAddresses are the addresses of this computer's interfaces;
	// link-local IPv6 ones also with the interface's name and index as zone.
	localAddresses common.TypedValue[map[netip.Addr]struct{}]
	myAddresses    common.TypedValue[[]netip.Prefix]
	icmpPort       *ping.Port
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.DirectOutboundOptions) (adapter.Outbound, error) {
	options.UDPFragmentDefault = true
	if options.Detour != "" {
		return nil, E.New("`detour` is not supported in direct context")
	}
	var (
		h             *Outbound
		refuseAddress func(netip.Addr) bool
	)
	if options.RefuseLocal {
		refuseAddress = func(addr netip.Addr) bool {
			return h.isLocalAddress(addr)
		}
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: true,
		DirectOutbound: true,
		RefuseAddress:  refuseAddress,
	})
	if err != nil {
		return nil, err
	}
	h = &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeDirect, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:     ctx,
		logger:  logger,
		network: service.FromContext[adapter.NetworkManager](ctx),
		//nolint:staticcheck
		domainStrategy: C.DomainStrategy(options.DomainStrategy),
		dialer:         outboundDialer.(parallelResolveDialer),
		isEmpty: !options.RefuseLocal && reflect.DeepEqual(options.DialerOptions, option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{UDPFragmentDefault: true},
		}),
		refuseLocal: options.RefuseLocal,
	}
	//nolint:staticcheck
	if options.ProxyProtocol != 0 {
		return nil, E.New("Proxy Protocol is deprecated and removed in sing-box 1.6.0")
	}
	if defaultDialer, isDefaultDialer := common.Cast[*dialer.DefaultDialer](h.dialer); isDefaultDialer {
		icmpControl := defaultDialer.ICMPControl()
		h.icmpPort = ping.NewPort(ctx, logger, func(destination netip.Addr) control.Func {
			return icmpControl
		}, 0)
	}
	return h, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		if h.icmpPort != nil {
			scope.Add(h.icmpPort.Close)
		}
		if h.refuseLocal {
			h.watchLocalAddresses(scope)
		}
	case adapter.StartStatePostStart, adapter.StartStateStarted:
		if len(h.myAddresses.Load()) == 0 {
			h.fetchMyAddresses()
		}
	}
	return nil
}

func (h *Outbound) fetchMyAddresses() {
	interfaceMonitor := h.network.InterfaceMonitor()
	if interfaceMonitor == nil {
		return
	}
	myInterfaceNames := interfaceMonitor.MyInterfaces()
	if len(myInterfaceNames) == 0 {
		return
	}
	var (
		myAddresses []netip.Prefix
		found       bool
	)
	for _, myInterfaceName := range myInterfaceNames {
		myInterface, err := h.network.InterfaceFinder().ByName(myInterfaceName)
		if err != nil {
			continue
		}
		found = true
		for _, prefix := range myInterface.Addresses {
			if prefix.Addr().Is6() && prefix.Addr().IsLinkLocalUnicast() {
				prefix = netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen())
			}
			myAddresses = append(myAddresses, prefix)
		}
	}
	if !found {
		return
	}
	h.myAddresses.Store(myAddresses)
}

// watchLocalAddresses keeps localAddresses to the interfaces that the
// network manager's interface finder knows, which it updates on every
// network change.
func (h *Outbound) watchLocalAddresses(scope *adapter.Scope) {
	if h.network.InterfaceMonitor() == nil {
		h.logger.Warn("no network monitor: the addresses that refuse_local refuses will not follow network changes")
	}
	finder := h.network.InterfaceFinder()
	if len(finder.Interfaces()) == 0 {
		// No interface monitor has filled the finder yet.
		err := finder.Update()
		if err != nil {
			h.logger.Warn(E.Cause(err, "read interface addresses"))
		}
	}
	h.updateLocalAddresses(finder.Interfaces())
	element := finder.RegisterInterfaceUpdateCallback(h.updateLocalAddresses)
	scope.Add(func() error {
		finder.UnregisterInterfaceUpdateCallback(element)
		return nil
	})
}

func (h *Outbound) updateLocalAddresses(interfaces []control.Interface) {
	addresses := make(map[netip.Addr]struct{})
	for _, networkInterface := range interfaces {
		for _, prefix := range networkInterface.Addresses {
			addr := prefix.Addr().Unmap().WithZone("")
			addresses[addr] = struct{}{}
			if addr.Is6() && addr.IsLinkLocalUnicast() {
				addresses[addr.WithZone(networkInterface.Name)] = struct{}{}
				addresses[addr.WithZone(strconv.Itoa(networkInterface.Index))] = struct{}{}
			}
		}
	}
	h.localAddresses.Store(addresses)
}

// isLocalAddress reports whether addr is this computer: loopback,
// unspecified, multicast or an address of one of its interfaces. A
// link-local IPv6 address with a zone is this computer only on that
// interface: the same address on another link is another host.
func (h *Outbound) isLocalAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if dialer.IsLoopbackOrUnspecified(addr) || addr.IsMulticast() {
		return true
	}
	if !addr.Is6() || !addr.IsLinkLocalUnicast() || addr.Zone() == "" {
		addr = addr.WithZone("")
	}
	_, isLocal := h.localAddresses.Load()[addr]
	return isLocal
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.fetchMyAddresses()
	if h.icmpPort != nil {
		h.icmpPort.Close()
	}
}

func (h *Outbound) isMyLoopbackAddress(addresses ...netip.Addr) bool {
	for _, prefix := range h.myAddresses.Load() {
		for _, address := range addresses {
			if !C.IsDarwin && prefix.Addr() == address {
				continue
			}
			if prefix.Contains(address) {
				return true
			}
		}
	}
	return false
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if h.isMyLoopbackAddress(destination.Addr) {
		return nil, E.New("loopback connection to TUN range")
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	network = N.NetworkName(network)
	switch network {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	return h.dialer.DialContext(ctx, network, destination)
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.isMyLoopbackAddress(destination.Addr) {
		return nil, E.New("loopback connection to TUN range")
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection")
	conn, err := h.dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (h *Outbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if h.isMyLoopbackAddress(destination.Addr) {
		return nil, netip.Addr{}, E.New("loopback connection to TUN range")
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection")
	conn, destinationAddress, err := h.dialer.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	packetConn := iponly.NewPacketConn(h.logger, conn)
	if destinationAddress.IsValid() && !metadata.UDPDisableDomainUnmapping {
		return bufio.NewNATPacketConn(packetConn, M.SocksaddrFrom(destinationAddress, destination.Port), destination), netip.Addr{}, nil
	}
	return packetConn, destinationAddress, nil
}

func (h *Outbound) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	if network == N.NetworkICMP && h.icmpPort != nil {
		if h.refuseLocal && h.isLocalAddress(destination) {
			h.logger.Error("reject ", network, " connection to ", destination, ": the outbound refuses addresses of this computer")
			return adapter.PreMatchReject
		}
		if h.isMyLoopbackAddress(destination) {
			h.logger.Error("reject ", network, " connection to ", destination, ": loopback connection to TUN range")
			return adapter.PreMatchReject
		}
		return adapter.PreMatchFlow
	}
	return adapter.PreMatchContinue
}

func (h *Outbound) PortAddresses() (netip.Addr, netip.Addr) {
	return h.icmpPort.PortAddresses()
}

func (h *Outbound) PortMTU() uint32 {
	return h.icmpPort.PortMTU()
}

func (h *Outbound) AttachReturn(returnPath tun.Return) error {
	return h.icmpPort.AttachReturn(returnPath)
}

func (h *Outbound) DetachReturn(returnPath tun.Return) error {
	return h.icmpPort.DetachReturn(returnPath)
}

func (h *Outbound) WritePackets(packets [][]byte) error {
	return h.icmpPort.WritePackets(packets)
}

func (h *Outbound) DialParallel(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr) (net.Conn, error) {
	if h.isMyLoopbackAddress(destinationAddresses...) || destination.IsIP() && h.isMyLoopbackAddress(destination.Addr) {
		return nil, E.New("loopback connection to TUN range")
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	network = N.NetworkName(network)
	switch network {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	return h.dialer.DialParallelNetwork(ctx, network, destination, destinationAddresses, nil, 0)
}

func (h *Outbound) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, networkStrategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	if h.isMyLoopbackAddress(destinationAddresses...) || destination.IsIP() && h.isMyLoopbackAddress(destination.Addr) {
		return nil, E.New("loopback connection to TUN range")
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	network = N.NetworkName(network)
	switch network {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	return h.dialer.DialParallelNetwork(ctx, network, destination, destinationAddresses, networkStrategy, fallbackDelay)
}

func (h *Outbound) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, networkStrategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	if h.isMyLoopbackAddress(destinationAddresses...) || destination.IsIP() && h.isMyLoopbackAddress(destination.Addr) {
		return nil, netip.Addr{}, E.New("loopback connection to TUN range")
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection")
	conn, newDestination, err := h.dialer.ListenSerialNetworkPacket(ctx, destination, destinationAddresses, networkStrategy)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return iponly.NewPacketConn(h.logger, conn), newDestination, nil
}

func (h *Outbound) IsEmpty() bool {
	return h.isEmpty
}
