//go:build with_gvisor

// Package packet is the packet inbound: IP packets over a local stream
// socket, fed into sing-tun's gVisor stack as a TUN device's would be,
// without the device. Its connections enter the router as a TUN
// inbound's do (JudgeFlow, then a TCP or UDP connection with the packet's
// source and destination); its peer sends and receives raw IPv4/IPv6
// packets.
package packet

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// DefaultMTU is the MTU of an inbound without one.
const DefaultMTU = 1500

var errUnsupported = E.New("the packet inbound is not supported on this platform")

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.PacketInboundOptions](registry, C.TypePacket, NewInbound)
}

// Inbound is a packet inbound.
type Inbound struct {
	tag        string
	ctx        context.Context
	router     adapter.Router
	logger     log.ContextLogger
	listen     string
	tunOptions tun.Options
	udpTimeout time.Duration
	device     *device
	stack      tun.Stack
	server     *server
}

// NewInbound is the packet inbound of options; it listens once started.
func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.PacketInboundOptions) (adapter.Inbound, error) {
	if !supported {
		return nil, errUnsupported
	}
	if options.Listen == "" {
		return nil, E.New("missing listen path")
	}
	mtu := options.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < 576 || mtu > maxPacket {
		return nil, E.New("mtu out of range: ", mtu)
	}
	tunOptions := tun.Options{Name: tag, MTU: mtu}
	for _, prefix := range options.Address {
		if prefix.Addr().Is4() {
			tunOptions.Inet4Address = append(tunOptions.Inet4Address, prefix)
		} else {
			tunOptions.Inet6Address = append(tunOptions.Inet6Address, prefix)
		}
	}
	if len(tunOptions.Inet6Address) > 0 && mtu < 1280 {
		return nil, E.New("mtu ", mtu, " is below IPv6's 1280")
	}
	udpTimeout := time.Duration(options.UDPTimeout)
	if udpTimeout == 0 {
		udpTimeout = C.UDPTimeout
	}
	return &Inbound{
		tag: tag, ctx: ctx, router: router, logger: logger, listen: options.Listen,
		tunOptions: tunOptions, udpTimeout: udpTimeout, device: newDevice(mtu),
	}, nil
}

func (t *Inbound) Type() string { return C.TypePacket }

func (t *Inbound) Tag() string { return t.tag }

// Start starts the stack and listens, at the start stage: a live apply
// that adds the inbound fails when it cannot listen.
func (t *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	networkManager := service.FromContext[adapter.NetworkManager](t.ctx)
	options := tun.StackOptions{
		Context:     t.ctx,
		Tun:         t.device,
		TunOptions:  t.tunOptions,
		UDPTimeout:  t.udpTimeout,
		ICMPTimeout: C.ICMPTimeout,
		Handler:     t,
		Logger:      t.logger,
	}
	if networkManager != nil {
		options.InterfaceFinder = networkManager.InterfaceFinder()
	}
	stack, err := tun.NewStack("gvisor", options)
	if err != nil {
		return err
	}
	if err = stack.Start(); err != nil {
		return E.Cause(err, "start packet stack")
	}
	scope.Add(stack.Close)
	t.stack = stack
	server, err := listen(t.listen, t.device, t.logger)
	if err != nil {
		return err
	}
	scope.Add(server.Close)
	t.server = server
	t.logger.Info("listening at ", t.listen)
	return nil
}

func (t *Inbound) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return adapter.JudgeFlow(t.router, adapter.InboundContext{Inbound: t.tag, InboundType: C.TypePacket}, network, source, destination, firstPacket)
}

func (t *Inbound) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(t.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypePacket
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	t.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	t.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (t *Inbound) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypePacket
	metadata.Source = source
	metadata.Destination = destination
	t.logger.InfoContext(ctx, "inbound connection from ", metadata.Source)
	t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypePacket
	metadata.Source = source
	metadata.Destination = destination
	t.logger.InfoContext(ctx, "inbound packet connection from ", metadata.Source)
	t.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}
