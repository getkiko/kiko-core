//go:build with_gvisor

package packet

import (
	"os"
	"sync"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/sing-tun"
)

// maxPacket is the largest packet a frame holds (its 2-byte length).
const maxPacket = 65535

var _ tun.GVisorTun = (*device)(nil)

// device stands for the TUN device the stack expects: the stack writes
// its packets to the live peer, and the peer's packets reach the stack
// through the endpoint.
type device struct {
	mtu      uint32
	access   sync.RWMutex
	peer     *peer
	endpoint *endpoint
}

func newDevice(mtu uint32) *device { return &device{mtu: mtu} }

// Read is never called: the peer's packets reach the stack through the
// endpoint.
func (d *device) Read([]byte) (int, error) { return 0, os.ErrInvalid }

func (d *device) Write(p []byte) (int, error) { return d.send([][]byte{p}) }

func (d *device) WritePacket(pkt *stack.PacketBuffer) (int, error) { return d.send(pkt.AsSlices()) }

func (d *device) Name() (string, error) { return "packet", nil }

func (d *device) Start() error { return nil }

func (d *device) Close() error { return nil }

func (d *device) UpdateRouteOptions(tun.Options) error { return nil }

func (d *device) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	e := &endpoint{device: d}
	d.access.Lock()
	d.endpoint = e
	d.access.Unlock()
	return e, stack.NICOptions{}, nil
}

// setPeer makes p the live peer, closing the one before.
func (d *device) setPeer(p *peer) {
	d.access.Lock()
	old := d.peer
	d.peer = p
	d.access.Unlock()
	if old != nil && old != p {
		old.close()
	}
}

// dropPeer leaves no live peer when p is the live one.
func (d *device) dropPeer(p *peer) {
	d.access.Lock()
	if d.peer == p {
		d.peer = nil
	}
	d.access.Unlock()
}

// send queues a packet, given in parts, to the live peer as one frame;
// it is dropped without a peer, when too large or when the peer's queue
// is full.
func (d *device) send(parts [][]byte) (int, error) {
	n := 0
	for _, part := range parts {
		n += len(part)
	}
	d.access.RLock()
	p := d.peer
	d.access.RUnlock()
	if p == nil || n == 0 || n > maxPacket {
		return n, nil
	}
	frame := make([]byte, 2, 2+n)
	frame[0], frame[1] = byte(n>>8), byte(n)
	for _, part := range parts {
		frame = append(frame, part...)
	}
	p.enqueue(frame)
	return n, nil
}

// deliver hands a packet of the peer to the stack.
func (d *device) deliver(packet []byte) {
	d.access.RLock()
	e := d.endpoint
	d.access.RUnlock()
	if e != nil {
		e.deliver(packet)
	}
}

var _ stack.LinkEndpoint = (*endpoint)(nil)

// endpoint is the stack's link to the peer: sing-tun's WintunEndpoint,
// whose packets come from the peer's frames rather than a read loop.
type endpoint struct {
	device     *device
	access     sync.RWMutex
	dispatcher stack.NetworkDispatcher
}

func (e *endpoint) MTU() uint32 { return e.device.mtu }

func (e *endpoint) SetMTU(uint32) {}

func (e *endpoint) MaxHeaderLength() uint16 { return 0 }

func (e *endpoint) LinkAddress() tcpip.LinkAddress { return "" }

func (e *endpoint) SetLinkAddress(tcpip.LinkAddress) {}

func (e *endpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload
}

func (e *endpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.access.Lock()
	e.dispatcher = dispatcher
	e.access.Unlock()
}

// deliver hands packet to the stack: IPv4 or IPv6, others dropped.
func (e *endpoint) deliver(packet []byte) {
	if len(packet) == 0 {
		return
	}
	var protocol tcpip.NetworkProtocolNumber
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		protocol = header.IPv4ProtocolNumber
	case header.IPv6Version:
		protocol = header.IPv6ProtocolNumber
	default:
		return
	}
	e.access.RLock()
	dispatcher := e.dispatcher
	e.access.RUnlock()
	if dispatcher == nil {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload:           buffer.MakeWithData(packet),
		IsForwardedPacket: true,
	})
	dispatcher.DeliverNetworkPacket(protocol, pkt)
	pkt.DecRef()
}

func (e *endpoint) IsAttached() bool {
	e.access.RLock()
	defer e.access.RUnlock()
	return e.dispatcher != nil
}

func (e *endpoint) Wait() {}

func (e *endpoint) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }

func (e *endpoint) AddHeader(*stack.PacketBuffer) {}

func (e *endpoint) ParseHeader(*stack.PacketBuffer) bool { return true }

func (e *endpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	var n int
	for _, packet := range list.AsSlice() {
		if _, err := e.device.send(packet.AsSlices()); err != nil {
			return n, &tcpip.ErrAborted{}
		}
		n++
	}
	return n, nil
}

func (e *endpoint) Close() {}

func (e *endpoint) SetOnCloseAction(func()) {}
