//go:build with_gvisor

package packet

import (
	"encoding/binary"
	"net/netip"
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
	// closed is set once the inbound closes: no peer is live after.
	closed bool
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

// setPeer makes p the live peer, closing the one before; once the device
// is closed it closes p instead.
func (d *device) setPeer(p *peer) {
	d.access.Lock()
	if d.closed {
		d.access.Unlock()
		p.close()
		return
	}
	old := d.peer
	d.peer = p
	d.access.Unlock()
	if old != nil && old != p {
		old.close()
	}
}

// close leaves no live peer, now and after.
func (d *device) close() {
	d.access.Lock()
	d.closed = true
	old := d.peer
	d.peer = nil
	d.access.Unlock()
	if old != nil {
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

// send queues a packet, given in parts, to the live peer: one frame, or
// one per fragment of an IPv4 packet larger than the MTU. It is dropped
// without a peer, when it goes to a multicast, broadcast or link-local
// address (nothing the peer's network routes), when it is IPv6 or may
// not be fragmented and is larger than the MTU, and when the peer's
// queue is full.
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
	// The headers decide before the packet is copied.
	var head [header.IPv6MinimumSize]byte
	headLength := 0
	for _, part := range parts {
		headLength += copy(head[headLength:], part)
		if headLength == len(head) {
			break
		}
	}
	if !forwarded(head[:headLength]) {
		return n, nil
	}
	large := n > int(d.mtu)
	// forwarded saw a whole IPv4 or IPv6 header.
	if large && (header.IPVersion(head[:headLength]) != header.IPv4Version ||
		header.IPv4(head[:headLength]).Flags()&header.IPv4FlagDontFragment != 0) {
		return n, nil
	}
	frame := make([]byte, 2, 2+n)
	binary.BigEndian.PutUint16(frame, uint16(n))
	for _, part := range parts {
		frame = append(frame, part...)
	}
	if !large {
		p.enqueue(frame)
		return n, nil
	}
	ip := header.IPv4(frame[2:])
	if !ip.IsValid(n) {
		return n, nil
	}
	fragments, ok := fragmentIPv4Packet(ip, d.mtu)
	if !ok {
		return n, nil
	}
	for _, fragment := range fragments {
		p.enqueue(fragment)
	}
	return n, nil
}

// forwarded reports whether packet goes to an address the peer's network
// routes: not a multicast, broadcast or link-local one.
func forwarded(packet []byte) bool {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		if len(packet) < header.IPv4MinimumSize {
			return false
		}
		destination := netip.AddrFrom4([4]byte(packet[16:20]))
		return !destination.IsMulticast() && !destination.IsLinkLocalUnicast() && destination.As4()[0] < 240
	case header.IPv6Version:
		if len(packet) < header.IPv6MinimumSize {
			return false
		}
		destination := netip.AddrFrom16([16]byte(packet[24:40]))
		return !destination.IsMulticast() && !destination.IsLinkLocalUnicast()
	}
	return false
}

// fragmentIPv4Packet is packet in fragments no larger than mtu, each a
// frame: sing-tun's fragmentIPv4Packet (flow_mtu.go), writing the frames'
// lengths and leaving out any padding after the total length.
func fragmentIPv4Packet(packet header.IPv4, mtu uint32) ([][]byte, bool) {
	headerLength := int(packet.HeaderLength())
	if headerLength < header.IPv4MinimumSize || headerLength >= len(packet) {
		return nil, false
	}
	// The payload ends at the total length, not at padding after it.
	totalLength := int(packet.TotalLength())
	if totalLength <= headerLength || totalLength > len(packet) {
		return nil, false
	}
	payload := packet[headerLength:totalLength]
	maxFragmentPayload := (int(mtu) - headerLength) &^ 7
	if maxFragmentPayload <= 0 {
		return nil, false
	}
	baseOffset := packet.FragmentOffset()
	originalMore := packet.Flags()&header.IPv4FlagMoreFragments != 0
	baseFlags := packet.Flags() &^ header.IPv4FlagMoreFragments
	frames := make([][]byte, 0, (len(payload)+maxFragmentPayload-1)/maxFragmentPayload)
	for start := 0; start < len(payload); start += maxFragmentPayload {
		end := min(start+maxFragmentPayload, len(payload))
		frame := make([]byte, 2+headerLength+end-start)
		binary.BigEndian.PutUint16(frame, uint16(len(frame)-2))
		fragment := header.IPv4(frame[2:])
		copy(fragment, packet[:headerLength])
		copy(fragment[headerLength:], payload[start:end])
		flags := baseFlags
		if originalMore || end < len(payload) {
			flags |= header.IPv4FlagMoreFragments
		}
		fragment.SetFlagsFragmentOffset(flags, baseOffset+uint16(start))
		fragment.SetTotalLength(uint16(len(fragment)))
		fragment.SetChecksum(0)
		fragment.SetChecksum(^fragment.CalculateChecksum())
		frames = append(frames, frame)
	}
	return frames, true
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
