package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

// PacketInboundOptions are the options of a packet inbound: IP packets
// over a local stream socket, as a TUN device's without the device.
type PacketInboundOptions struct {
	// Listen is the path of the unix socket the inbound listens on.
	Listen string `json:"listen"`
	// MTU is the largest IP packet the inbound takes and sends; 1500 when
	// zero.
	MTU uint32 `json:"mtu,omitempty"`
	// Address is the inbound's own addresses in the network its peer
	// sends from, as a TUN device's.
	Address badoption.Listable[netip.Prefix] `json:"address,omitempty"`
	// UDPTimeout is how long a UDP flow without packets lives.
	UDPTimeout badoption.Duration `json:"udp_timeout,omitempty"`
}
