//go:build with_gvisor

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/protocol/packet"
)

func registerPacketInbound(registry *inbound.Registry) {
	packet.RegisterInbound(registry)
}
