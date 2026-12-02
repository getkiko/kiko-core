//go:build !with_gvisor

package include

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

func registerPacketInbound(registry *inbound.Registry) {
	inbound.Register[option.PacketInboundOptions](registry, C.TypePacket, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.PacketInboundOptions) (adapter.Inbound, error) {
		return nil, E.New(`the packet inbound is not included in this build, rebuild with -tags with_gvisor`)
	})
}
