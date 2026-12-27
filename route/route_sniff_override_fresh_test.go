package route

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

var overrideTestAddress = M.SocksaddrFrom(netip.MustParseAddr("203.0.113.7"), 443)

func sniffAsQUIC(domain string) sniff.PacketSniffer {
	return func(_ context.Context, metadata *adapter.InboundContext, _ []byte) error {
		metadata.Protocol = C.ProtocolQUIC
		metadata.Domain = domain
		return nil
	}
}

func requireOverridden(t *testing.T, overridden bool, destination M.Socksaddr) {
	t.Helper()
	if overridden {
		require.Equal(t, M.Socksaddr{Fqdn: "example.com", Port: 443}, destination)
	} else {
		require.Equal(t, overrideTestAddress, destination)
	}
}

// The rule that sniffs a connection first makes the sniffed domain its
// destination when it asks for that, and only then.
func TestSniffOverridesDestination(t *testing.T) {
	router := &Router{ctx: context.Background(), logger: log.NewNOPFactory().Logger()}
	for _, override := range []bool{true, false} {
		client, server := net.Pipe()
		go client.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
		metadata := &adapter.InboundContext{Network: N.NetworkTCP, Destination: overrideTestAddress}
		buffer, _, err := router.actionSniff(context.Background(), metadata, &R.RuleActionSniff{
			StreamSniffers:      []sniff.StreamSniffer{sniff.HTTPHost},
			Timeout:             time.Second,
			OverrideDestination: override,
		}, server, nil, nil, nil)
		require.NoError(t, err)
		require.Equal(t, "example.com", metadata.Domain)
		require.NotNil(t, buffer)
		buffer.Release()
		client.Close()
		server.Close()
		requireOverridden(t, override, metadata.Destination)
	}
}

func TestPacketSniffOverridesDestination(t *testing.T) {
	router := &Router{ctx: context.Background(), logger: log.NewNOPFactory().Logger()}
	for _, test := range []struct {
		override bool
		domain   string
	}{{true, "example.com"}, {false, "example.com"}, {true, ""}} {
		metadata := &adapter.InboundContext{Network: N.NetworkUDP, Destination: overrideTestAddress}
		packet := &N.PacketBuffer{Buffer: buf.As([]byte("hello")), Destination: overrideTestAddress}
		_, _, err := router.actionSniff(context.Background(), metadata, &R.RuleActionSniff{
			PacketSniffers:      []sniff.PacketSniffer{sniffAsQUIC(test.domain)},
			OverrideDestination: test.override,
		}, nil, struct{ N.PacketConn }{}, nil, []*N.PacketBuffer{packet})
		require.NoError(t, err)
		require.Equal(t, C.ProtocolQUIC, metadata.Protocol)
		requireOverridden(t, test.override && test.domain != "", metadata.Destination)
	}
}

type noReverseMappingDNSRouter struct{ adapter.DNSRouter }

func (noReverseMappingDNSRouter) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }

type sniffTestRule struct {
	policyRule
	action adapter.RuleAction
}

func (r *sniffTestRule) Action() adapter.RuleAction { return r.action }

// A flow judged by its first packet: the rules after the sniff see the
// sniffed domain as the destination.
func TestPreMatchSniffOverridesDestination(t *testing.T) {
	for _, override := range []bool{true, false} {
		manager := &policyOutboundManager{items: map[string]adapter.Outbound{
			"direct": &selectorFlowOutbound{Adapter: outbound.NewAdapter("direct", "direct", []string{N.NetworkUDP}, nil)},
		}}
		router := &Router{
			ctx:          service.ContextWithDefaultRegistry(context.Background()),
			logger:       log.NewNOPFactory().Logger(),
			outbound:     manager,
			dns:          noReverseMappingDNSRouter{},
			dnsTransport: policyDNSManager{},
		}
		var seen M.Socksaddr
		always := func(*adapter.InboundContext) bool { return true }
		rules := []adapter.Rule{
			&sniffTestRule{policyRule{name: "sniff", match: always}, &R.RuleActionSniff{
				PacketSniffers:      []sniff.PacketSniffer{sniffAsQUIC("example.com")},
				OverrideDestination: override,
			}},
			&policyRule{name: "route", outbound: "direct", match: func(metadata *adapter.InboundContext) bool {
				seen = metadata.Destination
				return true
			}},
		}
		router.rules.Store(&rules)
		router.PreMatch(adapter.InboundContext{
			Network:     N.NetworkUDP,
			Source:      M.ParseSocksaddr("192.168.1.2:50000"),
			Destination: overrideTestAddress,
		}, []byte("hello"))
		requireOverridden(t, override, seen)
	}
}

// A connection that names no host keeps its destination, whatever name DNS
// reverse mapping has for the address, also for a later rule asking for the
// override.
func TestSniffWithoutDomainKeepsMappedDestination(t *testing.T) {
	router := &Router{ctx: context.Background(), logger: log.NewNOPFactory().Logger()}
	for name, test := range map[string]struct {
		sniffer sniff.StreamSniffer
		write   func(net.Conn)
	}{
		"http": {sniff.HTTPHost, func(conn net.Conn) {
			_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: 203.0.113.7\r\n\r\n"))
		}},
		"tls": {sniff.TLSClientHello, func(conn net.Conn) {
			_ = tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).Handshake()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go test.write(client)
			metadata := &adapter.InboundContext{Network: N.NetworkTCP, Destination: overrideTestAddress, Domain: "mapped.example"}
			action := &R.RuleActionSniff{
				StreamSniffers:      []sniff.StreamSniffer{test.sniffer},
				Timeout:             time.Second,
				OverrideDestination: true,
			}
			buffer, _, err := router.actionSniff(context.Background(), metadata, action, server, nil, nil, nil)
			require.NoError(t, err)
			require.NoError(t, metadata.SniffError)
			require.NotEmpty(t, metadata.Protocol)
			buffer.Release()
			require.Equal(t, overrideTestAddress, metadata.Destination)
			_, _, err = router.actionSniff(context.Background(), metadata, action, server, nil, nil, nil)
			require.NoError(t, err)
			require.Equal(t, overrideTestAddress, metadata.Destination)
			require.Equal(t, "mapped.example", metadata.Domain, "rules still match the mapped domain")
			require.Empty(t, metadata.NamedDomain())
		})
	}
}
