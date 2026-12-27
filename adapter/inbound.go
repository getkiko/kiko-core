package adapter

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/tlsspoof"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/miekg/dns"
)

type Inbound interface {
	Lifecycle
	Type() string
	Tag() string
}

type TCPInjectableInbound interface {
	Inbound
	ConnectionHandler
}

type UDPInjectableInbound interface {
	Inbound
	PacketConnectionHandler
}

type InboundRegistry interface {
	option.InboundOptionsRegistry
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, inboundType string, options any) (Inbound, error)
}

type InboundManager interface {
	Lifecycle
	Inbounds() []Inbound
	Get(tag string) (Inbound, bool)
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, inboundType string, options any) error
	// Remove closes a running inbound and the connections it accepted.
	Remove(tag string) error
	// TrackConnection records a connection that the inbound tag accepted, so
	// that Remove closes it; ctx is the connection's context, which tells
	// the inbound instance that accepted it. A connection of a staged
	// inbound waits until the live apply commits it, and one of a removed or
	// discarded inbound fails. Calling untrack once the connection is done
	// is required.
	TrackConnection(ctx context.Context, tag string, conn io.Closer) (untrack func(), err error)
}

type InboundContext struct {
	Inbound     string
	InboundType string
	// Internal marks connections the core opens for itself. Only code sets
	// it; the inbound name is for display.
	Internal    bool
	IPVersion   uint8
	Network     string
	Source      M.Socksaddr
	Destination M.Socksaddr
	User        string
	Outbound    string

	// power report

	RouteRule     string
	RouteOutbound string
	OutboundChain []Outbound

	// sniffer

	Protocol string
	Domain   string
	// SniffedNoDomain reports that TLS, HTTP or QUIC was sniffed and named no
	// host: Domain, if any, is only what was known before, such as the name
	// DNS reverse mapping has for the address.
	SniffedNoDomain bool
	Client          string
	SniffContext    any
	SnifferNames    []string
	SniffError      error

	// cache

	// Deprecated: implement in rule action
	InboundDetour             string
	LastInbound               string
	OriginDestination         M.Socksaddr
	RouteOriginalDestination  M.Socksaddr
	UDPDisableDomainUnmapping bool
	UDPConnect                bool
	UDPTimeout                time.Duration
	TLSFragment               bool
	TLSFragmentFallbackDelay  time.Duration
	TLSRecordFragment         bool
	TLSSpoof                  string
	TLSSpoofMethod            tlsspoof.Method
	MITMOverride              string
	MITM                      *MITMState
	// MITMRedialTo, set by the connection manager for a connection served by
	// the MITM engine, dials another origin through the same outbound.
	MITMRedialTo MITMRedialToFunc
	// ForcedOutbound is the tag of the outbound that takes the connection,
	// bypassing rule matching.
	ForcedOutbound string
	// ScriptClient marks a connection of the script $httpClient: after a direct outbound
	// connected, the connection manager refuses a remote address of the machine or its
	// local network. Only code sets it.
	ScriptClient bool

	NetworkStrategy *C.NetworkStrategy
	FallbackDelay   time.Duration

	DestinationAddresses                []netip.Addr
	DNSResponse                         *dns.Msg
	NamedDNSResponses                   map[string]*dns.Msg
	DestinationAddressMatchFromResponse bool
	SourceGeoIPCode                     string
	GeoIPCode                           string
	ProcessInfo                         *ConnectionOwner
	SourceMACAddress                    net.HardwareAddr
	SourceHostname                      string
	QueryType                           uint16
	ScriptQueryType                     uint16
	QueryClientSubnet                   netip.Prefix
	QueryDNSSEC                         bool
	FakeIP                              bool
	PreMatch                            bool

	// ScriptDryRun is set by a policy test: rule and dns scripts do not run, a script
	// condition is false and a script action passes, and the script tags land here, the
	// scripts whose outcome could change the result. Copies of the context share it.
	ScriptDryRun *ScriptDryRun

	// rule cache

	IPCIDRMatchSource bool
	IPCIDRAcceptEmpty bool

	SourceAddressMatch           bool
	SourcePortMatch              bool
	DestinationAddressMatch      bool
	DestinationPortMatch         bool
	DeferredIPCIDRMatchGroups    uint8
	IgnoreDestinationIPCIDRMatch bool
}

// NamedDomain is Domain, or empty when the sniffed connection named no host
// itself. What changes the connection, a destination override or decryption,
// goes by it: a reverse mapped name is a guess, fit for matching rules only.
func (c *InboundContext) NamedDomain() string {
	if c.SniffedNoDomain {
		return ""
	}
	return c.Domain
}

func (c *InboundContext) ResetRuleCache() {
	c.IPCIDRMatchSource = false
	c.IPCIDRAcceptEmpty = false
	c.ResetRuleMatchCache()
}

func (c *InboundContext) ResetRuleMatchCache() {
	c.SourceAddressMatch = false
	c.SourcePortMatch = false
	c.DestinationAddressMatch = false
	c.DestinationPortMatch = false
	c.DeferredIPCIDRMatchGroups = 0
}

func (c *InboundContext) DNSResponseAddressesForMatch() []netip.Addr {
	return DNSResponseAddresses(c.DNSResponse)
}

func DNSResponseAddresses(response *dns.Msg) []netip.Addr {
	if response == nil || response.Rcode != dns.RcodeSuccess {
		return nil
	}
	addresses := make([]netip.Addr, 0, len(response.Answer))
	for _, rawRecord := range response.Answer {
		switch record := rawRecord.(type) {
		case *dns.A:
			addr := M.AddrFromIP(record.A)
			if addr.IsValid() {
				addresses = append(addresses, addr)
			}
		case *dns.AAAA:
			addr := M.AddrFromIP(record.AAAA)
			if addr.IsValid() {
				addresses = append(addresses, addr)
			}
		case *dns.HTTPS:
			for _, value := range record.SVCB.Value {
				switch hint := value.(type) {
				case *dns.SVCBIPv4Hint:
					for _, ip := range hint.Hint {
						addr := M.AddrFromIP(ip).Unmap()
						if addr.IsValid() {
							addresses = append(addresses, addr)
						}
					}
				case *dns.SVCBIPv6Hint:
					for _, ip := range hint.Hint {
						addr := M.AddrFromIP(ip)
						if addr.IsValid() {
							addresses = append(addresses, addr)
						}
					}
				}
			}
		}
	}
	return addresses
}

type inboundContextKey struct{}

type dnsTransportTagKey struct{}

func ContextWithDNSTransportTag(ctx context.Context, transportTag string) context.Context {
	return context.WithValue(ctx, (*dnsTransportTagKey)(nil), transportTag)
}

func DNSTransportTagFromContext(ctx context.Context) (string, bool) {
	transportTag, loaded := ctx.Value((*dnsTransportTagKey)(nil)).(string)
	return transportTag, loaded
}

func ContextForMultiplexSession(ctx context.Context) context.Context {
	var sessionContext InboundContext
	metadata := ContextFrom(ctx)
	if metadata != nil {
		sessionContext.Outbound = metadata.Outbound
	}
	ctx = ContextWithDNSTransportTag(ctx, "")
	ctx = interrupt.ContextWithIsExternalConnection(ctx, false)
	return WithContext(ctx, &sessionContext)
}

func WithContext(ctx context.Context, inboundContext *InboundContext) context.Context {
	return context.WithValue(ctx, (*inboundContextKey)(nil), inboundContext)
}

func ContextFrom(ctx context.Context) *InboundContext {
	metadata := ctx.Value((*inboundContextKey)(nil))
	if metadata == nil {
		return nil
	}
	return metadata.(*InboundContext)
}

func ExtendContext(ctx context.Context) (context.Context, *InboundContext) {
	var newMetadata InboundContext
	if metadata := ContextFrom(ctx); metadata != nil {
		newMetadata = *metadata
	}
	return WithContext(ctx, &newMetadata), &newMetadata
}

func OverrideContext(ctx context.Context) context.Context {
	if metadata := ContextFrom(ctx); metadata != nil {
		newMetadata := *metadata
		return WithContext(ctx, &newMetadata)
	}
	return ctx
}

// ScriptDryRun collects the tags of the scripts a policy test skipped.
type ScriptDryRun struct {
	mu   sync.Mutex
	tags []string
}

// Add records a skipped script.
func (d *ScriptDryRun) Add(tag string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, existing := range d.tags {
		if existing == tag {
			return
		}
	}
	d.tags = append(d.tags, tag)
}

// Tags returns the recorded tags in the order they were met.
func (d *ScriptDryRun) Tags() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.tags...)
}
