package tun

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ranges"
	"github.com/sagernet/sing/service"

	"go4.org/netipx"
)

// newTun opens the interface; tests replace it.
var newTun = func(options tun.Options) (tun.Tun, error) { return tun.New(options) }

// canUpdateRoutes is whether a running interface can take other routes. On
// Windows sing-tun first deletes all routes of the interface, those of its
// own addresses too, and leaves it without any when one cannot be deleted.
var canUpdateRoutes = C.IsLinux || C.IsDarwin

// canAutoRedirect is whether auto_redirect works on this system, and
// newAutoRedirect creates its firewall; tests replace them.
var (
	canAutoRedirect = C.IsLinux
	newAutoRedirect = tun.NewAutoRedirect
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.TunInboundOptions](registry, C.TypeTun, NewInbound)
}

type Inbound struct {
	tag                    string
	ctx                    context.Context
	router                 adapter.Router
	networkManager         adapter.NetworkManager
	logger                 log.ContextLogger
	tunOptions             tun.Options
	udpTimeout             time.Duration
	udpMapping             tun.NATMapping
	udpFiltering           tun.NATFiltering
	udpNATMax              uint32
	dnsHijackAddress       []netip.Addr
	stack                  string
	tunIf                  tun.Tun
	tunStack               tun.Stack
	platformInterface      adapter.PlatformInterface
	usePlatformInterface   bool
	platformOptions        option.TunPlatformOptions
	enableAutoRedirect     bool
	disableNFTables        bool
	autoRedirect           tun.AutoRedirect
	routeRuleSet           []adapter.RuleSet
	routeExcludeRuleSet    []adapter.RuleSet
	routeAddressSet        []*netipx.IPSet
	routeExcludeAddressSet []*netipx.IPSet

	// routeAccess guards the options the interface routes by (routeOptions),
	// whether it may set routes (routeActive), from its start to its closing,
	// and whether its routes are unknown as setting them failed (routeBroken).
	// With auto_redirect it guards the addresses the firewall reads
	// (routeAddressSet, routeExcludeAddressSet), and routeActive is whether
	// the firewall runs.
	routeAccess  sync.Mutex
	routeActive  bool
	routeBroken  bool
	routeOptions tun.Options
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TunInboundOptions) (adapter.Inbound, error) {
	//nolint:staticcheck
	if len(options.Inet4Address) > 0 || len(options.Inet6Address) > 0 ||
		len(options.Inet4RouteAddress) > 0 || len(options.Inet6RouteAddress) > 0 ||
		len(options.Inet4RouteExcludeAddress) > 0 || len(options.Inet6RouteExcludeAddress) > 0 {
		return nil, E.New("legacy tun address fields are deprecated in sing-box 1.10.0 and removed in sing-box 1.12.0")
	}
	//nolint:staticcheck
	if options.GSO {
		return nil, E.New("GSO option in tun is deprecated in sing-box 1.11.0 and removed in sing-box 1.12.0")
	}
	//nolint:staticcheck
	if options.InboundOptions != (option.InboundOptions{}) {
		return nil, E.New("legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-legacy-inbound-fields-to-rule-actions")
	}

	address := options.Address
	inet4Address := common.Filter(address, func(it netip.Prefix) bool {
		return it.Addr().Is4()
	})
	inet6Address := common.Filter(address, func(it netip.Prefix) bool {
		return it.Addr().Is6()
	})

	routeAddress := options.RouteAddress
	inet4RouteAddress := common.Filter(routeAddress, func(it netip.Prefix) bool {
		return it.Addr().Is4()
	})
	inet6RouteAddress := common.Filter(routeAddress, func(it netip.Prefix) bool {
		return it.Addr().Is6()
	})

	routeExcludeAddress := options.RouteExcludeAddress
	inet4RouteExcludeAddress := common.Filter(routeExcludeAddress, func(it netip.Prefix) bool {
		return it.Addr().Is4()
	})
	inet6RouteExcludeAddress := common.Filter(routeExcludeAddress, func(it netip.Prefix) bool {
		return it.Addr().Is6()
	})

	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	usePlatformInterface := platformInterface != nil && platformInterface.UsePlatformInterface()
	if options.NetNs != "" && !C.IsLinux {
		return nil, E.New("`netns` is only supported on Linux")
	}
	if len(options.LoopbackAddress) > 0 && platformInterface != nil && platformInterface.UnderAppStore() {
		return nil, E.New("`loopback_address` is not available in App Store builds")
	}
	tunMTU := options.MTU
	if tunMTU == 0 {
		if platformInterface != nil && platformInterface.UnderNetworkExtension() {
			// In Network Extension, when MTU exceeds 4064 (4096-UTUN_IF_HEADROOM_SIZE), the performance of tun will drop significantly, which may be a system bug.
			tunMTU = 4064
		} else if C.IsAndroid {
			// Some Android devices report ENOBUFS when using MTU 65535
			tunMTU = 9000
		} else {
			tunMTU = 65535
		}
	}
	var enableGSO bool
	if C.IsLinux && !usePlatformInterface {
		enableGSO = (options.Stack == "gvisor" && tunMTU < 49152)
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	var err error
	includeUID := uidToRange(options.IncludeUID)
	if len(options.IncludeUIDRange) > 0 {
		includeUID, err = parseRange(includeUID, options.IncludeUIDRange)
		if err != nil {
			return nil, E.Cause(err, "parse include_uid_range")
		}
	}
	excludeUID := uidToRange(options.ExcludeUID)
	if len(options.ExcludeUIDRange) > 0 {
		excludeUID, err = parseRange(excludeUID, options.ExcludeUIDRange)
		if err != nil {
			return nil, E.Cause(err, "parse exclude_uid_range")
		}
	}

	tableIndex := options.IPRoute2TableIndex
	if tableIndex == 0 && options.AutoRoute {
		tableIndex = tun.DefaultIPRoute2TableIndex
	}
	ruleIndex := options.IPRoute2RuleIndex
	if ruleIndex == 0 {
		ruleIndex = tun.DefaultIPRoute2RuleIndex
	}
	autoRedirectFallbackRuleIndex := options.AutoRedirectFallbackRuleIndex
	if autoRedirectFallbackRuleIndex == 0 {
		autoRedirectFallbackRuleIndex = tun.DefaultIPRoute2AutoRedirectFallbackRuleIndex
	}
	inputMark := uint32(options.AutoRedirectInputMark)
	if inputMark == 0 {
		inputMark = tun.DefaultAutoRedirectInputMark
	}
	outputMark := uint32(options.AutoRedirectOutputMark)
	if outputMark == 0 {
		outputMark = tun.DefaultAutoRedirectOutputMark
	}
	resetMark := uint32(options.AutoRedirectResetMark)
	if resetMark == 0 {
		resetMark = tun.DefaultAutoRedirectResetMark
	}
	nfQueue := options.AutoRedirectNFQueue
	if nfQueue == 0 {
		nfQueue = tun.DefaultAutoRedirectNFQueue
	}
	var includeMACAddress []net.HardwareAddr
	for i, macString := range options.IncludeMACAddress {
		mac, macErr := net.ParseMAC(macString)
		if macErr != nil {
			return nil, E.Cause(macErr, "parse include_mac_address[", i, "]")
		}
		includeMACAddress = append(includeMACAddress, mac)
	}
	var excludeMACAddress []net.HardwareAddr
	for i, macString := range options.ExcludeMACAddress {
		mac, macErr := net.ParseMAC(macString)
		if macErr != nil {
			return nil, E.Cause(macErr, "parse exclude_mac_address[", i, "]")
		}
		excludeMACAddress = append(excludeMACAddress, mac)
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	multiPendingPackets := C.IsDarwin && ((options.Stack == "gvisor" && tunMTU < 32768) || (options.Stack != "gvisor" && tunMTU <= 9000))
	inbound := &Inbound{
		tag:            tag,
		ctx:            ctx,
		router:         router,
		networkManager: networkManager,
		logger:         logger,
		tunOptions: tun.Options{
			Name:                                  options.InterfaceName,
			NetNs:                                 options.NetNs,
			MTU:                                   tunMTU,
			GSO:                                   enableGSO,
			Inet4Address:                          inet4Address,
			Inet6Address:                          inet6Address,
			DNSMode:                               options.DNSMode,
			DNSAddress:                            options.DNSAddress,
			AutoRoute:                             options.AutoRoute,
			IPRoute2TableIndex:                    tableIndex,
			IPRoute2RuleIndex:                     ruleIndex,
			IPRoute2AutoRedirectFallbackRuleIndex: autoRedirectFallbackRuleIndex,
			AutoRedirectInputMark:                 inputMark,
			AutoRedirectOutputMark:                outputMark,
			AutoRedirectResetMark:                 resetMark,
			AutoRedirectNFQueue:                   nfQueue,
			ExcludeMPTCP:                          options.ExcludeMPTCP,
			Inet4LoopbackAddress:                  common.Filter(options.LoopbackAddress, netip.Addr.Is4),
			Inet6LoopbackAddress:                  common.Filter(options.LoopbackAddress, netip.Addr.Is6),
			StrictRoute:                           options.StrictRoute,
			IncludeInterface:                      options.IncludeInterface,
			ExcludeInterface:                      options.ExcludeInterface,
			Inet4RouteAddress:                     inet4RouteAddress,
			Inet6RouteAddress:                     inet6RouteAddress,
			Inet4RouteExcludeAddress:              inet4RouteExcludeAddress,
			Inet6RouteExcludeAddress:              inet6RouteExcludeAddress,
			IncludeUID:                            includeUID,
			ExcludeUID:                            excludeUID,
			IncludeAndroidUser:                    options.IncludeAndroidUser,
			IncludePackage:                        options.IncludePackage,
			ExcludePackage:                        options.ExcludePackage,
			IncludeMACAddress:                     includeMACAddress,
			ExcludeMACAddress:                     excludeMACAddress,
			InterfaceMonitor:                      networkManager.InterfaceMonitor(),
			Logger:                                logger,
			EXP_MultiPendingPackets:               multiPendingPackets,
		},
		udpTimeout:           udpTimeout,
		udpMapping:           tun.NATMapping(options.UDPMapping),
		udpFiltering:         tun.NATFiltering(options.UDPFiltering),
		udpNATMax:            options.UDPNATMax,
		stack:                options.Stack,
		platformInterface:    platformInterface,
		usePlatformInterface: usePlatformInterface,
		platformOptions:      common.PtrValueOrDefault(options.Platform),
	}
	for _, routeAddressSet := range options.RouteAddressSet {
		ruleSet, loaded := router.RuleSet(routeAddressSet)
		if !loaded {
			return nil, E.New("parse route_address_set: rule-set not found: ", routeAddressSet)
		}
		inbound.routeRuleSet = append(inbound.routeRuleSet, ruleSet)
	}
	for _, routeExcludeAddressSet := range options.RouteExcludeAddressSet {
		ruleSet, loaded := router.RuleSet(routeExcludeAddressSet)
		if !loaded {
			return nil, E.New("parse route_exclude_address_set: rule-set not found: ", routeExcludeAddressSet)
		}
		inbound.routeExcludeRuleSet = append(inbound.routeExcludeRuleSet, ruleSet)
	}
	if options.AutoRedirect {
		if !options.AutoRoute {
			return nil, E.New("`auto_route` is required by `auto_redirect`")
		}
		if !canAutoRedirect {
			return nil, E.New("`auto_redirect` is only supported on Linux")
		}
		disableNFTables, parseErr := strconv.ParseBool(os.Getenv("DISABLE_NFTABLES"))
		inbound.enableAutoRedirect = true
		inbound.disableNFTables = parseErr == nil && disableNFTables
		if !C.IsAndroid {
			inbound.tunOptions.AutoRedirectMarkMode = true
			if options.NetNs == "" {
				err = networkManager.RegisterAutoRedirectOutputMark(inbound.tunOptions.AutoRedirectOutputMark)
				if err != nil {
					return nil, err
				}
			}
		}
	}
	return inbound, nil
}

func uidToRange(uidList badoption.Listable[uint32]) []ranges.Range[uint32] {
	return common.Map(uidList, func(uid uint32) ranges.Range[uint32] {
		return ranges.NewSingle(uid)
	})
}

func parseRange(uidRanges []ranges.Range[uint32], rangeList []string) ([]ranges.Range[uint32], error) {
	for _, uidRange := range rangeList {
		if !strings.Contains(uidRange, ":") {
			return nil, E.New("missing ':' in range: ", uidRange)
		}
		subIndex := strings.Index(uidRange, ":")
		if subIndex == 0 {
			return nil, E.New("missing range start: ", uidRange)
		} else if subIndex == len(uidRange)-1 {
			return nil, E.New("missing range end: ", uidRange)
		}
		var start, end uint64
		var err error
		start, err = strconv.ParseUint(uidRange[:subIndex], 0, 32)
		if err != nil {
			return nil, E.Cause(err, "parse range start")
		}
		end, err = strconv.ParseUint(uidRange[subIndex+1:], 0, 32)
		if err != nil {
			return nil, E.Cause(err, "parse range end")
		}
		uidRanges = append(uidRanges, ranges.New(uint32(start), uint32(end)))
	}
	return uidRanges, nil
}

func (t *Inbound) Type() string {
	return C.TypeTun
}

func (t *Inbound) Tag() string {
	return t.tag
}

func (t *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		if t.tunOptions.DNSModeOrDefault() != tun.DNSModeDisabled && len(t.tunOptions.DNSAddress) == 0 {
			inet4DNSAddress, _ := t.tunOptions.Inet4DNSAddress()
			inet6DNSAddress, _ := t.tunOptions.Inet6DNSAddress()
			t.dnsHijackAddress = append(inet4DNSAddress, inet6DNSAddress...)
		}
	case adapter.StartStateStart:
		if !t.usePlatformInterface &&
			((C.IsLinux && !t.tunOptions.GSO) || (C.IsDarwin && !t.tunOptions.EXP_MultiPendingPackets)) {
			outboundManager := service.FromContext[adapter.OutboundManager](t.ctx)
			endpointManager := service.FromContext[adapter.EndpointManager](t.ctx)
			for _, outbound := range outboundManager.Outbounds() {
				if flowOutbound, isFlowOutbound := outbound.(adapter.FlowOutbound); isFlowOutbound && flowOutbound.PreMatchFlow(N.NetworkTCP, netip.Addr{}) == adapter.PreMatchFlow {
					if C.IsLinux {
						t.tunOptions.GSO = true
					} else {
						t.tunOptions.EXP_MultiPendingPackets = true
					}
					break
				}
			}
			for _, endpoint := range endpointManager.Endpoints() {
				if flowOutbound, isFlowOutbound := endpoint.(adapter.FlowOutbound); isFlowOutbound && flowOutbound.PreMatchFlow(N.NetworkTCP, netip.Addr{}) == adapter.PreMatchFlow {
					if C.IsLinux {
						t.tunOptions.GSO = true
					} else {
						t.tunOptions.EXP_MultiPendingPackets = true
					}
					break
				}
			}
		}
		if C.IsAndroid && t.platformInterface == nil {
			t.tunOptions.BuildAndroidRules(t.networkManager.PackageManager())
		}
		if t.tunOptions.Name == "" {
			t.tunOptions.Name = tun.CalculateInterfaceName("")
		}
		if t.tunOptions.NetNs != "" {
			manager := service.FromContext[adapter.NetworkNamespaceManager](t.ctx)
			if manager != nil {
				t.tunOptions.NetNs = manager.ResolvePath(t.tunOptions.NetNs)
			}
		}
		var err error
		if t.enableAutoRedirect {
			t.autoRedirect, err = newAutoRedirect(tun.AutoRedirectOptions{
				TunOptions:             &t.tunOptions,
				Context:                t.ctx,
				Handler:                (*autoRedirectHandler)(t),
				Logger:                 t.logger,
				NetworkMonitor:         t.networkManager.NetworkMonitor(),
				InterfaceFinder:        t.networkManager.InterfaceFinder(),
				TableName:              "sing-box",
				DisableNFTables:        t.disableNFTables,
				RouteAddressSet:        &t.routeAddressSet,
				RouteExcludeAddressSet: &t.routeExcludeAddressSet,
			})
			if err != nil {
				return E.Cause(err, "initialize auto-redirect")
			}
		}
		if !t.usePlatformInterface {
			var updateRoutes adapter.RuleSetUpdateCallback
			if t.autoRedirect != nil {
				updateRoutes = t.updateRouteAddressSet
			} else {
				updateRoutes = t.updateRouteOptions
			}
			for _, routeRuleSet := range t.routeRuleSet {
				ipSets := routeRuleSet.ExtractIPSet()
				if len(ipSets) == 0 {
					t.logger.Warn("route_address_set: no destination IP CIDR rules found in rule-set: ", routeRuleSet.Name())
				}
				routeRuleSet.IncRef()
				callback := routeRuleSet.RegisterCallback(updateRoutes)
				scope.Add(func() error {
					routeRuleSet.UnregisterCallback(callback)
					return nil
				})
			}
			for _, routeExcludeRuleSet := range t.routeExcludeRuleSet {
				ipSets := routeExcludeRuleSet.ExtractIPSet()
				if len(ipSets) == 0 {
					t.logger.Warn("route_address_set: no destination IP CIDR rules found in rule-set: ", routeExcludeRuleSet.Name())
				}
				routeExcludeRuleSet.IncRef()
				callback := routeExcludeRuleSet.RegisterCallback(updateRoutes)
				scope.Add(func() error {
					routeExcludeRuleSet.UnregisterCallback(callback)
					return nil
				})
			}
		}
		var tunInterface tun.Tun
		monitor := taskmonitor.New(t.logger, C.StartTimeout)
		tunOptions := t.tunOptions
		if !t.usePlatformInterface && t.autoRedirect == nil {
			t.addRuleSetRoutes(&tunOptions)
		}
		monitor.Start("open interface")
		if t.usePlatformInterface {
			tunInterface, err = t.platformInterface.OpenInterface(&tunOptions, t.platformOptions)
		} else {
			tunInterface, err = newTun(tunOptions)
		}
		monitor.Finish()
		t.tunOptions.Name = tunOptions.Name
		if err != nil {
			return E.Cause(err, "configure tun interface")
		}
		t.routeOptions = tunOptions
		scope.Add(tunInterface.Close)
		scope.Add(t.stopRouteUpdates)
		t.logger.Trace("creating stack")
		t.tunIf = tunInterface
		if t.platformInterface != nil {
			err = t.platformInterface.ProcessPlatformOptions(t.platformOptions)
			if err != nil {
				return E.Cause(err, "process platform options")
			}
		}
		var includeAllNetworks bool
		if t.platformInterface != nil && t.platformInterface.UnderNetworkExtension() {
			includeAllNetworks = t.platformInterface.NetworkExtensionIncludeAllNetworks()
		}
		tunStack, err := tun.NewStack(t.stack, tun.StackOptions{
			Context:                t.ctx,
			Tun:                    tunInterface,
			TunOptions:             t.tunOptions,
			UDPTimeout:             t.udpTimeout,
			ICMPTimeout:            C.ICMPTimeout,
			UDPMapping:             t.udpMapping,
			UDPFiltering:           t.udpFiltering,
			UDPNATMax:              t.udpNATMax,
			Handler:                t,
			Logger:                 t.logger,
			ForwarderBindInterface: C.IsDarwin,
			InterfaceFinder:        t.networkManager.InterfaceFinder(),
			IncludeAllNetworks:     includeAllNetworks,
		})
		if err != nil {
			return err
		}
		scope.Add(tunStack.Close)
		t.tunStack = tunStack
		t.logger.Info("started at ", t.tunOptions.Name)
	case adapter.StartStatePostStart:
		monitor := taskmonitor.New(t.logger, C.StartTimeout)
		monitor.Start("starting tun stack")
		err := t.tunStack.Start()
		monitor.Finish()
		if err != nil {
			return E.Cause(err, "starting tun stack")
		}
		monitor.Start("starting tun interface")
		err = t.tunIf.Start()
		monitor.Finish()
		if err != nil {
			return E.Cause(err, "starting TUN interface")
		}
		if !t.usePlatformInterface && t.autoRedirect == nil {
			t.routeAccess.Lock()
			t.routeActive = true
			t.routeAccess.Unlock()
			// The rule sets may have changed since the interface opened.
			t.updateRouteOptions(nil)
		}
		if t.autoRedirect != nil {
			scope.Add(t.autoRedirect.Close)
			scope.Add(t.stopRouteUpdates)
			monitor.Start("initialize auto-redirect")
			err = t.startAutoRedirect()
			monitor.Finish()
			if err != nil {
				return E.Cause(err, "auto-redirect")
			}
		}
	}
	return nil
}

// stopRouteUpdates keeps the rule sets from changing the routes or the
// firewall from now on: what is set after the closing would stay behind.
func (t *Inbound) stopRouteUpdates() error {
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()
	t.routeActive = false
	return nil
}

// startAutoRedirect starts the firewall with the addresses the rule sets have
// now: they may have changed since the interface opened.
func (t *Inbound) startAutoRedirect() error {
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()
	var err error
	t.withRouteAddressSets(func() {
		err = t.autoRedirect.Start()
	})
	t.routeActive = err == nil
	return err
}

// updateRouteAddressSet gives the firewall the addresses of the rule sets
// again after one changed. Rule sets change at the same time: one update
// must not drop the addresses while another one writes them.
func (t *Inbound) updateRouteAddressSet(adapter.RuleSet) {
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()
	if !t.routeActive {
		return
	}
	t.withRouteAddressSets(t.autoRedirect.UpdateRouteAddressSet)
}

// withRouteAddressSets runs action, which reads the addresses, while they are
// extracted from the rule sets; callers hold routeAccess.
func (t *Inbound) withRouteAddressSets(action func()) {
	t.routeAddressSet = common.FlatMap(t.routeRuleSet, adapter.RuleSet.ExtractIPSet)
	t.routeExcludeAddressSet = common.FlatMap(t.routeExcludeRuleSet, adapter.RuleSet.ExtractIPSet)
	action()
	t.routeAddressSet = nil
	t.routeExcludeAddressSet = nil
}

// FixedRouteRuleSets are the route rule sets whose changes take a restart to
// reach the routes of the interface: only macOS and, with auto_route, Linux
// change them while it runs. With auto_redirect the firewall follows the rule
// sets instead.
func (t *Inbound) FixedRouteRuleSets() []string {
	switch {
	case t.usePlatformInterface, t.enableAutoRedirect:
		return nil
	case canUpdateRoutes && (t.tunOptions.AutoRoute || C.IsDarwin):
		return nil
	case C.IsWindows && !t.tunOptions.AutoRoute:
		// The interface has no routes.
		return nil
	}
	return common.Map(slices.Concat(t.routeRuleSet, t.routeExcludeRuleSet), adapter.RuleSet.Name)
}

// addRuleSetRoutes sets the route addresses of options to the configured
// ones and those of the route rule sets.
func (t *Inbound) addRuleSetRoutes(options *tun.Options) {
	add := func(inet4Address, inet6Address []netip.Prefix, ruleSets []adapter.RuleSet) ([]netip.Prefix, []netip.Prefix) {
		inet4Address, inet6Address = slices.Clone(inet4Address), slices.Clone(inet6Address)
		for _, ipSet := range common.FlatMap(ruleSets, adapter.RuleSet.ExtractIPSet) {
			for _, prefix := range ipSet.Prefixes() {
				if prefix.Addr().Is4() {
					inet4Address = append(inet4Address, prefix)
				} else {
					inet6Address = append(inet6Address, prefix)
				}
			}
		}
		// Linux refuses to add a route twice.
		return common.Uniq(inet4Address), common.Uniq(inet6Address)
	}
	options.Inet4RouteAddress, options.Inet6RouteAddress = add(t.tunOptions.Inet4RouteAddress, t.tunOptions.Inet6RouteAddress, t.routeRuleSet)
	options.Inet4RouteExcludeAddress, options.Inet6RouteExcludeAddress = add(t.tunOptions.Inet4RouteExcludeAddress, t.tunOptions.Inet6RouteExcludeAddress, t.routeExcludeRuleSet)
}

// updateRouteOptions sets the routes of the interface again after a route
// rule set changed, without auto_redirect.
func (t *Inbound) updateRouteOptions(adapter.RuleSet) {
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()
	if !t.routeActive {
		return
	}
	options := t.routeOptions
	t.addRuleSetRoutes(&options)
	// Setting the routes drops them for a moment: only do so for others.
	if !t.routeBroken && sameRoutes(&t.routeOptions, &options) {
		return
	}
	if len(t.FixedRouteRuleSets()) > 0 {
		t.logger.Warn("the addresses of the route rule-sets changed: the routes follow after a restart")
		return
	}
	err := t.tunIf.UpdateRouteOptions(options)
	if err == nil {
		t.routeOptions = options
		t.routeBroken = false
		t.logger.Info("updated routes from rule-sets")
		return
	}
	t.logger.Error(E.Cause(err, "update routes from rule-sets"))
	err = t.tunIf.UpdateRouteOptions(t.routeOptions)
	t.routeBroken = err != nil
	if err != nil {
		t.logger.Error(E.Cause(err, "restore routes"))
	}
}

// sameRoutes reports whether the interface gets the same routes from both
// options.
func sameRoutes(oldOptions, newOptions *tun.Options) bool {
	oldRanges, err := oldOptions.BuildAutoRouteRanges(false)
	if err != nil {
		return false
	}
	newRanges, err := newOptions.BuildAutoRouteRanges(false)
	if err != nil {
		return false
	}
	slices.SortFunc(oldRanges, netip.Prefix.Compare)
	slices.SortFunc(newRanges, netip.Prefix.Compare)
	return slices.Equal(oldRanges, newRanges)
}

func (t *Inbound) InterfaceUpdated(ctx context.Context) {
	tunStack := t.tunStack
	if tunStack != nil {
		tunStack.ResetNetwork()
	}
}

func (t *Inbound) FlushSystemDNSCache() {
	linuxTUN, isLinuxTUN := t.tunIf.(tun.LinuxTUN)
	if !isLinuxTUN {
		return
	}
	serviceManager := service.FromContext[adapter.ServiceManager](t.ctx)
	if slices.ContainsFunc(serviceManager.Services(), func(it adapter.Service) bool {
		return it.Type() == C.TypeResolved
	}) {
		return
	}
	linuxTUN.FlushDNSCache()
}

func (t *Inbound) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if slices.Contains(t.dnsHijackAddress, destination.Addr()) {
		if network == uint8(header.UDPProtocolNumber) {
			return tun.FlowVerdict{Action: tun.ActionHijackDNS}
		}
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	return adapter.JudgeFlow(t.router, adapter.InboundContext{Inbound: t.tag, InboundType: C.TypeTun}, network, source, destination, firstPacket)
}

func (t *Inbound) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(t.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypeTun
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
	metadata.InboundType = C.TypeTun
	metadata.Source = source
	metadata.Destination = destination
	if slices.Contains(t.dnsHijackAddress, destination.Addr) {
		metadata.Protocol = C.ProtocolDNS
	}
	if metadata.Protocol == C.ProtocolDNS {
		t.logger.InfoContext(ctx, "inbound DNS connection from ", metadata.Source)
	} else {
		t.logger.InfoContext(ctx, "inbound connection from ", metadata.Source)
		t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	}
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypeTun
	metadata.Source = source
	metadata.Destination = destination
	if slices.Contains(t.dnsHijackAddress, destination.Addr) {
		metadata.Protocol = C.ProtocolDNS
	}
	if metadata.Protocol == C.ProtocolDNS {
		t.logger.InfoContext(ctx, "inbound DNS packet connection from ", metadata.Source)
	} else {
		t.logger.InfoContext(ctx, "inbound packet connection from ", metadata.Source)
		t.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	}
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

type autoRedirectHandler Inbound

func (t *autoRedirectHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return (*Inbound)(t).JudgeFlow(network, source, destination, firstPacket)
}

func (t *autoRedirectHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypeTun
	metadata.Source = source
	metadata.Destination = destination
	if slices.Contains(t.dnsHijackAddress, destination.Addr) {
		metadata.Protocol = C.ProtocolDNS
	}
	if metadata.Protocol == C.ProtocolDNS {
		t.logger.InfoContext(ctx, "inbound redirect DNS connection from ", metadata.Source)
	} else {
		t.logger.InfoContext(ctx, "inbound redirect connection from ", metadata.Source)
		t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	}
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *autoRedirectHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	panic("unexcepted")
}

func (t *autoRedirectHandler) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	(*Inbound)(t).NewDNSPacket(payload, source, destination, writer)
}
