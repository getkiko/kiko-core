package box

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/lifecycle"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"go4.org/netipx"
)

var _ adapter.LiveConfigApplier = (*Box)(nil)

var (
	// liveRetireDelay is the minimum time replaced outbounds and DNS servers
	// stay open, so that dials that already resolved them can finish.
	liveRetireDelay = 60 * time.Second
	// liveRetirePoll is the interval to recheck pins that still hold a
	// replaced outbound or DNS server.
	liveRetirePoll = 10 * time.Second
	// liveRuleCloseDelay keeps replaced rules open for in-flight matches.
	liveRuleCloseDelay = 5 * time.Second
	// liveInboundsStartedHook runs in tests while the new inbounds listen
	// and their rules are not committed yet.
	liveInboundsStartedHook func()
	// liveRulesCommittedHook runs in tests once the new rules are in use and
	// before the callbacks of the rule sets run.
	liveRulesCommittedHook func()
)

// LiveSnapshot returns the configuration applied by the last successful live
// apply, or nil if the instance still runs the configuration it was created with.
func (s *Box) LiveSnapshot() []byte {
	s.liveAccess.Lock()
	defer s.liveAccess.Unlock()
	if !s.liveApplied {
		return nil
	}
	return s.liveSnapshot
}

// ApplyLiveConfig applies changes to inbounds other than TUN, route rules,
// route.final, outbounds, DNS servers, DNS rules and HTTPS decryption without
// recreating the instance. Other changes
// are reported as RestartRequired. A non-nil error means nothing was applied.
func (s *Box) ApplyLiveConfig(ctx context.Context, content []byte, revision int64) (adapter.LiveConfigResult, error) {
	s.liveAccess.Lock()
	defer s.liveAccess.Unlock()
	if s.liveSnapshot == nil {
		return adapter.LiveConfigResult{}, E.New("live apply is unavailable for this instance")
	}
	if s.scope.Context().Err() != nil {
		return adapter.LiveConfigResult{}, E.New("instance is closed")
	}
	oldOptions, err := json.UnmarshalExtendedContext[option.Options](s.ctx, s.liveSnapshot)
	if err != nil {
		return adapter.LiveConfigResult{}, E.Cause(err, "decode current configuration")
	}
	newOptions, err := json.UnmarshalExtendedContext[option.Options](s.ctx, content)
	if err != nil {
		return adapter.LiveConfigResult{}, E.Cause(err, "decode configuration")
	}
	reason, err := s.liveRestartReason(oldOptions, newOptions)
	if err != nil {
		return adapter.LiveConfigResult{}, err
	}
	if reason != "" {
		return adapter.LiveConfigResult{RestartRequired: true, Reason: reason}, nil
	}
	ruleSets, reason, err := s.prepareRuleSets(common.PtrValueOrDefault(oldOptions.Route).RuleSet, common.PtrValueOrDefault(newOptions.Route).RuleSet)
	if err != nil {
		return adapter.LiveConfigResult{}, err
	}
	if reason != "" {
		return adapter.LiveConfigResult{RestartRequired: true, Reason: reason}, nil
	}
	defer ruleSets.close()
	err = s.applyLive(oldOptions, newOptions, ruleSets)
	if err != nil {
		return adapter.LiveConfigResult{}, err
	}
	s.liveSnapshot = append([]byte(nil), content...)
	s.liveApplied = true
	if state := service.FromContext[*lifecycle.Instance](s.ctx); state != nil {
		configRevision := apiConfigRevision(newOptions)
		if configRevision == "" {
			configRevision = strconv.FormatInt(revision, 10)
		}
		state.SetRevision(configRevision)
	}
	s.logger.Info("live apply: configuration applied")
	return adapter.LiveConfigResult{Applied: true}, nil
}

func apiConfigRevision(options option.Options) string {
	var revision string
	for _, entry := range options.Services {
		if api, isAPI := entry.Options.(*option.APIServiceOptions); isAPI {
			revision = api.ConfigRevision
			if entry.Tag == "kiko-api" {
				break
			}
		}
	}
	return revision
}

func (s *Box) liveRestartReason(oldOptions, newOptions option.Options) (string, error) {
	type section struct {
		reason   string
		oldValue any
		newValue any
	}
	oldRoute := common.PtrValueOrDefault(oldOptions.Route)
	newRoute := common.PtrValueOrDefault(newOptions.Route)
	oldDNS := common.PtrValueOrDefault(oldOptions.DNS)
	newDNS := common.PtrValueOrDefault(newOptions.DNS)
	sections := []section{
		{"TUN changed, restart required", liveTUNInbounds(oldOptions.Inbounds), liveTUNInbounds(newOptions.Inbounds)},
		{"endpoints changed, restart required", oldOptions.Endpoints, newOptions.Endpoints},
		{"services changed, restart required", liveServices(oldOptions.Services), liveServices(newOptions.Services)},
		{"HTTP clients changed, restart required", oldOptions.HTTPClients, newOptions.HTTPClients},
		{"experimental options (cache, API and others) changed, restart required", oldOptions.Experimental, newOptions.Experimental},
		{"log options changed, restart required", oldOptions.Log, newOptions.Log},
		{"NTP options changed, restart required", oldOptions.NTP, newOptions.NTP},
		{"certificate options changed, restart required", oldOptions.Certificate, newOptions.Certificate},
		{"certificate providers changed, restart required", oldOptions.CertificateProviders, newOptions.CertificateProviders},
		{"network namespaces changed, restart required", oldOptions.NetworkNamespaces, newOptions.NetworkNamespaces},
		{"rule sets changed, restart required", liveRuleSets(oldRoute.RuleSet), liveRuleSets(newRoute.RuleSet)},
		{"DHCP lease files changed, restart required", oldRoute.DHCPLeaseFiles, newRoute.DHCPLeaseFiles},
		{"global route options changed, restart required", liveRouteRest(oldRoute), liveRouteRest(newRoute)},
		{"global DNS options changed, restart required", liveDNSRest(oldDNS), liveDNSRest(newDNS)},
		{"FakeIP servers changed, restart required", fakeIPServers(oldDNS), fakeIPServers(newDNS)},
		{"default DNS server type changed, restart required", defaultDNSServerType(oldDNS), defaultDNSServerType(newDNS)},
	}
	for _, it := range sections {
		equal, err := s.optionsEqual(it.oldValue, it.newValue)
		if err != nil {
			return "", err
		}
		if !equal {
			return it.reason, nil
		}
	}
	reason, err := s.inboundRestartReason(oldOptions, newOptions)
	if err != nil || reason != "" {
		return reason, err
	}
	if route.NeedFindProcess(newRoute, newDNS) && !s.router.NeedFindProcess() {
		return "new rules need process matching, restart required", nil
	}
	if route.NeedFindNeighbor(newRoute, newDNS) && !s.router.NeedFindNeighbor() {
		return "new rules need neighbor device resolution, restart required", nil
	}
	return "", nil
}

func (s *Box) optionsEqual(oldValue, newValue any) (bool, error) {
	oldContent, err := json.MarshalContext(s.ctx, addressableOptions(oldValue))
	if err != nil {
		return false, err
	}
	newContent, err := json.MarshalContext(s.ctx, addressableOptions(newValue))
	if err != nil {
		return false, err
	}
	return bytes.Equal(oldContent, newContent), nil
}

// addressableOptions converts slices to element pointers, since typed option
// wrappers implement context marshaling on pointer receivers.
func addressableOptions(value any) any {
	reflectValue := reflect.ValueOf(value)
	if reflectValue.Kind() != reflect.Slice {
		return value
	}
	elements := make([]any, reflectValue.Len())
	for i := range elements {
		elements[i] = reflectValue.Index(i).Addr().Interface()
	}
	return elements
}

func liveServices(services []option.Service) []option.Service {
	services = append([]option.Service(nil), services...)
	for i, entry := range services {
		if api, isAPI := entry.Options.(*option.APIServiceOptions); isAPI && api.ConfigRevision != "" {
			apiCopy := *api
			apiCopy.ConfigRevision = ""
			services[i].Options = &apiCopy
		}
	}
	return services
}

// liveRuleSets are rule sets without their overrides and the rules of the
// inline ones, which a live apply reloads in place (prepareRuleSets).
func liveRuleSets(ruleSets []option.RuleSet) []option.RuleSet {
	ruleSets = append([]option.RuleSet(nil), ruleSets...)
	for i := range ruleSets {
		ruleSets[i].Overrides = nil
		if ruleSets[i].Type == C.RuleSetTypeInline {
			ruleSets[i].InlineOptions = option.PlainRuleSet{}
		}
	}
	return ruleSets
}

// liveRuleSet is a rule set that a live apply gives new inline rules or
// overrides.
type liveRuleSet interface {
	PrepareReload(options option.RuleSet) (*rule.PreparedReload, error)
}

// liveFixedRoutes is a TUN inbound that keeps the routes it started with
// when the rule sets they come from change.
type liveFixedRoutes interface {
	FixedRouteRuleSets() []string
}

// liveRuleSetReloads are the rule sets a live apply changes. They hold off
// other updates of those rule sets until close.
type liveRuleSetReloads struct {
	tags    []string
	reloads []*rule.PreparedReload
}

// metadata is what the DNS rules of the live apply are built for.
func (r *liveRuleSetReloads) metadata() map[string]adapter.RuleSetMetadata {
	metadata := make(map[string]adapter.RuleSetMetadata, len(r.tags))
	for i, tag := range r.tags {
		metadata[tag] = r.reloads[i].Metadata()
	}
	return metadata
}

// commit puts the changes in use, without the callbacks of the rule sets.
func (r *liveRuleSetReloads) commit() {
	for _, reload := range r.reloads {
		reload.Commit()
	}
}

// close runs the callbacks of the changes that were committed, which may
// take a while, and drops them otherwise.
func (r *liveRuleSetReloads) close() {
	for _, reload := range r.reloads {
		reload.Close()
	}
}

// ruleSetChanges reports, per rule set of newSets, whether its overrides or
// inline rules differ from oldSets.
func (s *Box) ruleSetChanges(oldSets, newSets []option.RuleSet) ([]bool, error) {
	changes := make([]bool, len(newSets))
	for i, ruleSet := range newSets {
		if i >= len(oldSets) {
			continue
		}
		equal, err := s.optionsEqual(oldSets[i].Overrides, ruleSet.Overrides)
		if err != nil {
			return nil, err
		}
		if equal && ruleSet.Type == C.RuleSetTypeInline {
			equal, err = s.optionsEqual(oldSets[i].InlineOptions.Rules, ruleSet.InlineOptions.Rules)
			if err != nil {
				return nil, err
			}
		}
		changes[i] = !equal
	}
	return changes, nil
}

// prepareRuleSets builds the inline rules and the overrides of newSets that
// changed. liveRestartReason has made sure both lists hold the same rule
// sets in the same order. The reason asks for a restart when a remote rule
// set would need a download for its new overrides, or a TUN cannot change the
// routes it took from a rule set.
func (s *Box) prepareRuleSets(oldSets, newSets []option.RuleSet) (reloads *liveRuleSetReloads, reason string, err error) {
	changes, err := s.ruleSetChanges(oldSets, newSets)
	if err != nil {
		return nil, "", err
	}
	fixedRoutes := make(map[string]bool)
	for _, inbound := range s.inbound.Inbounds() {
		if user, isUser := inbound.(liveFixedRoutes); isUser {
			for _, tag := range user.FixedRouteRuleSets() {
				fixedRoutes[tag] = true
			}
		}
	}
	reloads = &liveRuleSetReloads{}
	defer func() {
		if err != nil || reason != "" {
			reloads.close()
			reloads = nil
		}
	}()
	for i, ruleSet := range newSets {
		if !changes[i] {
			continue
		}
		for _, tag := range ruleSet.Tag {
			current, loaded := s.router.RuleSet(tag)
			if !loaded {
				return reloads, "", E.New("rule-set not found: ", tag)
			}
			reloader, canReload := current.(liveRuleSet)
			if !canReload {
				return reloads, "", E.New("rule-set ", tag, " cannot be reloaded")
			}
			reload, err := reloader.PrepareReload(ruleSet)
			if errors.Is(err, rule.ErrRuleSetNoContent) {
				return reloads, "overrides of rule set " + tag + " changed, restart required", nil
			}
			if err != nil {
				return reloads, "", E.Cause(err, "reload rule-set ", tag)
			}
			reloads.tags = append(reloads.tags, tag)
			reloads.reloads = append(reloads.reloads, reload)
			if fixedRoutes[tag] && !sameAddresses(current.ExtractIPSet(), reload.ExtractIPSet()) {
				return reloads, "TUN changed, restart required", nil
			}
		}
	}
	return reloads, "", nil
}

func sameAddresses(oldSets, newSets []*netipx.IPSet) bool {
	prefixes := func(sets []*netipx.IPSet) []netip.Prefix {
		prefixes := common.FlatMap(sets, (*netipx.IPSet).Prefixes)
		slices.SortFunc(prefixes, netip.Prefix.Compare)
		return slices.Compact(prefixes)
	}
	return slices.Equal(prefixes(oldSets), prefixes(newSets))
}

func liveRouteRest(options option.RouteOptions) *option.RouteOptions {
	options.Rules = nil
	options.RuleSet = nil
	options.Final = ""
	options.FindProcess = false
	options.FindNeighbor = false
	options.DHCPLeaseFiles = nil
	return &options
}

func liveDNSRest(options option.DNSOptions) *option.DNSOptions {
	options.Servers = nil
	options.Rules = nil
	options.Final = ""
	return &options
}

func fakeIPServers(options option.DNSOptions) []option.DNSServerOptions {
	return common.Filter(options.Servers, func(it option.DNSServerOptions) bool {
		return it.Type == C.DNSTypeFakeIP
	})
}

func defaultDNSServerType(options option.DNSOptions) string {
	for i, server := range options.Servers {
		if options.Final == "" || dnsServerTag(i, server) == options.Final {
			return server.Type
		}
	}
	return C.DNSTypeLocal
}

// liveTUNInbounds are the TUN inbounds with the tags they run with; a live
// apply leaves them untouched.
func liveTUNInbounds(inbounds []option.Inbound) []option.Inbound {
	var tunInbounds []option.Inbound
	for i, inboundOptions := range inbounds {
		if inboundOptions.Type != C.TypeTun {
			continue
		}
		inboundOptions.Tag = inboundTag(i, inboundOptions)
		tunInbounds = append(tunInbounds, inboundOptions)
	}
	return tunInbounds
}

// liveInboundChanges are the inbounds other than TUN that a live apply
// closes and creates. A changed inbound is closed and created again.
type liveInboundChanges struct {
	// order is the tags of the new inbounds.
	order   []string
	options map[string]option.Inbound
	// created is the tags of the inbounds to create.
	created map[string]bool
	// removed is the tags of the running inbounds to close, in their order.
	removed    []string
	oldOptions map[string]option.Inbound
	// tags and oldTags are the tags of all new and old inbounds, TUN too.
	tags    []string
	oldTags []string
}

func (s *Box) inboundChanges(oldInbounds, newInbounds []option.Inbound) (liveInboundChanges, error) {
	changes := liveInboundChanges{
		options:    make(map[string]option.Inbound),
		created:    make(map[string]bool),
		oldOptions: make(map[string]option.Inbound),
	}
	oldContent := make(map[string][]byte)
	var oldOrder []string
	for i, inboundOptions := range oldInbounds {
		tag := inboundTag(i, inboundOptions)
		changes.oldTags = append(changes.oldTags, tag)
		if inboundOptions.Type == C.TypeTun {
			continue
		}
		content, err := json.MarshalContext(s.ctx, &inboundOptions)
		if err != nil {
			return liveInboundChanges{}, err
		}
		oldOrder = append(oldOrder, tag)
		oldContent[tag] = content
		changes.oldOptions[tag] = inboundOptions
	}
	tags := make(map[string]bool)
	for i, inboundOptions := range newInbounds {
		tag := inboundTag(i, inboundOptions)
		if tags[tag] {
			return liveInboundChanges{}, E.New("duplicate inbound tag: ", tag)
		}
		tags[tag] = true
		changes.tags = append(changes.tags, tag)
		if inboundOptions.Type == C.TypeTun {
			continue
		}
		changes.order = append(changes.order, tag)
		changes.options[tag] = inboundOptions
		content, err := json.MarshalContext(s.ctx, &inboundOptions)
		if err != nil {
			return liveInboundChanges{}, err
		}
		if !bytes.Equal(oldContent[tag], content) {
			changes.created[tag] = true
		}
	}
	for _, tag := range oldOrder {
		if _, loaded := changes.options[tag]; !loaded || changes.created[tag] {
			changes.removed = append(changes.removed, tag)
		}
	}
	return changes, nil
}

// inboundRestartReason asks for a restart when an inbound that a
// Shadowsocks manager service manages would be closed: the service keeps
// the running one.
func (s *Box) inboundRestartReason(oldOptions, newOptions option.Options) (string, error) {
	changes, err := s.inboundChanges(oldOptions.Inbounds, newOptions.Inbounds)
	if err != nil {
		return "", err
	}
	managed := make(map[string]bool)
	for _, entry := range oldOptions.Services {
		ssmOptions, isSSM := entry.Options.(*option.SSMAPIServiceOptions)
		if !isSSM || ssmOptions.Servers == nil {
			continue
		}
		for _, server := range ssmOptions.Servers.Entries() {
			managed[server.Value] = true
		}
	}
	for _, tag := range changes.removed {
		if managed[tag] {
			return "managed Shadowsocks inbound " + tag + " changed, restart required", nil
		}
	}
	return "", nil
}

// restoreInbounds starts again the inbounds that a failed live apply closed,
// at their old places.
func (s *Box) restoreInbounds(tags []string, changes liveInboundChanges) {
	for _, tag := range tags {
		inboundOptions := changes.oldOptions[tag]
		staging := s.inbound.NewStaging(s.logger, changes.oldTags)
		err := staging.Create(
			s.ctx,
			s.router,
			s.logFactory.NewLogger(F.ToString("inbound/", inboundOptions.Type, "[", tag, "]")),
			tag,
			inboundOptions.Type,
			inboundOptions.Options,
		)
		if err == nil {
			err = staging.Start()
		}
		if err != nil {
			staging.Discard()
			s.logger.Error(E.Cause(err, "live apply: restore inbound[", tag, "]"))
			continue
		}
		staging.Commit()
	}
}

func inboundTag(index int, options option.Inbound) string {
	if options.Tag != "" {
		return options.Tag
	}
	return F.ToString(index)
}

func outboundTag(index int, options option.Outbound) string {
	if options.Tag != "" {
		return options.Tag
	}
	return F.ToString(index)
}

func dnsServerTag(index int, options option.DNSServerOptions) string {
	if options.Tag != "" {
		return options.Tag
	}
	return F.ToString(index)
}

func (s *Box) applyLive(oldOptions, newOptions option.Options, ruleSets *liveRuleSetReloads) error {
	newRoute := common.PtrValueOrDefault(newOptions.Route)
	newDNS := common.PtrValueOrDefault(newOptions.DNS)

	inboundChanges, err := s.inboundChanges(oldOptions.Inbounds, newOptions.Inbounds)
	if err != nil {
		return err
	}

	oldOutbounds := make(map[string][]byte)
	for i, outboundOptions := range oldOptions.Outbounds {
		content, err := json.MarshalContext(s.ctx, &outboundOptions)
		if err != nil {
			return err
		}
		oldOutbounds[outboundTag(i, outboundOptions)] = content
	}
	outboundOrder := make([]string, 0, len(newOptions.Outbounds))
	newOutbounds := make(map[string]option.Outbound)
	changedOutbounds := make(map[string]bool)
	for i, outboundOptions := range newOptions.Outbounds {
		tag := outboundTag(i, outboundOptions)
		if _, loaded := newOutbounds[tag]; loaded {
			return E.New("duplicate outbound tag: ", tag)
		}
		outboundOrder = append(outboundOrder, tag)
		newOutbounds[tag] = outboundOptions
		content, err := json.MarshalContext(s.ctx, &outboundOptions)
		if err != nil {
			return err
		}
		if !bytes.Equal(oldOutbounds[tag], content) {
			changedOutbounds[tag] = true
		}
	}
	removedOutbounds := make(map[string]bool)
	for tag := range oldOutbounds {
		if _, loaded := newOutbounds[tag]; !loaded {
			removedOutbounds[tag] = true
		}
	}
	// Groups and detour users cache resolved outbounds, so rebuild dependents transitively.
	for {
		var added bool
		for _, tag := range outboundOrder {
			if changedOutbounds[tag] {
				continue
			}
			current, loaded := s.outbound.Outbound(tag)
			if !loaded {
				changedOutbounds[tag] = true
				added = true
				continue
			}
			if common.Any(current.Dependencies(), func(it string) bool {
				return changedOutbounds[it] || removedOutbounds[it]
			}) {
				changedOutbounds[tag] = true
				added = true
			}
		}
		if !added {
			break
		}
	}

	oldServers := make(map[string][]byte)
	for i, serverOptions := range common.PtrValueOrDefault(oldOptions.DNS).Servers {
		content, err := json.MarshalContext(s.ctx, &serverOptions)
		if err != nil {
			return err
		}
		oldServers[dnsServerTag(i, serverOptions)] = content
	}
	serverOrder := make([]string, 0, len(newDNS.Servers))
	newServers := make(map[string]option.DNSServerOptions)
	changedServers := make(map[string]bool)
	for i, serverOptions := range newDNS.Servers {
		tag := dnsServerTag(i, serverOptions)
		if _, loaded := newServers[tag]; loaded {
			return E.New("duplicate DNS server tag: ", tag)
		}
		serverOrder = append(serverOrder, tag)
		newServers[tag] = serverOptions
		content, err := json.MarshalContext(s.ctx, &serverOptions)
		if err != nil {
			return err
		}
		if !bytes.Equal(oldServers[tag], content) {
			changedServers[tag] = true
		}
	}
	removedServers := make(map[string]bool)
	for tag := range oldServers {
		if _, loaded := newServers[tag]; !loaded {
			removedServers[tag] = true
		}
	}
	for {
		var added bool
		for _, tag := range serverOrder {
			if changedServers[tag] {
				continue
			}
			current, loaded := s.dnsTransport.Transport(tag)
			if !loaded {
				changedServers[tag] = true
				added = true
				continue
			}
			if common.Any(current.Dependencies(), func(it string) bool {
				return changedServers[it] || removedServers[it]
			}) {
				changedServers[tag] = true
				added = true
			}
		}
		if !added {
			break
		}
	}

	outboundStaging := s.outbound.NewStaging(newRoute.Final, outboundOrder)
	transportStaging := s.dnsTransport.NewStaging(newDNS.Final, serverOrder)
	stagingCtx := service.ExtendContext(s.ctx)
	stagingCtx = service.ContextWith[adapter.OutboundManager](stagingCtx, outboundStaging.View())
	stagingCtx = service.ContextWith[adapter.DNSTransportManager](stagingCtx, transportStaging.View())
	inboundStaging := s.inbound.NewStaging(s.logger, inboundChanges.tags)
	var (
		routeRules []adapter.Rule
		dnsRules   *dns.PreparedRules
		committed  bool
	)
	defer func() {
		if committed {
			return
		}
		for _, routeRule := range routeRules {
			_ = routeRule.Close()
		}
		dnsRules.Close()
		outboundStaging.Discard()
		transportStaging.Discard()
		inboundStaging.Discard()
		s.restoreInbounds(inboundStaging.Closed(), inboundChanges)
	}()
	for tag := range removedServers {
		transportStaging.Remove(tag)
	}
	for _, tag := range serverOrder {
		if !changedServers[tag] {
			continue
		}
		serverOptions := newServers[tag]
		err := transportStaging.Create(
			stagingCtx,
			s.logFactory.NewLogger(F.ToString("dns/", serverOptions.Type, "[", tag, "]")),
			tag,
			serverOptions.Type,
			serverOptions.Options,
		)
		if err != nil {
			return E.Cause(err, "initialize DNS server[", tag, "]")
		}
	}
	for tag := range removedOutbounds {
		outboundStaging.Remove(tag)
	}
	for _, tag := range outboundOrder {
		if !changedOutbounds[tag] {
			continue
		}
		outboundOptions := newOutbounds[tag]
		outboundCtx := adapter.WithContext(stagingCtx, &adapter.InboundContext{
			Outbound: tag,
		})
		err := outboundStaging.Create(
			outboundCtx,
			s.router,
			s.logFactory.NewLogger(F.ToString("outbound/", outboundOptions.Type, "[", tag, "]")),
			tag,
			outboundOptions.Type,
			outboundOptions.Options,
		)
		if err != nil {
			return E.Cause(err, "initialize outbound[", tag, "]")
		}
	}
	for _, tag := range inboundChanges.order {
		if !inboundChanges.created[tag] {
			continue
		}
		inboundOptions := inboundChanges.options[tag]
		err = inboundStaging.Create(
			stagingCtx,
			s.router,
			s.logFactory.NewLogger(F.ToString("inbound/", inboundOptions.Type, "[", tag, "]")),
			tag,
			inboundOptions.Type,
			inboundOptions.Options,
		)
		if err != nil {
			return E.Cause(err, "initialize inbound[", tag, "]")
		}
	}
	err = outboundStaging.Start()
	if err != nil {
		return E.Cause(err, "start outbounds")
	}
	err = transportStaging.Start()
	if err != nil {
		return E.Cause(err, "start DNS servers")
	}
	for _, outbound := range outboundStaging.Staged() {
		if stateful, isStateful := outbound.(adapter.StatefulGroup); isStateful {
			if current, loaded := s.outbound.Outbound(outbound.Tag()); loaded {
				stateful.InheritGroupState(current)
			}
			continue
		}
		if outbound.Type() != C.TypeSelector {
			continue
		}
		current, loaded := s.outbound.Outbound(outbound.Tag())
		if !loaded || current.Type() != C.TypeSelector {
			continue
		}
		currentGroup, isGroup := current.(adapter.OutboundGroup)
		selector, isSelector := outbound.(interface{ SelectOutbound(tag string) bool })
		if !isGroup || !isSelector {
			continue
		}
		if selected := currentGroup.Selected(N.NetworkTCP); selected != nil {
			selector.SelectOutbound(selected.Tag())
		}
	}
	routeRules, err = s.router.BuildRules(stagingCtx, newRoute.Rules)
	if err != nil {
		return err
	}
	dnsRules, err = s.dnsRouter.BuildRules(stagingCtx, transportStaging.View(), newDNS.Rules, ruleSets.metadata())
	if err != nil {
		return err
	}
	// Experimental options need a restart, so the running debug options apply.
	err = checkMITMDebugOptions(newOptions.MITM, s.debugOptions)
	if err != nil {
		return err
	}
	commitMITM, err := s.mitm.Reload(newOptions.MITM)
	if err != nil {
		return E.Cause(err, "reload mitm")
	}
	err = route.ValidateScriptReferences(newOptions.Scripts, newRoute, newDNS)
	if err != nil {
		return err
	}
	commitScripts, err := s.mitm.ReloadScripts(newOptions.Scripts, newOptions.MITM)
	if err != nil {
		return E.Cause(err, "reload scripts")
	}
	// The inbounds that go close before their rules do, and the new ones
	// listen now, so that a listen failure fails the apply; their connections
	// wait for inboundStaging.Commit, after the new rules are in place.
	for _, tag := range inboundChanges.removed {
		inboundStaging.Remove(tag)
	}
	err = inboundStaging.Start()
	if err != nil {
		return E.Cause(err, "start inbounds")
	}
	if liveInboundsStartedHook != nil {
		liveInboundsStartedHook()
	}
	if s.dnsRouter.Outdated(dnsRules) {
		dnsRules.Close()
		dnsRules, err = s.dnsRouter.BuildRules(stagingCtx, transportStaging.View(), newDNS.Rules, ruleSets.metadata())
		if err != nil {
			return err
		}
	}
	if route.NeedFindProcess(newRoute, newDNS) {
		s.router.RequireFindProcess()
	}
	oldDNSRules, err := s.dnsRouter.SwapRules(dnsRules)
	if err != nil {
		return err
	}
	committed = true
	ruleSets.commit()
	s.router.UpdateRuleSetNeedFindProcess()
	commitMITM()
	commitScripts()
	retiredOutbounds := outboundStaging.Commit()
	retiredTransports := transportStaging.Commit()
	oldRouteRules := s.router.SwapRules(routeRules)
	s.dnsRouter.ClearCache()
	if liveRulesCommittedHook != nil {
		liveRulesCommittedHook()
	}
	inboundStaging.Commit()
	ruleSets.close()
	if len(inboundChanges.removed) > 0 || len(inboundChanges.created) > 0 {
		s.logger.Info("live apply: closed ", len(inboundChanges.removed), " and started ", len(inboundChanges.created), " inbound(s)")
	}
	for _, tag := range ruleSets.tags {
		s.logger.Info("live apply: reloaded rule-set ", tag)
	}
	s.referenceManager.Reload(newOptions)
	time.AfterFunc(liveRuleCloseDelay, func() {
		for _, routeRule := range oldRouteRules {
			_ = routeRule.Close()
		}
		for _, dnsRule := range oldDNSRules {
			_ = dnsRule.Close()
		}
	})
	if len(retiredOutbounds) > 0 {
		s.logger.Info("live apply: replaced ", len(retiredOutbounds), " outbound(s)")
		s.retireLater(s.outbound, common.Map(retiredOutbounds, func(it adapter.Outbound) any { return it }), func() {
			for _, outbound := range retiredOutbounds {
				err := s.outbound.CloseRetired(outbound)
				if err != nil {
					s.logger.Warn(E.Cause(err, "close retired outbound/", outbound.Type(), "[", outbound.Tag(), "]"))
				}
			}
		})
	}
	if len(retiredTransports) > 0 {
		s.logger.Info("live apply: replaced ", len(retiredTransports), " DNS server(s)")
		s.retireLater(s.dnsTransport, common.Map(retiredTransports, func(it adapter.DNSTransport) any { return it }), func() {
			for _, transport := range retiredTransports {
				err := s.dnsTransport.CloseRetired(transport)
				if err != nil {
					s.logger.Warn(E.Cause(err, "close retired dns/", transport.Type(), "[", transport.Tag(), "]"))
				}
			}
		})
	}
	return nil
}

// retireLater closes replaced objects once the grace period has passed and
// none of objects is pinned by a connection, flow or exchange anymore.
func (s *Box) retireLater(pinner adapter.ObjectPinner, objects []any, closeFunc func()) {
	done := s.scope.Context().Done()
	s.liveRetiring.Add(1)
	go func() {
		defer s.liveRetiring.Add(-1)
		timer := time.NewTimer(liveRetireDelay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-done:
			return
		}
		for pinner.Pinned(objects...) > 0 {
			timer.Reset(liveRetirePoll)
			select {
			case <-timer.C:
			case <-done:
				return
			}
		}
		closeFunc()
	}()
}
