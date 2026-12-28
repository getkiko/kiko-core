package box_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A live apply may add the first rule that uses a rule set: its content is
// there also when no rule used it at start, or while it was updated.
func TestLiveApplyUsesUnreferencedRuleSet(t *testing.T) {
	const content = `{"version": 3, "rules": [{"domain": ["a.test"]}]}`
	path := filepath.Join(t.TempDir(), "file.json")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, content)
	}))
	defer upstream.Close()
	for name, ruleSet := range map[string]string{
		"inline": `{"type": "inline", "tag": "set", "rules": [{"domain": ["a.test"]}]}`,
		"local":  `{"type": "local", "tag": "set", "format": "source", "path": ` + strconv.Quote(path) + `}`,
		"remote": `{"type": "remote", "tag": "set", "format": "source", "url": ` + strconv.Quote(upstream.URL+"/set.json") + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			config := func(rule string) string {
				return `{
  "log": {"disabled": true},
  "dns": {"servers": [{"type": "local", "tag": "l"}], "rules": [` + rule + `"action": "predefined", "answer": ["a.test. 60 IN A 192.0.2.1"]}]},
  "outbounds": [{"type": "direct", "tag": "d1"}, {"type": "direct", "tag": "d2"}],
  "route": {"rule_set": [` + ruleSet + `], "rules": [` + rule + `"outbound": "d2"}], "final": "d1"}
}`
			}
			for _, updated := range []bool{false, true} {
				if updated && name == "inline" {
					continue
				}
				t.Run("updated="+strconv.FormatBool(updated), func(t *testing.T) {
					ctx, _ := startLiveBox(t, config(`{"domain": ["other.test"], `))
					router := service.FromContext[adapter.Router](ctx)
					if updated {
						// No rule uses the rule set during the update.
						current, loaded := router.RuleSet("set")
						require.True(t, loaded)
						require.NoError(t, current.(interface {
							Update(ctx context.Context) error
						}).Update(context.Background()))
					}
					result, err := applyLive(t, ctx, config(`{"rule_set": ["set"], `))
					require.NoError(t, err)
					require.True(t, result.Applied, result.Reason)
					require.Len(t, router.Rules(), 1)
					require.True(t, router.Rules()[0].Match(&adapter.InboundContext{Domain: "a.test"}))
					addresses, err := service.FromContext[adapter.DNSRouter](ctx).Lookup(context.Background(), "a.test", adapter.DNSQueryOptions{})
					require.NoError(t, err)
					require.Len(t, addresses, 1)
					require.Equal(t, "192.0.2.1", addresses[0].String())
				})
			}
		})
	}
}

// dnsServer answers every A query with address on loopback and returns its
// port.
func dnsServer(t *testing.T, address string) int {
	t.Helper()
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	started := make(chan struct{})
	server := &mDNS.Server{
		PacketConn:        listener,
		NotifyStartedFunc: func() { close(started) },
		Handler: mDNS.HandlerFunc(func(writer mDNS.ResponseWriter, request *mDNS.Msg) {
			response := new(mDNS.Msg)
			response.SetReply(request)
			if request.Question[0].Qtype == mDNS.TypeA {
				response.Answer = []mDNS.RR{&mDNS.A{
					Hdr: mDNS.RR_Header{Name: request.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60},
					A:   net.ParseIP(address),
				}}
			}
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return listener.LocalAddr().(*net.UDPAddr).Port
}

// The DNS rules of a live apply are built for the rule sets of the same
// apply, not for the content the rule sets had before it.
func TestLiveApplyDNSRulesWithChangedRuleSet(t *testing.T) {
	const (
		domainSet = `{"domain": ["a.test"]}`
		ipSet     = `{"ip_cidr": ["192.0.2.0/24"]}`
		otherIPs  = `{"ip_cidr": ["203.0.113.0/24"]}`
		useSet    = `{"rule_set": ["set"], "server": "first"}`
		noRule    = `{"domain": ["other.test"], "server": "first"}`
		queryType = `{"query_type": ["AAAA"], "server": "final"}`
	)
	first, final := dnsServer(t, "192.0.2.1"), dnsServer(t, "198.51.100.1")
	config := func(set, rules string) string {
		return `{
  "log": {"disabled": true},
  "dns": {
    "servers": [
      {"type": "udp", "tag": "first", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(first) + `},
      {"type": "udp", "tag": "final", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(final) + `}
    ],
    "rules": [` + rules + `],
    "final": "final"
  },
  "outbounds": [{"type": "direct", "tag": "d1"}],
  "route": {"rule_set": [{"type": "inline", "tag": "set", "rules": [` + set + `]}], "final": "d1"}
}`
	}
	lookup := func(t *testing.T, ctx context.Context) string {
		t.Helper()
		addresses, err := service.FromContext[adapter.DNSRouter](ctx).Lookup(context.Background(), "a.test", adapter.DNSQueryOptions{})
		require.NoError(t, err)
		require.Len(t, addresses, 1)
		return addresses[0].String()
	}
	for _, it := range []struct {
		name                               string
		oldSet, oldRules, newSet, newRules string
		want                               string
	}{
		{"rule added, set gets addresses", domainSet, noRule, ipSet, useSet, "192.0.2.1"},
		{"rule added, set gets other addresses", domainSet, noRule, otherIPs, useSet, "198.51.100.1"},
		{"rule kept, set gets addresses", domainSet, useSet, ipSet, useSet, "192.0.2.1"},
		{"rule removed, set gets addresses", domainSet, useSet, ipSet, noRule, "198.51.100.1"},
		{"rule added, set gets domains", ipSet, noRule, domainSet, useSet, "192.0.2.1"},
		{"rule kept, set gets domains", ipSet, useSet, domainSet, useSet + "," + queryType, "192.0.2.1"},
	} {
		t.Run(it.name, func(t *testing.T) {
			fresh, _ := startLiveBox(t, config(it.newSet, it.newRules))
			require.Equal(t, it.want, lookup(t, fresh), "after a start")
			ctx, _ := startLiveBox(t, config(it.oldSet, it.oldRules))
			result, err := applyLive(t, ctx, config(it.newSet, it.newRules))
			require.NoError(t, err)
			require.True(t, result.Applied, result.Reason)
			require.Equal(t, it.want, lookup(t, ctx), "after a live apply")
		})
	}

	// Rules a start refuses leave the running configuration as it was.
	t.Run("refused", func(t *testing.T) {
		ctx, _ := startLiveBox(t, config(domainSet, queryType))
		_, err := applyLive(t, ctx, config(ipSet, queryType+","+useSet))
		require.Error(t, err)
		set, loaded := service.FromContext[adapter.Router](ctx).RuleSet("set")
		require.True(t, loaded)
		require.True(t, set.Match(&adapter.InboundContext{Domain: "a.test"}))
		require.Equal(t, "198.51.100.1", lookup(t, ctx))
		result, err := applyLive(t, ctx, config(domainSet, queryType+","+useSet))
		require.NoError(t, err)
		require.True(t, result.Applied, result.Reason)
		require.Equal(t, "192.0.2.1", lookup(t, ctx))
	})
}

// What follows a rule set, as the routes of a TUN do, may take a while: the
// whole new configuration is in use by then.
func TestLiveApplyRuleSetCallbacksSeeNewConfiguration(t *testing.T) {
	first, final := dnsServer(t, "192.0.2.1"), dnsServer(t, "198.51.100.1")
	config := func(server string, port int, domain, outbound string) string {
		return `{
  "log": {"disabled": true},
  "dns": {
    "servers": [
      {"type": "udp", "tag": "final", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(final) + `},
      {"type": "udp", "tag": "` + server + `", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(port) + `}
    ],
    "rules": [{"domain": ["a.test"], "server": "` + server + `"}],
    "final": "final"
  },
  "outbounds": [{"type": "direct", "tag": "` + outbound + `"}],
  "route": {
    "rule_set": [{"type": "inline", "tag": "x", "rules": [{"domain": ["` + domain + `"]}]}, {"type": "inline", "tag": "y", "rules": [{"domain": ["` + domain + `"]}]}],
    "rules": [{"rule_set": ["x"], "outbound": "` + outbound + `"}],
    "final": "` + outbound + `"
  }
}`
	}
	ctx, _ := startLiveBox(t, config("old", final, "old.test", "d1"))
	router := service.FromContext[adapter.Router](ctx)
	var calls int
	for _, tag := range []string{"x", "y"} {
		ruleSet, loaded := router.RuleSet(tag)
		require.True(t, loaded)
		ruleSet.RegisterCallback(func(adapter.RuleSet) {
			calls++
			for _, tag := range []string{"x", "y"} {
				ruleSet, _ := router.RuleSet(tag)
				require.True(t, ruleSet.Match(&adapter.InboundContext{Domain: "new.test"}))
			}
			addresses, err := service.FromContext[adapter.DNSRouter](ctx).Lookup(context.Background(), "a.test", adapter.DNSQueryOptions{})
			require.NoError(t, err)
			require.Equal(t, "192.0.2.1", addresses[0].String())
			_, loaded := service.FromContext[adapter.OutboundManager](ctx).Outbound("d2")
			require.True(t, loaded)
			require.True(t, router.Rules()[0].Match(&adapter.InboundContext{Domain: "new.test"}))
		})
	}
	result, err := applyLive(t, ctx, config("new", first, "new.test", "d2"))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	require.Equal(t, 2, calls)
}

// A rule set that updates by itself while a live apply runs counts for the
// new DNS rules too.
func TestLiveApplyDNSRulesWithRuleSetUpdatedMeanwhile(t *testing.T) {
	first, final := dnsServer(t, "192.0.2.1"), dnsServer(t, "198.51.100.1")
	path := filepath.Join(t.TempDir(), "file.json")
	write := func(rule string) {
		require.NoError(t, os.WriteFile(path, []byte(`{"version": 3, "rules": [`+rule+`]}`), 0o644))
	}
	config := func(rules string) string {
		return `{
  "log": {"disabled": true},
  "dns": {
    "servers": [
      {"type": "udp", "tag": "first", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(first) + `},
      {"type": "udp", "tag": "final", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(final) + `}
    ],
    "rules": [` + rules + `],
    "final": "final"
  },
  "outbounds": [{"type": "direct", "tag": "d1"}],
  "route": {"rule_set": [{"type": "local", "tag": "file", "format": "source", "path": ` + strconv.Quote(path) + `}], "final": "d1"}
}`
	}
	const (
		noRule = `{"domain": ["other.test"], "server": "first"}`
		useSet = `{"rule_set": ["file"], "server": "first"}`
	)
	apply := func(t *testing.T, rules string) (context.Context, adapter.LiveConfigResult, error) {
		write(`{"domain": ["a.test"]}`)
		ctx, _ := startLiveBox(t, config(noRule))
		defer box.SetLiveInboundsStartedHook(func() {
			write(`{"ip_cidr": ["192.0.2.0/24"]}`)
			ruleSet, loaded := service.FromContext[adapter.Router](ctx).RuleSet("file")
			require.True(t, loaded)
			require.NoError(t, ruleSet.(interface {
				Update(ctx context.Context) error
			}).Update(context.Background()))
		})()
		result, err := applyLive(t, ctx, config(rules))
		return ctx, result, err
	}
	lookup := func(t *testing.T, ctx context.Context) string {
		addresses, err := service.FromContext[adapter.DNSRouter](ctx).Lookup(context.Background(), "a.test", adapter.DNSQueryOptions{})
		require.NoError(t, err)
		require.Len(t, addresses, 1)
		return addresses[0].String()
	}
	t.Run("suits the rules", func(t *testing.T) {
		ctx, result, err := apply(t, useSet)
		require.NoError(t, err)
		require.True(t, result.Applied, result.Reason)
		require.Equal(t, "192.0.2.1", lookup(t, ctx))
	})
	t.Run("refused by the rules", func(t *testing.T) {
		ctx, _, err := apply(t, useSet+`, {"query_type": ["AAAA"], "server": "final"}`)
		require.Error(t, err)
		require.Equal(t, "198.51.100.1", lookup(t, ctx))
	})
}

// Process matching is on by the time rules with a rule set that has got
// process rules are in use.
func TestLiveApplyRuleSetProcessMatching(t *testing.T) {
	config := func(set, rule string) string {
		return `{
  "log": {"disabled": true},
  "outbounds": [{"type": "direct", "tag": "d1"}, {"type": "direct", "tag": "d2"}],
  "route": {
    "rule_set": [{"type": "inline", "tag": "set", "rules": [` + set + `]}],
    "rules": [` + rule + `],
    "final": "d1"
  }
}`
	}
	ctx, _ := startLiveBox(t, config(`{"domain": ["a.test"]}`, `{"domain": ["other.test"], "outbound": "d2"}`))
	router := service.FromContext[adapter.Router](ctx)
	require.False(t, router.NeedFindProcess())
	var calls int
	defer box.SetLiveRulesCommittedHook(func() {
		calls++
		require.True(t, router.NeedFindProcess())
	})()
	result, err := applyLive(t, ctx, config(`{"process_name": ["a"]}`, `{"rule_set": ["set"], "outbound": "d2"}`))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	require.Equal(t, 1, calls)
}

// clearHookCache is a cache file that runs onClear before it clears the DNS
// cache, which takes a while with store_dns.
type clearHookCache struct {
	adapter.CacheFile
	onClear func()
}

func (c *clearHookCache) ClearDNSCache() error {
	if c.onClear != nil {
		c.onClear()
	}
	return c.CacheFile.ClearDNSCache()
}

// New DNS rules go with the new content of the rule sets, also while the
// live apply clears the DNS cache.
func TestLiveApplyDNSRulesWhileClearingCache(t *testing.T) {
	private, public := dnsServer(t, "192.0.2.1"), dnsServer(t, "198.51.100.1")
	cachePath := filepath.Join(t.TempDir(), "cache.db")
	config := func(rule, domain string) string {
		return `{
  "log": {"disabled": true},
  "experimental": {"cache_file": {"enabled": true, "path": ` + strconv.Quote(cachePath) + `, "store_dns": true}},
  "dns": {
    "servers": [
      {"type": "udp", "tag": "private", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(private) + `},
      {"type": "udp", "tag": "public", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(public) + `}
    ],
    "rules": [{` + rule + `, "server": "private"}],
    "final": "public"
  },
  "outbounds": [{"type": "direct", "tag": "d1"}],
  "route": {"rule_set": [{"type": "inline", "tag": "set", "rules": [{"domain": ["` + domain + `"]}]}], "final": "d1"}
}`
	}
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config(`"domain": ["a.test"]`, "other.test")))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	defer instance.Close()
	cache := &clearHookCache{CacheFile: service.FromContext[adapter.CacheFile](ctx)}
	service.MustRegister[adapter.CacheFile](ctx, cache)
	require.NoError(t, instance.Start())

	var servers []string
	cache.onClear = func() {
		addresses, err := service.FromContext[adapter.DNSRouter](ctx).Lookup(context.Background(), "a.test", adapter.DNSQueryOptions{})
		require.NoError(t, err)
		servers = append(servers, addresses[0].String())
	}
	result, err := applyLive(t, ctx, config(`"rule_set": ["set"]`, "a.test"))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	require.Equal(t, []string{"192.0.2.1"}, servers)
}

// Connections to a new inbound do not wait for the callbacks of the rule
// sets.
func TestLiveApplyInboundsBeforeRuleSetCallbacks(t *testing.T) {
	config := func(domain string) string {
		return `{
  "log": {"disabled": true},
  "outbounds": [{"type": "direct", "tag": "d1"}],
  "route": {"rule_set": [{"type": "inline", "tag": "set", "rules": [{"domain": ["` + domain + `"]}]}], "final": "d1"}
}`
	}
	target, port := startEchoServer(t), freePort(t)
	ctx, _ := startLiveBox(t, config("old.test"))
	ruleSet, loaded := service.FromContext[adapter.Router](ctx).RuleSet("set")
	require.True(t, loaded)
	var calls int
	ruleSet.RegisterCallback(func(adapter.RuleSet) {
		calls++
		requireEcho(t, connectThrough(t, port, target))
	})
	result, err := applyLive(t, ctx, withInbounds(config("new.test"), mixedInbound("in", port, "")))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	require.Equal(t, 1, calls)
}

// A file that the DNS rules refused is read again once a live apply has
// brought rules that take it, and one they still refuse changes nothing.
func TestLiveApplyReadsRefusedRuleSetFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file.json")
	write := func(rule string) {
		require.NoError(t, os.WriteFile(path, []byte(`{"version": 3, "rules": [`+rule+`]}`), 0o644))
	}
	config := func(dnsRules, routeRule string) string {
		return `{
  "log": {"disabled": true},
  "dns": {"servers": [{"type": "local", "tag": "l"}], "rules": [` + dnsRules + `]},
  "outbounds": [{"type": "direct", "tag": "d1"}],
  "route": {
    "rule_set": [{"type": "local", "tag": "file", "format": "source", "path": ` + strconv.Quote(path) + `}],
    "rules": [{"domain": ["` + routeRule + `"], "outbound": "d1"}],
    "final": "d1"
  }
}`
	}
	const (
		useSet = `{"rule_set": ["file"], "server": "l"}`
		// With a query type, rules cannot filter by the answer's addresses.
		refusing = `{"query_type": ["AAAA"], "server": "l"}, ` + useSet
	)
	write(`{"domain": ["a.test"]}`)
	ctx, _ := startLiveBox(t, config(refusing, "one.test"))
	ruleSet, loaded := service.FromContext[adapter.Router](ctx).RuleSet("file")
	require.True(t, loaded)
	updatable := ruleSet.(interface {
		Update(ctx context.Context) error
		LastError() string
	})
	write(`{"ip_cidr": ["192.0.2.0/24"]}`)
	require.Error(t, updatable.Update(context.Background()))
	require.False(t, ruleSet.Metadata().ContainsIPCIDRRule)

	result, err := applyLive(t, ctx, config(refusing, "two.test"))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	require.False(t, ruleSet.Metadata().ContainsIPCIDRRule)
	require.NotEmpty(t, updatable.LastError())

	result, err = applyLive(t, ctx, config(useSet, "two.test"))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	require.True(t, ruleSet.Metadata().ContainsIPCIDRRule)
	require.Empty(t, updatable.LastError())

	// A file that cannot be read holds up no live apply.
	write(`{`)
	require.Error(t, updatable.Update(context.Background()))
	result, err = applyLive(t, ctx, config(useSet, "three.test"))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	require.True(t, ruleSet.Metadata().ContainsIPCIDRRule)
	require.NotEmpty(t, updatable.LastError())
}

// refusedFiles is an instance with two rule set files, "a" and "b", whose
// DNS rules (dnsRules of its config) refuse addresses in both.
type refusedFiles struct {
	t   *testing.T
	dir string
	ctx context.Context
}

const (
	useFileA = `{"rule_set": ["a"], "server": "l"}`
	useFileB = `{"rule_set": ["b"], "server": "l"}`
	// With a query type, rules cannot filter by the answer's addresses.
	queryTypeRule = `{"query_type": ["AAAA"], "server": "l"}`
)

func newRefusedFiles(t *testing.T) *refusedFiles {
	f := &refusedFiles{t: t, dir: t.TempDir()}
	f.write("a", `{"domain": ["a.test"]}`)
	f.write("b", `{"domain": ["b.test"]}`)
	f.ctx, _ = startLiveBox(t, f.config(queryTypeRule, useFileA, useFileB))
	return f
}

func (f *refusedFiles) path(tag string) string { return filepath.Join(f.dir, tag+".json") }

func (f *refusedFiles) write(tag, rule string) {
	require.NoError(f.t, os.WriteFile(f.path(tag), []byte(`{"version": 3, "rules": [`+rule+`]}`), 0o644))
}

func (f *refusedFiles) config(dnsRules ...string) string {
	return `{
  "log": {"disabled": true},
  "dns": {"servers": [{"type": "local", "tag": "l"}], "rules": [` + strings.Join(dnsRules, ",") + `]},
  "outbounds": [{"type": "direct", "tag": "d1"}],
  "route": {
    "rule_set": [
      {"type": "local", "tag": "a", "format": "source", "path": ` + strconv.Quote(f.path("a")) + `},
      {"type": "local", "tag": "b", "format": "source", "path": ` + strconv.Quote(f.path("b")) + `}
    ],
    "final": "d1"
  }
}`
}

func (f *refusedFiles) update(tag, rule string) error {
	f.write(tag, rule)
	ruleSet, _ := service.FromContext[adapter.Router](f.ctx).RuleSet(tag)
	return ruleSet.(interface {
		Update(ctx context.Context) error
	}).Update(context.Background())
}

func (f *refusedFiles) apply(dnsRules ...string) {
	f.t.Helper()
	result, err := applyLive(f.t, f.ctx, f.config(dnsRules...))
	require.NoError(f.t, err)
	require.True(f.t, result.Applied, result.Reason)
}

// requireUsed checks whether the addresses of the file of tag are in use.
func (f *refusedFiles) requireUsed(tag string, used bool) {
	f.t.Helper()
	ruleSet, _ := service.FromContext[adapter.Router](f.ctx).RuleSet(tag)
	require.Equal(f.t, used, ruleSet.Metadata().ContainsIPCIDRRule, "addresses of %s", tag)
	require.Equal(f.t, used, ruleSet.(interface{ LastError() string }).LastError() == "", "error of %s", tag)
}

// A refused file that the new rules take is in use although they refuse
// another one, whichever comes first.
func TestLiveApplyRefusedRuleSetFilesApart(t *testing.T) {
	const addresses = `{"ip_cidr": ["192.0.2.0/24"]}`
	for taken, other := range map[string]string{"a": "b", "b": "a"} {
		t.Run(taken, func(t *testing.T) {
			f := newRefusedFiles(t)
			require.Error(t, f.update("a", addresses))
			require.Error(t, f.update("b", addresses))
			use := map[string]string{"a": useFileA, "b": useFileB}
			f.apply(queryTypeRule, use[other])
			f.requireUsed(taken, true)
			f.requireUsed(other, false)
			f.apply(use[other])
			f.requireUsed(other, true)
		})
	}
}

// A rule set that updates during a live apply decides again which refused
// files the new rules take.
func TestLiveApplyRefusedRuleSetFileWithUpdateMeanwhile(t *testing.T) {
	f := newRefusedFiles(t)
	require.Error(t, f.update("a", `{"ip_cidr": ["192.0.2.0/24"]}`))
	var calls int
	defer box.SetLiveInboundsStartedHook(func() {
		calls++
		require.NoError(t, f.update("b", `{"query_type": ["AAAA"]}`))
	})()
	f.apply(useFileA, useFileB)
	require.Equal(t, 1, calls)
	f.requireUsed("a", false)
	// The live apply holds no rule set after it.
	require.NoError(t, f.update("a", `{"domain": ["a2.test"]}`))
}

// Refused files that the new rules take only together, or one only after
// another, are in use.
func TestLiveApplyRefusedRuleSetFilesTogether(t *testing.T) {
	const addresses, queryType = `{"ip_cidr": ["192.0.2.0/24"]}`, `{"domain": ["a.test"], "query_type": ["AAAA"]}`
	requireQueryTypes := func(t *testing.T, f *refusedFiles) {
		for _, tag := range []string{"a", "b"} {
			ruleSet, _ := service.FromContext[adapter.Router](f.ctx).RuleSet(tag)
			require.True(t, ruleSet.Metadata().ContainsDNSQueryTypeRule, tag)
		}
	}
	t.Run("only together", func(t *testing.T) {
		f := newRefusedFiles(t)
		f.write("a", addresses)
		f.write("b", addresses)
		f.ctx, _ = startLiveBox(t, f.config(useFileA, useFileB))
		require.Error(t, f.update("a", queryType))
		require.Error(t, f.update("b", queryType))
		f.apply(useFileA, useFileB, queryTypeRule)
		requireQueryTypes(t, f)
	})
	t.Run("one after the other", func(t *testing.T) {
		f := newRefusedFiles(t)
		f.write("b", addresses)
		f.ctx, _ = startLiveBox(t, f.config(useFileA, useFileB))
		require.Error(t, f.update("a", queryType))
		require.Error(t, f.update("b", queryType))
		f.apply(useFileA, useFileB)
		requireQueryTypes(t, f)
	})
}
