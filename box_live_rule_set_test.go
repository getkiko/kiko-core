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
