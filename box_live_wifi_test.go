package box_test

import (
	"strings"
	"testing"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// The core starts to watch the Wi-Fi state only as it starts: the first
// Wi-Fi rule of a live apply asks for a restart, where one helps.
func TestLiveApplyWIFIRules(t *testing.T) {
	type rules struct{ route, dns, set, add string }
	config := func(it rules) string {
		overrides := ""
		if it.add != "" {
			overrides = `, "overrides": {"add": [` + it.add + `]}`
		}
		return `{
  "log": {"disabled": true},
  "dns": {"servers": [{"type": "local", "tag": "l"}], "rules": [` + it.dns + `]},
  "outbounds": [{"type": "direct", "tag": "d1"}, {"type": "direct", "tag": "d2"}],
  "route": {
    "rule_set": [{"type": "inline", "tag": "set", "rules": [` + it.set + `]` + overrides + `}],
    "rules": [` + it.route + `],
    "final": "d1"
  }
}`
	}
	const (
		domain   = `{"domain": ["a.test"]}`
		useSet   = `{"rule_set": ["set"], "outbound": "d2"}`
		dnsPlain = `{"domain": ["a.test"], "server": "l"}`
	)
	plain := rules{route: useSet, dns: dnsPlain, set: domain}
	added := map[string]rules{
		"route rule":         {route: `{"wifi_ssid": ["home"], "outbound": "d2"}`, dns: dnsPlain, set: domain},
		"nested route rule":  {route: `{"type": "logical", "mode": "and", "rules": [{"wifi_bssid": ["00:11:22:33:44:55"]}, ` + domain + `], "outbound": "d2"}`, dns: dnsPlain, set: domain},
		"DNS rule":           {route: useSet, dns: `{"wifi_ssid": ["home"], "server": "l"}`, set: domain},
		"rule set":           {route: useSet, dns: dnsPlain, set: `{"wifi_ssid": ["home"]}`},
		"rule set overrides": {route: useSet, dns: dnsPlain, set: domain, add: `{"wifi_ssid": ["home"]}`},
	}
	for name, it := range added {
		t.Run(name, func(t *testing.T) {
			defer box.SetLiveWIFIMonitor(true)()
			ctx, instance := startLiveBox(t, config(plain))
			require.False(t, service.FromContext[adapter.NetworkManager](ctx).NeedWIFIState())
			result, err := applyLive(t, ctx, config(it))
			require.NoError(t, err)
			require.True(t, result.RestartRequired)
			require.False(t, result.Applied)
			require.Contains(t, result.Reason, "Wi-Fi")
			require.Nil(t, instance.LiveSnapshot())
			// Nothing holds the rule sets after the refusal.
			other := plain
			other.set = `{"domain": ["b.test"]}`
			result, err = applyLive(t, ctx, config(other))
			require.NoError(t, err)
			require.True(t, result.Applied, result.Reason)
		})
	}
	t.Run("watching already", func(t *testing.T) {
		defer box.SetLiveWIFIMonitor(true)()
		ctx, _ := startLiveBox(t, config(added["DNS rule"]))
		for _, name := range []string{"route rule", "rule set", "rule set overrides"} {
			result, err := applyLive(t, ctx, config(added[name]))
			require.NoError(t, err)
			require.True(t, result.Applied, result.Reason)
		}
	})
	t.Run("no Wi-Fi state on this system", func(t *testing.T) {
		defer box.SetLiveWIFIMonitor(false)()
		ctx, _ := startLiveBox(t, config(plain))
		for _, name := range []string{"route rule", "rule set"} {
			result, err := applyLive(t, ctx, config(added[name]))
			require.NoError(t, err)
			require.True(t, result.Applied, result.Reason)
		}
	})
}

// Rule set files may get Wi-Fi rules while the core runs: the first rule
// that uses such a rule set asks for a restart, and others do not.
func TestLiveApplyRuleWithWIFIRuleSetFile(t *testing.T) {
	const useInRoute = `{"rule_set": ["a"], "outbound": "d1"}`
	for name, it := range map[string]struct{ route, dns string }{
		"route rule": {route: useInRoute},
		"DNS rule":   {dns: useFileA},
	} {
		t.Run(name, func(t *testing.T) {
			defer box.SetLiveWIFIMonitor(true)()
			f := newRefusedFiles(t)
			config := func(route, dns string) string {
				return strings.Replace(f.config(dns), `"route": {`, `"route": {"rules": [`+route+`],`, 1)
			}
			f.ctx, _ = startLiveBox(t, config("", useFileB))
			require.NoError(t, f.update("a", `{"wifi_ssid": ["home"]}`))
			result, err := applyLive(t, f.ctx, config("", queryTypeRule))
			require.NoError(t, err)
			require.True(t, result.Applied, result.Reason)
			dns := it.dns
			if dns == "" {
				dns = queryTypeRule
			}
			result, err = applyLive(t, f.ctx, config(it.route, dns))
			require.NoError(t, err)
			require.True(t, result.RestartRequired)
			require.Contains(t, result.Reason, "Wi-Fi")
		})
	}
}
