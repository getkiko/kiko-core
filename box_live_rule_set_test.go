package box_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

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
