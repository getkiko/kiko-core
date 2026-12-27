package rule

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// The content of a file that changes while no rule uses the rule set stays
// loaded: a live apply may add such a rule.
func TestLocalRuleSetUpdateKeepsUnreferencedContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"version":3,"rules":[{"domain":["a.test"]}]}`), 0o644))
	ruleSet, err := NewLocalRuleSet(context.Background(), log.NewNOPFactory().Logger(), "file", option.RuleSet{
		Type:         C.RuleSetTypeLocal,
		Format:       C.RuleSetFormatSource,
		LocalOptions: option.LocalRuleSet{Path: path},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte(`{"version":3,"rules":[{"domain":["b.test"]}]}`), 0o644))
	ruleSet.updateOnce()
	require.Empty(t, ruleSet.LastError())
	require.True(t, ruleSet.Match(&adapter.InboundContext{Domain: "b.test"}))
	require.False(t, ruleSet.Match(&adapter.InboundContext{Domain: "a.test"}))
}
