package option

import (
	"context"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func TestDNSRuleActionRespondUnmarshalJSON(t *testing.T) {
	t.Parallel()

	var action DNSRuleAction
	err := json.UnmarshalContext(context.Background(), []byte(`{"action":"respond"}`), &action)
	require.NoError(t, err)
	require.Equal(t, C.RuleActionTypeRespond, action.Action)
	require.Equal(t, DNSRouteActionOptions{}, action.RouteOptions)
}

func TestDNSRuleActionRespondRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	var action DNSRuleAction
	err := json.UnmarshalContext(context.Background(), []byte(`{"action":"respond","disable_cache":true}`), &action)
	require.ErrorContains(t, err, "unknown field")
}

func TestRouteOptionsActionMITM(t *testing.T) {
	t.Parallel()

	var action RuleAction
	err := json.UnmarshalContext(context.Background(), []byte(`{"action":"route-options","mitm":"skip"}`), &action)
	require.NoError(t, err)
	require.Equal(t, C.MITMOverrideSkip, action.RouteOptionsOptions.MITM)
	err = json.UnmarshalContext(context.Background(), []byte(`{"action":"route","outbound":"direct","mitm":"force"}`), &action)
	require.NoError(t, err)
	require.Equal(t, C.MITMOverrideForce, action.RouteOptions.MITM)
}

// The fields added to rule actions pass the check for unknown fields,
// next to the conditions of a rule and within logical rules, and survive
// encoding; misspelled ones do not.
func TestRuleActionAddedFields(t *testing.T) {
	t.Parallel()

	for _, content := range []string{
		`{"domain":["a.test"],"script":["match"],"action":"route","outbound":"direct","mitm":"force"}`,
		`{"domain":["a.test"],"script":["match"],"outbound":"direct","mitm":"skip"}`,
		`{"script":["match"],"action":"route-options","mitm":"skip"}`,
		`{"protocol":["tls"],"action":"sniff","override_destination":true}`,
		`{"type":"logical","mode":"or","rules":[{"script":["match"]},{"domain":["a.test"]}],"action":"route","outbound":"direct","mitm":"force"}`,
		`{"type":"logical","mode":"or","rules":[{"domain":["a.test"]},{"port":[443]}],"action":"sniff","override_destination":true}`,
	} {
		var rule Rule
		require.NoError(t, json.UnmarshalContext(context.Background(), []byte(content), &rule), content)
		encoded, err := json.Marshal(rule)
		require.NoError(t, err, content)
		var again Rule
		require.NoError(t, json.UnmarshalContext(context.Background(), encoded, &again), string(encoded))
		require.Equal(t, rule, again, content)
	}
	for _, content := range []string{
		`{"domain":["a.test"],"script":["match"],"servers":["a","b"]}`,
		`{"domain":["a.test"],"action":"route","servers":["a","b"],"disable_cache":true}`,
		`{"domain":["a.test"],"action":"script","dns_script":"answer","on_error":"reject"}`,
		`{"type":"logical","mode":"and","rules":[{"script":["match"]},{"domain":["a.test"]}],"servers":["a","b"]}`,
		`{"type":"logical","mode":"and","rules":[{"domain":["a.test"]},{"port":[53]}],"action":"script","dns_script":"answer"}`,
	} {
		var rule DNSRule
		require.NoError(t, json.UnmarshalContext(context.Background(), []byte(content), &rule), content)
		encoded, err := json.Marshal(rule)
		require.NoError(t, err, content)
		var again DNSRule
		require.NoError(t, json.UnmarshalContext(context.Background(), encoded, &again), string(encoded))
		require.Equal(t, rule, again, content)
	}
	var rule Rule
	require.ErrorContains(t, json.UnmarshalContext(context.Background(), []byte(`{"action":"route","outbound":"direct","mitn":"skip"}`), &rule), "unknown field")
	var dnsRule DNSRule
	require.ErrorContains(t, json.UnmarshalContext(context.Background(), []byte(`{"action":"route","server_list":["a"]}`), &dnsRule), "unknown field")
}
