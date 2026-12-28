package dns

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

// Rules naming servers are checked against the transport manager they are
// built with, the staged view of a live apply, and build without one.
func TestBuildRulesChecksServers(t *testing.T) {
	t.Parallel()
	router := &Router{ctx: context.Background(), logger: log.NewNOPFactory().Logger()}
	manager := &fakeDNSTransportManager{transports: map[string]adapter.DNSTransport{
		"a": &fakeDNSTransport{tag: "a"},
		"b": &fakeDNSTransport{tag: "b"},
	}}
	for _, test := range []struct {
		content string
		missing bool
	}{
		{`{"domain":"example.com","server":"a"}`, false},
		{`{"domain":"example.com","servers":["a","b"]}`, false},
		{`{"domain":"example.com","action":"reject"}`, false},
		{`{"domain":"example.com","server":"missing"}`, true},
		{`{"domain":"example.com","servers":["missing"]}`, true},
		{`{"domain":"example.com","servers":["a","missing"]}`, true},
		{`{"type":"logical","mode":"or","rules":[{"domain":"example.com"}],"server":"missing"}`, true},
	} {
		var rule option.DNSRule
		require.NoError(t, json.UnmarshalContext(context.Background(), []byte(test.content), &rule), test.content)
		rules := []option.DNSRule{rule}
		prepared, err := router.BuildRules(context.Background(), manager, rules, nil)
		if test.missing {
			require.ErrorContains(t, err, "server not found: missing", test.content)
		} else {
			require.NoError(t, err, test.content)
			prepared.Close()
		}
		prepared, err = router.BuildRules(context.Background(), nil, rules, nil)
		require.NoError(t, err, test.content)
		require.Len(t, prepared.rules, 1)
		prepared.Close()
	}
}
