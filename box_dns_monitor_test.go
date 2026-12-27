package box_test

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dnsmonitor"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A DNS query sent through a group is recorded with the node the group
// chose, not with the group alone.
func TestDNSMonitorRecordsNodeOfGroup(t *testing.T) {
	handler := mDNS.HandlerFunc(func(w mDNS.ResponseWriter, request *mDNS.Msg) {
		response := new(mDNS.Msg)
		response.SetReply(request)
		answer, _ := mDNS.NewRR(request.Question[0].Name + " 60 IN A 192.0.2.1")
		response.Answer = []mDNS.RR{answer}
		_ = w.WriteMsg(response)
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	for _, server := range []*mDNS.Server{{Listener: listener, Handler: handler}, {PacketConn: packetConn, Handler: handler}} {
		started := make(chan struct{})
		server.NotifyStartedFunc = func() { close(started) }
		go server.ActivateAndServe()
		<-started
		defer server.Shutdown()
	}
	for protocol, port := range map[string]int{
		"tcp": listener.Addr().(*net.TCPAddr).Port,
		"udp": packetConn.LocalAddr().(*net.UDPAddr).Port,
	} {
		t.Run(protocol, func(t *testing.T) {
			proxyPort := strconv.Itoa(freePort(t))
			ctx, _ := startLiveBox(t, `{
  "log": {"disabled": true},
  "experimental": {"dns_monitor": {"enabled": true}},
  "dns": {"servers": [{"type": "`+protocol+`", "tag": "s", "server": "127.0.0.1", "server_port": `+strconv.Itoa(port)+`, "detour": "group"}]},
  "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": `+proxyPort+`}],
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "selector", "tag": "group", "outbounds": ["inner"]},
    {"type": "selector", "tag": "inner", "outbounds": ["node"]},
    {"type": "socks", "tag": "node", "server": "127.0.0.1", "server_port": `+proxyPort+`}
  ],
  "route": {"final": "direct"}
}`)
			query := new(mDNS.Msg)
			query.SetQuestion("a.test.", mDNS.TypeA)
			response, err := service.FromContext[adapter.DNSRouter](ctx).Exchange(ctx, query, adapter.DNSQueryOptions{})
			require.NoError(t, err)
			require.Len(t, response.Answer, 1)
			monitor := dnsmonitor.FromContext(ctx)
			require.NotNil(t, monitor)
			var chain []string
			require.Eventually(t, func() bool {
				for _, summary := range monitor.List(dnsmonitor.Filter{}).Queries {
					detail, _ := monitor.Get(summary.ID)
					for _, attempt := range detail.Attempts {
						if attempt.Connection != nil {
							chain = attempt.Connection.Outbound
							return true
						}
					}
				}
				return false
			}, 5*time.Second, 10*time.Millisecond)
			require.Equal(t, []string{"group", "inner", "node"}, chain)
		})
	}
}
