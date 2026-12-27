package box_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A connection without a server name passes through, also when DNS reverse
// mapping knows its address as a host that is decrypted.
func TestMITMPassesUnnamedConnectionOfMappedHost(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer upstream.Close()
	port := upstream.Listener.Addr().(*net.TCPAddr).Port
	upstreamPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}))
	ca := writeMITMTestCA(t)
	proxyPort := freePort(t)
	certificateSection, _ := json.Marshal(map[string]any{"certificate": []string{upstreamPEM}})
	ctx, _ := startLiveBox(t, `{
  "log": {"disabled": true},
  "certificate": `+string(certificateSection)+`,
  "dns": {"reverse_mapping": true, "servers": [{"type": "local", "tag": "l"}],
    "rules": [{"domain": ["example.com"], "action": "predefined", "answer": ["example.com. 600 IN A 127.0.0.1"]}]},
  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(proxyPort)+`}],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"rules": [{"action": "sniff"}], "final": "direct"},
  "mitm": `+mitmSection(ca, true, "example.com:"+strconv.Itoa(port))+`
}`)
	query := new(mDNS.Msg)
	query.SetQuestion("example.com.", mDNS.TypeA)
	response, err := service.FromContext[adapter.DNSRouter](ctx).Exchange(context.Background(), query, adapter.DNSQueryOptions{})
	require.NoError(t, err)
	require.Len(t, response.Answer, 1)

	proxyURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(proxyPort))
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	httpResponse, err := client.Get("https://127.0.0.1:" + strconv.Itoa(port) + "/")
	require.NoError(t, err)
	httpResponse.Body.Close()
	certificate := httpResponse.TLS.PeerCertificates[0]
	require.True(t, certificate.Equal(upstream.Certificate()), "a connection without a server name passes through")
}
