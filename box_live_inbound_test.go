package box_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/dialer"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

func startEchoServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener.Addr().String()
}

// connectThrough opens an HTTP CONNECT tunnel to target through the mixed
// inbound on port. It returns nil when the inbound refuses or is not there.
func connectThrough(t *testing.T, port int, target string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		return nil
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	if err != nil {
		conn.Close()
		return nil
	}
	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, " 200 ") {
		conn.Close()
		return nil
	}
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			conn.Close()
			return nil
		}
		if line == "\r\n" {
			break
		}
	}
	require.Zero(t, reader.Buffered())
	_ = conn.SetDeadline(time.Time{})
	return conn
}

func requireEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NotNil(t, conn)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(conn, "ping")
	require.NoError(t, err)
	reply := make([]byte, 4)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "ping", string(reply))
	_ = conn.SetDeadline(time.Time{})
}

func mixedInbound(tag string, port int, extra string) string {
	return `{"type": "mixed", "tag": "` + tag + `", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(port) + extra + `}`
}

func withInbounds(config string, inbounds ...string) string {
	if len(inbounds) == 0 {
		return config
	}
	return strings.Replace(config, `"outbounds": [`, `"inbounds": [`+strings.Join(inbounds, ",")+`],
  "outbounds": [`, 1)
}

func TestLiveApplyAddsInbound(t *testing.T) {
	echo := startEchoServer(t)
	ctx, instance := startLiveBox(t, liveBaseConfig)
	oldD1, _ := instance.Outbound().Outbound("d1")
	port, rejectedPort := freePort(t), freePort(t)
	// The rule of a new inbound is in place for its first connection.
	config := withInbounds(liveBaseConfig, mixedInbound("in", port, ""), mixedInbound("in-rejected", rejectedPort, ""))
	config = strings.Replace(config, `"rules": [
      {"domain": ["a.test"], "outbound": "d1"}`, `"rules": [
      {"inbound": ["in-rejected"], "action": "reject"},
      {"domain": ["a.test"], "outbound": "d1"}`, 1)
	result, err := applyLive(t, ctx, config)
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	_, loaded := instance.Inbound().Get("in")
	require.True(t, loaded)
	require.Len(t, instance.Inbound().Inbounds(), 2)
	currentD1, _ := instance.Outbound().Outbound("d1")
	require.Same(t, oldD1, currentD1)
	conn := connectThrough(t, port, echo)
	require.NotNil(t, conn)
	defer conn.Close()
	requireEcho(t, conn)
	// The inbound answers CONNECT before routing; the rule closes the tunnel.
	rejected := connectThrough(t, rejectedPort, echo)
	require.NotNil(t, rejected)
	defer rejected.Close()
	_, _ = io.WriteString(rejected, "ping")
	requireClosed(t, rejected)
}

func requireClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Read(make([]byte, 1))
	require.Error(t, err)
	var netErr net.Error
	if errors.As(err, &netErr) {
		require.False(t, netErr.Timeout(), "connection is still open")
	}
}

func TestLiveApplyRemovesInbound(t *testing.T) {
	echo := startEchoServer(t)
	port, keptPort := freePort(t), freePort(t)
	config := withInbounds(liveBaseConfig, mixedInbound("in", port, ""), mixedInbound("kept", keptPort, ""))
	ctx, instance := startLiveBox(t, config)
	kept, _ := instance.Inbound().Get("kept")
	conn := connectThrough(t, port, echo)
	require.NotNil(t, conn)
	defer conn.Close()
	requireEcho(t, conn)
	keptConn := connectThrough(t, keptPort, echo)
	require.NotNil(t, keptConn)
	defer keptConn.Close()

	result, err := applyLive(t, ctx, withInbounds(liveBaseConfig, mixedInbound("kept", keptPort, "")))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	_, loaded := instance.Inbound().Get("in")
	require.False(t, loaded)
	currentKept, _ := instance.Inbound().Get("kept")
	require.Same(t, kept, currentKept)
	require.Len(t, instance.Inbound().Inbounds(), 1)
	// The listener and the connection it accepted are closed.
	requireClosed(t, conn)
	require.Nil(t, connectThrough(t, port, echo))
	// Connections of the other inbounds stay open.
	requireEcho(t, keptConn)
}

func TestLiveApplyChangesInbound(t *testing.T) {
	echo := startEchoServer(t)
	port := freePort(t)
	config := withInbounds(liveBaseConfig, mixedInbound("in", port, ""))
	ctx, instance := startLiveBox(t, config)
	old, _ := instance.Inbound().Get("in")
	// The same port: the old inbound closes before the new one listens.
	result, err := applyLive(t, ctx, withInbounds(liveBaseConfig, mixedInbound("in", port, `, "users": [{"username": "u", "password": "p"}]`)))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	current, loaded := instance.Inbound().Get("in")
	require.True(t, loaded)
	require.NotSame(t, old, current)
	require.Len(t, instance.Inbound().Inbounds(), 1)
	// The new inbound asks for the password.
	require.Nil(t, connectThrough(t, port, echo))

	result, err = applyLive(t, ctx, config)
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	conn := connectThrough(t, port, echo)
	require.NotNil(t, conn)
	defer conn.Close()
	requireEcho(t, conn)
}

func TestLiveApplyInboundListenFailureKeepsOldState(t *testing.T) {
	echo := startEchoServer(t)
	port := freePort(t)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port
	config := withInbounds(liveBaseConfig, mixedInbound("in", port, ""))
	ctx, instance := startLiveBox(t, config)
	old, _ := instance.Inbound().Get("in")
	oldD1, _ := instance.Outbound().Outbound("d1")
	oldRules := instance.Router().Rules()

	// A new inbound cannot listen: nothing of the apply takes effect.
	failing := withInbounds(replaceD1(liveBaseConfig), mixedInbound("in", port, ""), mixedInbound("busy", busyPort, ""))
	failing = strings.Replace(failing, `"outbound": "d1"}`, `"outbound": "d2"}`, 1)
	_, err = applyLive(t, ctx, failing)
	require.Error(t, err)
	current, _ := instance.Inbound().Get("in")
	require.Same(t, old, current)
	_, loaded := instance.Inbound().Get("busy")
	require.False(t, loaded)
	currentD1, _ := instance.Outbound().Outbound("d1")
	require.Same(t, oldD1, currentD1)
	require.Equal(t, oldRules, instance.Router().Rules())

	// The changed inbound closed for the apply listens again.
	failing = withInbounds(liveBaseConfig, mixedInbound("in", port, `, "tcp_fast_open": true`), mixedInbound("busy", busyPort, ""))
	_, err = applyLive(t, ctx, failing)
	require.Error(t, err)
	_, loaded = instance.Inbound().Get("in")
	require.True(t, loaded)
	require.Len(t, instance.Inbound().Inbounds(), 1)
	conn := connectThrough(t, port, echo)
	require.NotNil(t, conn)
	defer conn.Close()
	requireEcho(t, conn)

	// A valid configuration still applies after the failed attempts.
	result, err := applyLive(t, ctx, withInbounds(liveBaseConfig, mixedInbound("in", port, `, "tcp_fast_open": true`)))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
}

func TestLiveApplyTUNRequiresRestart(t *testing.T) {
	ctx, instance := startLiveBox(t, liveBaseConfig)
	oldD1, _ := instance.Outbound().Outbound("d1")
	newConfig := withInbounds(replaceD1(liveBaseConfig), `{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"]}`)
	result, err := applyLive(t, ctx, newConfig)
	require.NoError(t, err)
	require.False(t, result.Applied)
	require.True(t, result.RestartRequired)
	require.Contains(t, result.Reason, "TUN")
	currentD1, _ := instance.Outbound().Outbound("d1")
	require.Same(t, oldD1, currentD1)
}

func TestLiveApplyDuplicateInboundTag(t *testing.T) {
	ctx, instance := startLiveBox(t, liveBaseConfig)
	_, err := applyLive(t, ctx, withInbounds(liveBaseConfig, mixedInbound("in", freePort(t), ""), mixedInbound("in", freePort(t), "")))
	require.Error(t, err)
	require.Empty(t, instance.Inbound().Inbounds())
}

// readUntilClosed reads conn until the other side closes it.
func readUntilClosed(t *testing.T, conn net.Conn) string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	content, err := io.ReadAll(conn)
	var netErr net.Error
	if errors.As(err, &netErr) {
		require.False(t, netErr.Timeout(), "connection is still open")
	}
	return string(content)
}

func connectRequest(target string) string {
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
}

func TestLiveApplyConnectionDuringApplyUsesNewRules(t *testing.T) {
	echo := startEchoServer(t)
	ctx, instance := startLiveBox(t, liveBaseConfig)
	waiting, isWaiting := instance.Inbound().(interface{ Waiting() int })
	require.True(t, isWaiting)
	port, rejectedPort := freePort(t), freePort(t)
	config := withInbounds(liveBaseConfig, mixedInbound("in", port, ""), mixedInbound("in-rejected", rejectedPort, ""))
	config = strings.Replace(config, `"rules": [
      {"domain": ["a.test"], "outbound": "d1"}`, `"rules": [
      {"inbound": ["in-rejected"], "action": "reject"},
      {"domain": ["a.test"], "outbound": "d1"}`, 1)
	var accepted, rejected net.Conn
	restore := box.SetLiveInboundsStartedHook(func() {
		// The new inbounds listen; their rules are not committed yet.
		var err error
		accepted, err = net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
		require.NoError(t, err)
		_, err = io.WriteString(accepted, connectRequest(echo)+"ping")
		require.NoError(t, err)
		rejected, err = net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(rejectedPort))
		require.NoError(t, err)
		_, err = io.WriteString(rejected, connectRequest(echo)+"ping")
		require.NoError(t, err)
		// Both connections wait for the commit.
		require.Eventually(t, func() bool { return waiting.Waiting() == 2 }, 5*time.Second, time.Millisecond)
	})
	result, err := applyLive(t, ctx, config)
	restore()
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	defer accepted.Close()
	defer rejected.Close()
	require.NotContains(t, readUntilClosed(t, rejected), "ping")
	reply := make([]byte, len("HTTP/1.1 200 Connection established\r\n\r\nping"))
	_ = accepted.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadFull(accepted, reply)
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(string(reply), "ping"), string(reply))
}

// socks5Greet opens a connection to the mixed inbound on port and ends the
// SOCKS5 greeting: the inbound has accepted it, and its handshake waits
// for the request.
func socks5Greet(t *testing.T, port int) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write([]byte{5, 1, 0})
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, []byte{5, 0}, reply)
	_ = conn.SetDeadline(time.Time{})
	return conn
}

func socks5Request(t *testing.T, target string) []byte {
	t.Helper()
	address, err := net.ResolveTCPAddr("tcp", target)
	require.NoError(t, err)
	ip := address.IP.To4()
	require.NotNil(t, ip)
	return append([]byte{5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3]}, byte(address.Port>>8), byte(address.Port))
}

func TestLiveApplyRemoveRefusesHandshakeInProgress(t *testing.T) {
	echo := startEchoServer(t)
	port := freePort(t)
	ctx, _ := startLiveBox(t, withInbounds(liveBaseConfig, mixedInbound("in", port, "")))
	conn := socks5Greet(t, port)
	defer conn.Close()
	result, err := applyLive(t, ctx, liveBaseConfig)
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	// The handshake ends after the inbound is gone: no rule routes it.
	_, err = conn.Write(append(socks5Request(t, echo), "ping"...))
	require.NoError(t, err)
	require.NotContains(t, readUntilClosed(t, conn), "ping")
}

func TestLiveApplyChangedInboundRefusesOldHandshake(t *testing.T) {
	echo := startEchoServer(t)
	port := freePort(t)
	ctx, instance := startLiveBox(t, withInbounds(liveBaseConfig, mixedInbound("in", port, "")))
	conn := socks5Greet(t, port)
	defer conn.Close()
	// The new instance takes no password either: only the instance tells.
	result, err := applyLive(t, ctx, withInbounds(liveBaseConfig, mixedInbound("in", port, `, "tcp_fast_open": true`)))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	_, loaded := instance.Inbound().Get("in")
	require.True(t, loaded)
	_, err = conn.Write(append(socks5Request(t, echo), "ping"...))
	require.NoError(t, err)
	require.NotContains(t, readUntilClosed(t, conn), "ping")
	newConn := connectThrough(t, port, echo)
	require.NotNil(t, newConn)
	defer newConn.Close()
	requireEcho(t, newConn)
}

func startUDPEchoServer(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, addr, readErr := conn.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			_, _ = conn.WriteTo(buffer[:n], addr)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

func udpEcho(conn net.PacketConn, target net.Addr, timeout time.Duration) bool {
	_, err := conn.WriteTo([]byte("ping"), target)
	if err != nil {
		return false
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buffer := make([]byte, 64)
	n, _, err := conn.ReadFrom(buffer)
	return err == nil && string(buffer[:n]) == "ping"
}

func TestLiveApplyRemoveClosesUDPAssociate(t *testing.T) {
	echo := startUDPEchoServer(t)
	port, keptPort := freePort(t), freePort(t)
	config := withInbounds(liveBaseConfig, mixedInbound("in", port, ""), mixedInbound("kept", keptPort, ""))
	ctx, _ := startLiveBox(t, config)
	associate := func(port int) net.PacketConn {
		client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(port)), socks.Version5, "", "")
		conn, err := client.ListenPacket(context.Background(), M.SocksaddrFromNet(echo))
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	conn, keptConn := associate(port), associate(keptPort)
	require.True(t, udpEcho(conn, echo, 5*time.Second))
	require.True(t, udpEcho(keptConn, echo, 5*time.Second))
	result, err := applyLive(t, ctx, withInbounds(liveBaseConfig, mixedInbound("kept", keptPort, "")))
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	require.False(t, udpEcho(conn, echo, time.Second))
	require.True(t, udpEcho(keptConn, echo, 5*time.Second))
}

func TestLiveApplyRemoveClosesShadowsocks(t *testing.T) {
	for _, it := range []struct {
		name     string
		inbound  string
		password string
	}{
		{"single", `"method": "aes-128-gcm", "password": "pw"`, "pw"},
		{"multi", `"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==", "users": [{"name": "u", "password": "AQEBAQEBAQEBAQEBAQEBAQ=="}]`, "AAAAAAAAAAAAAAAAAAAAAA==:AQEBAQEBAQEBAQEBAQEBAQ=="},
	} {
		t.Run(it.name, func(t *testing.T) {
			if it.name == "multi" && raceEnabled {
				// sing-shadowsocks: serverConn.Close of shadowaead_2022 reads the
				// writer that its first Write sets, unsynchronized; any connection
				// that ends with an error, as one closed here, trips the detector.
				t.Skip("shadowaead_2022 races on close")
			}
			echo := startEchoServer(t)
			port := freePort(t)
			method := strings.Split(strings.Split(it.inbound, `"method": "`)[1], `"`)[0]
			inbound := `{"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(port) + `, ` + it.inbound + `}`
			outbound := `{"type": "shadowsocks", "tag": "ss-out", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(port) + `, "method": "` + method + `", "password": "` + it.password + `"},
    {"type": "direct", "tag": "d2"},`
			base := strings.Replace(liveBaseConfig, `{"type": "direct", "tag": "d2"},`, outbound, 1)
			ctx, instance := startLiveBox(t, withInbounds(base, inbound))
			detour := dialer.NewDetour(instance.Outbound(), "ss-out", false)
			conn, err := detour.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr(echo))
			require.NoError(t, err)
			defer conn.Close()
			requireEcho(t, conn)
			result, err := applyLive(t, ctx, base)
			require.NoError(t, err)
			require.True(t, result.Applied, result.Reason)
			requireClosed(t, conn)
		})
	}
}

func TestLiveApplyManagedShadowsocksRequiresRestart(t *testing.T) {
	inbound := `{"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(freePort(t)) + `, "method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==", "users": [{"name": "u", "password": "AQEBAQEBAQEBAQEBAQEBAQ=="}]}`
	base := strings.Replace(liveBaseConfig, `"outbounds": [`, `"services": [{"type": "ssm-api", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(freePort(t))+`, "servers": {"/": "ss"}}],
  "outbounds": [`, 1)
	ctx, instance := startLiveBox(t, withInbounds(base, inbound))
	old, _ := instance.Inbound().Get("ss")
	result, err := applyLive(t, ctx, base)
	require.NoError(t, err)
	require.True(t, result.RestartRequired)
	require.Contains(t, result.Reason, "managed Shadowsocks")
	current, _ := instance.Inbound().Get("ss")
	require.Same(t, old, current)
}

// VLESS over WebSocket: connections are taken over from HTTP requests.
func TestLiveApplyRemoveClosesWebSocketInbound(t *testing.T) {
	echo := startEchoServer(t)
	port := freePort(t)
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	transport := `"transport": {"type": "ws", "path": "/w"}`
	inbound := `{"type": "vless", "tag": "vl", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(port) + `, "users": [{"uuid": "` + uuid + `"}], ` + transport + `}`
	outbound := `{"type": "vless", "tag": "vl-out", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(port) + `, "uuid": "` + uuid + `", ` + transport + `},
    {"type": "direct", "tag": "d2"},`
	base := strings.Replace(liveBaseConfig, `{"type": "direct", "tag": "d2"},`, outbound, 1)
	ctx, instance := startLiveBox(t, withInbounds(base, inbound))
	detour := dialer.NewDetour(instance.Outbound(), "vl-out", false)
	conn, err := detour.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr(echo))
	require.NoError(t, err)
	defer conn.Close()
	requireEcho(t, conn)
	result, err := applyLive(t, ctx, base)
	require.NoError(t, err)
	require.True(t, result.Applied, result.Reason)
	requireClosed(t, conn)
}
