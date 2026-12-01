package box_test

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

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
	if rejected != nil {
		defer rejected.Close()
		_, _ = io.WriteString(rejected, "ping")
		requireClosed(t, rejected)
	}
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
