package group

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/grouphealth"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// batchTestNode answers a URL test, fails it, or lets it time out.
type batchTestNode struct {
	policyTestNode
	dial func(ctx context.Context) (net.Conn, error)
}

func (n *batchTestNode) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return n.dial(ctx)
}

func answerURLTest(context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_, err := http.ReadRequest(bufio.NewReader(server))
		if err == nil {
			_, _ = server.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
		}
	}()
	return client, nil
}

func hangURLTest(ctx context.Context) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// delayedConn delays each write, which the URL test measures.
type delayedConn struct {
	net.Conn
	delay time.Duration
}

func (c *delayedConn) Write(p []byte) (int, error) {
	time.Sleep(c.delay)
	return c.Conn.Write(p)
}

// A batch reports its probes when the last one is done. What was learnt of
// a member after its own probe finished stands.
func TestURLTestBatchKeepsNewerState(t *testing.T) {
	failure := errors.New("refused")
	refuse := func(context.Context) (net.Conn, error) { return nil, failure }
	suspect := func(store *grouphealth.Store) {
		for _, destination := range []string{"one.example", "two.example", "three.example"} {
			store.ObserveDial("fast", destination, 3, failure)
		}
	}
	for name, test := range map[string]struct {
		dial func(context.Context) (net.Conn, error)
		then func(*grouphealth.Store)
		want adapter.GroupMemberState
	}{
		"nothing newer":           {answerURLTest, func(*grouphealth.Store) {}, adapter.GroupMemberUp},
		"nothing newer, failed":   {refuse, func(*grouphealth.Store) {}, adapter.GroupMemberDown},
		"connections failed":      {answerURLTest, suspect, adapter.GroupMemberSuspect},
		"a newer probe failed":    {answerURLTest, func(store *grouphealth.Store) { store.ObserveProbe("fast", failure) }, adapter.GroupMemberDown},
		"a newer probe succeeded": {refuse, func(store *grouphealth.Store) { store.ObserveProbe("fast", nil) }, adapter.GroupMemberUp},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				history := urltest.NewHistoryStorage()
				store := grouphealth.For(history)
				nodes := []adapter.Outbound{
					&batchTestNode{policyTestNode{tag: "fast"}, test.dial},
					&batchTestNode{policyTestNode{tag: "slow"}, hangURLTest},
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					URLTestOutbounds(t.Context(), nil, history, log.NewNOPFactory().Logger(), nodes, "http://test.example/", 0, true)
				}()
				time.Sleep(time.Second)
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("the batch did not wait for its slow member")
				default:
				}
				test.then(store)
				<-done
				if state := store.State("fast"); state != test.want {
					t.Fatalf("state %v, want %v", state, test.want)
				}
				if state := store.State("slow"); state != adapter.GroupMemberDown {
					t.Fatalf("slow member state %v, want down", state)
				}
			})
		})
	}
}

// The delays a batch reports late do not replace newer ones either.
func TestURLTestBatchKeepsNewerDelay(t *testing.T) {
	refuse := func(context.Context) (net.Conn, error) { return nil, errors.New("refused") }
	newer := &adapter.URLTestHistory{Delay: 7}
	for name, test := range map[string]struct {
		dial func(context.Context) (net.Conn, error)
		then func(*urltest.HistoryStorage)
		want func(*adapter.URLTestHistory) bool
	}{
		"nothing newer": {
			answerURLTest, func(*urltest.HistoryStorage) {},
			func(history *adapter.URLTestHistory) bool { return history != nil && history != newer },
		},
		"nothing newer, failed": {
			refuse, func(*urltest.HistoryStorage) {},
			func(history *adapter.URLTestHistory) bool { return history == nil },
		},
		"deleted since": {
			answerURLTest, func(storage *urltest.HistoryStorage) { storage.DeleteURLTestHistory("fast") },
			func(history *adapter.URLTestHistory) bool { return history == nil },
		},
		"stored since": {
			refuse, func(storage *urltest.HistoryStorage) { storage.StoreURLTestHistory("fast", newer) },
			func(history *adapter.URLTestHistory) bool { return history == newer },
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				storage := urltest.NewHistoryStorage()
				storage.StoreURLTestHistory("fast", &adapter.URLTestHistory{Delay: 1})
				time.Sleep(time.Second)
				done := make(chan struct{})
				go func() {
					defer close(done)
					URLTestOutbounds(t.Context(), nil, storage, log.NewNOPFactory().Logger(), []adapter.Outbound{
						&batchTestNode{policyTestNode{tag: "fast"}, test.dial},
						&batchTestNode{policyTestNode{tag: "slow"}, hangURLTest},
					}, "http://test.example/", 0, true)
				}()
				time.Sleep(time.Second)
				synctest.Wait()
				test.then(storage)
				<-done
				if history := storage.LoadURLTestHistory("fast"); !test.want(history) {
					t.Fatalf("history %+v", history)
				}
			})
		})
	}
}

// A member that fails while a batch still waits for another one is not
// selected again by its older success when the batch is done.
func TestURLTestDoesNotReturnToFailedMember(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		answerAfter := func(delay time.Duration) func(context.Context) (net.Conn, error) {
			return func(ctx context.Context) (net.Conn, error) {
				time.Sleep(delay)
				conn, err := answerURLTest(ctx)
				return &delayedConn{conn, delay}, err
			}
		}
		fast := &batchTestNode{policyTestNode{tag: "fast"}, answerAfter(50 * time.Millisecond)}
		backup := &batchTestNode{policyTestNode{tag: "backup"}, answerAfter(300 * time.Millisecond)}
		slow := &batchTestNode{policyTestNode{tag: "slow"}, answerAfter(600 * time.Millisecond)}
		group := &URLTestGroup{
			ctx: t.Context(), logger: log.NewNOPFactory().Logger(),
			outbounds: []adapter.Outbound{fast, backup, slow},
			link:      "http://test.example/", interval: time.Minute, tolerance: 50,
			history: urltest.NewHistoryStorage(), interruptGroup: interrupt.NewGroup(),
		}
		selected := func() string { return group.selectedOutboundTCP.Load().Tag() }
		_, _ = group.URLTest(t.Context())
		if tag := selected(); tag != "fast" {
			t.Fatalf("selected %s, want fast", tag)
		}
		slow.dial = hangURLTest
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = group.URLTest(t.Context())
		}()
		time.Sleep(time.Second)
		synctest.Wait()
		// What a failed connection through the member does.
		group.history.DeleteURLTestHistory("fast")
		group.performUpdateCheck()
		if tag := selected(); tag != "backup" {
			t.Fatalf("selected %s after fast failed, want backup", tag)
		}
		<-done
		if tag := selected(); tag != "backup" {
			t.Fatalf("selected %s when the batch was done, want backup", tag)
		}
		if outbound, _ := group.Select(N.NetworkUDP); outbound.Tag() != "backup" {
			t.Fatalf("selected %s for UDP, want backup", outbound.Tag())
		}
	})
}
