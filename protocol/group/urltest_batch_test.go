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
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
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
					&batchTestNode{policyTestNode{tag: "slow"}, func(ctx context.Context) (net.Conn, error) {
						<-ctx.Done()
						return nil, ctx.Err()
					}},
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
