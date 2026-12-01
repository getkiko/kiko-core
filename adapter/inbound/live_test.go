package inbound

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

type testInbound struct {
	tag    string
	closed atomic.Bool
}

func (i *testInbound) Type() string { return "test" }

func (i *testInbound) Tag() string { return i.tag }

func (i *testInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateStart {
		scope.Add(func() error {
			i.closed.Store(true)
			return nil
		})
	}
	return nil
}

type testRegistry struct {
	created map[string]*testInbound
}

func (r *testRegistry) OptionTypes() []string { return []string{"test"} }

func (r *testRegistry) CreateOptions(string) (any, bool) { return nil, true }

func (r *testRegistry) Create(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ string, _ any) (adapter.Inbound, error) {
	inbound := &testInbound{tag: tag}
	r.created[tag] = inbound
	return inbound, nil
}

type testCloser struct {
	closed atomic.Bool
}

func (c *testCloser) Close() error {
	c.closed.Store(true)
	return nil
}

func startTestManager(t *testing.T) (*Manager, *testRegistry) {
	t.Helper()
	registry := &testRegistry{created: make(map[string]*testInbound)}
	manager := NewManager(registry, nil)
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	t.Cleanup(func() { scope.Close() })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("inbound", manager, stage))
	}
	return manager, registry
}

func trackAsync(manager *Manager, tag string, conn *testCloser) chan error {
	result := make(chan error, 1)
	go func() {
		_, err := manager.TrackConnection(tag, conn)
		result <- err
	}()
	return result
}

func TestStagingConnectionsWaitForCommit(t *testing.T) {
	manager, registry := startTestManager(t)
	logger := log.NewNOPFactory().Logger()
	staging := manager.NewStaging(logger)
	require.NoError(t, staging.Create(context.Background(), nil, logger, "in", "test", nil))
	require.NoError(t, staging.Start())
	conn := new(testCloser)
	tracked := trackAsync(manager, "in", conn)
	select {
	case <-tracked:
		t.Fatal("connection of a staged inbound routed before commit")
	case <-time.After(50 * time.Millisecond):
	}
	staging.Commit()
	require.NoError(t, <-tracked)

	require.NoError(t, manager.Remove("in"))
	require.True(t, registry.created["in"].closed.Load())
	require.True(t, conn.closed.Load())
	require.Empty(t, manager.Inbounds())
	require.Error(t, manager.Remove("in"))
}

func TestStagingDiscardFailsWaitingConnections(t *testing.T) {
	manager, registry := startTestManager(t)
	logger := log.NewNOPFactory().Logger()
	staging := manager.NewStaging(logger)
	require.NoError(t, staging.Create(context.Background(), nil, logger, "in", "test", nil))
	require.NoError(t, staging.Start())
	tracked := trackAsync(manager, "in", new(testCloser))
	time.Sleep(20 * time.Millisecond)
	staging.Discard()
	require.Error(t, <-tracked)
	require.True(t, registry.created["in"].closed.Load())
	_, loaded := manager.inboundByTag["in"]
	require.False(t, loaded)
}

func TestTrackConnectionUntrack(t *testing.T) {
	manager, _ := startTestManager(t)
	logger := log.NewNOPFactory().Logger()
	staging := manager.NewStaging(logger)
	require.NoError(t, staging.Create(context.Background(), nil, logger, "in", "test", nil))
	require.NoError(t, staging.Start())
	staging.Commit()
	conn := new(testCloser)
	untrack, err := manager.TrackConnection("in", conn)
	require.NoError(t, err)
	untrack()
	untrack()
	require.Zero(t, manager.connections["in"].Len())
	require.NoError(t, manager.Remove("in"))
	require.False(t, conn.closed.Load())
	// Tags that are no inbound are not tracked.
	untrack, err = manager.TrackConnection("other", conn)
	require.NoError(t, err)
	untrack()
	require.Empty(t, manager.connections)
}
