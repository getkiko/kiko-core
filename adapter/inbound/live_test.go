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
	// onClose runs while the inbound closes.
	onClose func()
}

func (i *testInbound) Type() string { return "test" }

func (i *testInbound) Tag() string { return i.tag }

func (i *testInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateStart {
		scope.Add(func() error {
			i.closed.Store(true)
			if i.onClose != nil {
				i.onClose()
			}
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

func trackAsync(manager *Manager, ctx context.Context, tag string, conn *testCloser) chan error {
	result := make(chan error, 1)
	go func() {
		_, err := manager.TrackConnection(ctx, tag, conn)
		result <- err
	}()
	return result
}

// stage creates and starts the inbounds tags in a new staging.
func stage(t *testing.T, manager *Manager, order []string, tags ...string) *Staging {
	t.Helper()
	logger := log.NewNOPFactory().Logger()
	staging := manager.NewStaging(logger, order)
	for _, tag := range tags {
		require.NoError(t, staging.Create(context.Background(), nil, logger, tag, "test", nil))
	}
	require.NoError(t, staging.Start())
	return staging
}

// acceptContext is the context of a connection that the instance of tag
// running now accepted.
func acceptContext(manager *Manager, tag string) context.Context {
	manager.access.Lock()
	defer manager.access.Unlock()
	inst := manager.pending[tag]
	if inst == nil {
		inst = manager.instanceByTag[tag]
	}
	return contextWithInstance(context.Background(), inst)
}

func TestStagingConnectionsWaitForCommit(t *testing.T) {
	manager, registry := startTestManager(t)
	staging := stage(t, manager, nil, "in")
	conn := new(testCloser)
	// With and without the context of the instance.
	tracked := trackAsync(manager, acceptContext(manager, "in"), "in", conn)
	untracked := trackAsync(manager, context.Background(), "in", new(testCloser))
	require.Eventually(t, func() bool { return manager.Waiting() == 2 }, 5*time.Second, time.Millisecond)
	select {
	case <-tracked:
		t.Fatal("connection of a staged inbound routed before commit")
	case <-untracked:
		t.Fatal("connection of a staged inbound routed before commit")
	default:
	}
	staging.Commit()
	require.NoError(t, <-tracked)
	require.NoError(t, <-untracked)

	require.NoError(t, manager.Remove("in"))
	require.True(t, registry.created["in"].closed.Load())
	require.True(t, conn.closed.Load())
	require.Empty(t, manager.Inbounds())
	require.Error(t, manager.Remove("in"))
}

func TestStagingDiscardFailsWaitingConnections(t *testing.T) {
	manager, registry := startTestManager(t)
	staging := stage(t, manager, nil, "in")
	ctx := acceptContext(manager, "in")
	tracked := trackAsync(manager, ctx, "in", new(testCloser))
	require.Eventually(t, func() bool { return manager.Waiting() == 1 }, 5*time.Second, time.Millisecond)
	staging.Discard()
	require.Error(t, <-tracked)
	require.True(t, registry.created["in"].closed.Load())
	_, loaded := manager.inboundByTag["in"]
	require.False(t, loaded)
	_, err := manager.TrackConnection(ctx, "in", new(testCloser))
	require.Error(t, err)
}

func TestTrackConnectionUntrack(t *testing.T) {
	manager, _ := startTestManager(t)
	stage(t, manager, nil, "in").Commit()
	ctx := acceptContext(manager, "in")
	conn := new(testCloser)
	untrack, err := manager.TrackConnection(ctx, "in", conn)
	require.NoError(t, err)
	untrack()
	untrack()
	require.Zero(t, manager.instanceByTag["in"].connections.Len())
	require.NoError(t, manager.Remove("in"))
	require.False(t, conn.closed.Load())
	// Tags that are no inbound, such as endpoints, are not tracked.
	untrack, err = manager.TrackConnection(context.Background(), "other", conn)
	require.NoError(t, err)
	untrack()
}

func TestTrackConnectionRemovedInbound(t *testing.T) {
	manager, _ := startTestManager(t)
	stage(t, manager, nil, "in").Commit()
	oldContext := acceptContext(manager, "in")
	// A connection in its handshake during Remove reaches the router later.
	require.NoError(t, manager.Remove("in"))
	_, err := manager.TrackConnection(oldContext, "in", new(testCloser))
	require.Error(t, err)
	_, err = manager.TrackConnection(context.Background(), "in", new(testCloser))
	require.Error(t, err)

	// The tag runs again: the old instance's connections stay refused.
	stage(t, manager, nil, "in").Commit()
	_, err = manager.TrackConnection(oldContext, "in", new(testCloser))
	require.Error(t, err)
	untrack, err := manager.TrackConnection(acceptContext(manager, "in"), "in", new(testCloser))
	require.NoError(t, err)
	untrack()
}

func TestTrackConnectionChangedInbound(t *testing.T) {
	manager, _ := startTestManager(t)
	stage(t, manager, nil, "in").Commit()
	oldContext := acceptContext(manager, "in")
	oldConn := new(testCloser)
	_, err := manager.TrackConnection(oldContext, "in", oldConn)
	require.NoError(t, err)
	logger := log.NewNOPFactory().Logger()
	staging := manager.NewStaging(logger, []string{"in"})
	staging.Remove("in")
	require.NoError(t, staging.Create(context.Background(), nil, logger, "in", "test", nil))
	require.NoError(t, staging.Start())
	require.True(t, oldConn.closed.Load())
	// An old-instance connection does not wait for the new instance.
	_, err = manager.TrackConnection(oldContext, "in", new(testCloser))
	require.Error(t, err)
	staging.Commit()
	_, err = manager.TrackConnection(oldContext, "in", new(testCloser))
	require.Error(t, err)
}

func TestStagingCommitKeepsOrder(t *testing.T) {
	manager, _ := startTestManager(t)
	order := []string{"a", "b", "c"}
	stage(t, manager, order, "a", "b", "c").Commit()
	require.NoError(t, manager.Remove("b"))
	// b is restored at its place.
	stage(t, manager, order, "b").Commit()
	var tags []string
	for _, inbound := range manager.Inbounds() {
		tags = append(tags, inbound.Tag())
	}
	require.Equal(t, order, tags)
}

// Inbounds such as those over HTTP transports may not pass the instance
// context on: their connections fall back to the tag.
func TestStagingDiscardRefusesContextless(t *testing.T) {
	manager, _ := startTestManager(t)
	stage(t, manager, nil, "new").Discard()
	_, err := manager.TrackConnection(context.Background(), "new", new(testCloser))
	require.Error(t, err)

	// A tag that still runs its old instance is not refused.
	stage(t, manager, nil, "kept").Commit()
	stage(t, manager, nil, "kept").Discard()
	untrack, err := manager.TrackConnection(context.Background(), "kept", new(testCloser))
	require.NoError(t, err)
	untrack()

	// The tag runs again.
	stage(t, manager, nil, "new").Commit()
	untrack, err = manager.TrackConnection(context.Background(), "new", new(testCloser))
	require.NoError(t, err)
	untrack()
}

func TestStagingChangedInboundRefusesOldContextless(t *testing.T) {
	manager, registry := startTestManager(t)
	stage(t, manager, nil, "in").Commit()
	// A connection of the old instance without the instance context reaches
	// the router while the old instance closes.
	// Remove has released the manager's lock when the inbound closes.
	var (
		trackErr error
		called   bool
	)
	registry.created["in"].onClose = func() {
		called = true
		_, trackErr = manager.TrackConnection(context.Background(), "in", new(testCloser))
	}
	logger := log.NewNOPFactory().Logger()
	staging := manager.NewStaging(logger, []string{"in"})
	staging.Remove("in")
	require.NoError(t, staging.Create(context.Background(), nil, logger, "in", "test", nil))
	require.NoError(t, staging.Start())
	staging.Commit()
	require.True(t, called)
	require.Error(t, trackErr)
}
