package outbound

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

type stagedOutbound struct {
	adapter.Outbound
	tag    string
	stages []adapter.StartStage
	closed bool
}

func (o *stagedOutbound) Type() string           { return "test" }
func (o *stagedOutbound) Tag() string            { return o.tag }
func (o *stagedOutbound) Dependencies() []string { return nil }

func (o *stagedOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	o.stages = append(o.stages, stage)
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			o.closed = true
			return nil
		})
	}
	return nil
}

type stagedOutboundRegistry struct{ adapter.OutboundRegistry }

func (stagedOutboundRegistry) CreateOutbound(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ string, _ any) (adapter.Outbound, error) {
	return &stagedOutbound{tag: tag}, nil
}

type noEndpoints struct{ adapter.EndpointManager }

func (noEndpoints) Endpoints() []adapter.Endpoint       { return nil }
func (noEndpoints) Get(string) (adapter.Endpoint, bool) { return nil, false }

// The start stages still to come after a live apply skip the outbounds it
// retired, and do not repeat for those it staged.
func TestStagingLeavesLaterStartStages(t *testing.T) {
	ctx, logger := context.Background(), log.NewNOPFactory().Logger()
	manager := NewManager(stagedOutboundRegistry{}, noEndpoints{}, "")
	outbound := func(tag string) *stagedOutbound {
		it, loaded := manager.Outbound(tag)
		require.True(t, loaded, tag)
		return it.(*stagedOutbound)
	}
	for _, tag := range []string{"kept", "replaced", "removed"} {
		require.NoError(t, manager.Create(ctx, nil, logger, tag, "test", nil))
	}
	require.NoError(t, manager.Initialize(nil))
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	early, late := adapter.ListStartStages[:2], adapter.ListStartStages[2:]
	for _, stage := range early {
		require.NoError(t, manager.Start(stage, scope))
	}
	kept, replaced, removed := outbound("kept"), outbound("replaced"), outbound("removed")

	staging := manager.NewStaging("", []string{"kept", "replaced", "added"})
	require.NoError(t, staging.Create(ctx, nil, logger, "replaced", "test", nil))
	require.NoError(t, staging.Create(ctx, nil, logger, "added", "test", nil))
	staging.Remove("removed")
	require.NoError(t, staging.Start())
	retired := staging.Commit()
	require.ElementsMatch(t, []adapter.Outbound{replaced, removed}, retired)
	for _, it := range retired {
		require.NoError(t, manager.CloseRetired(it))
	}
	require.True(t, replaced.closed)
	require.True(t, removed.closed)

	for _, stage := range late {
		require.NoError(t, manager.Start(stage, scope))
	}
	require.Equal(t, early, replaced.stages)
	require.Equal(t, early, removed.stages)
	for _, it := range []*stagedOutbound{kept, outbound("replaced"), outbound("added")} {
		require.Equal(t, adapter.ListStartStages, it.stages, it.tag)
		require.False(t, it.closed, it.tag)
	}
}
