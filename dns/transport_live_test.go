package dns

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

type stagedTransport struct {
	*fakeDNSTransport
	stages []adapter.StartStage
	closed bool
}

func (t *stagedTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	t.stages = append(t.stages, stage)
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			t.closed = true
			return nil
		})
	}
	return nil
}

type stagedTransportRegistry struct{ adapter.DNSTransportRegistry }

func (stagedTransportRegistry) CreateDNSTransport(_ context.Context, _ log.ContextLogger, tag string, _ string, _ any) (adapter.DNSTransport, error) {
	return &stagedTransport{fakeDNSTransport: &fakeDNSTransport{tag: tag}}, nil
}

// The start stages still to come after a live apply skip the servers it
// retired, and do not repeat for those it staged.
func TestTransportStagingLeavesLaterStartStages(t *testing.T) {
	ctx, logger := context.Background(), log.NewNOPFactory().Logger()
	manager := NewTransportManager(stagedTransportRegistry{}, nil, "")
	transport := func(tag string) *stagedTransport {
		it, loaded := manager.Transport(tag)
		require.True(t, loaded, tag)
		return it.(*stagedTransport)
	}
	for _, tag := range []string{"kept", "replaced", "removed"} {
		require.NoError(t, manager.Create(ctx, logger, tag, "fake", nil))
	}
	require.NoError(t, manager.Initialize(nil))
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	early, late := adapter.ListStartStages[:2], adapter.ListStartStages[2:]
	for _, stage := range early {
		require.NoError(t, manager.Start(stage, scope))
	}
	kept, replaced, removed := transport("kept"), transport("replaced"), transport("removed")

	staging := manager.NewStaging("", []string{"kept", "replaced", "added"})
	require.NoError(t, staging.Create(ctx, logger, "replaced", "fake", nil))
	require.NoError(t, staging.Create(ctx, logger, "added", "fake", nil))
	staging.Remove("removed")
	require.NoError(t, staging.Start())
	retired := staging.Commit()
	require.ElementsMatch(t, []adapter.DNSTransport{replaced, removed}, retired)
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
	for _, it := range []*stagedTransport{kept, transport("replaced"), transport("added")} {
		require.Equal(t, adapter.ListStartStages, it.stages, it.tag)
		require.False(t, it.closed, it.tag)
	}
}
