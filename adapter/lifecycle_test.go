package adapter

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

type testLifecycle struct {
	closed int
}

func (l *testLifecycle) Start(stage StartStage, scope *Scope) error {
	scope.Add(func() error {
		l.closed++
		return nil
	})
	return nil
}

func TestScopeDetachDropsCleanup(t *testing.T) {
	scope := NewScope(context.Background(), log.NewNOPFactory().Logger())
	kept, detached := new(testLifecycle), new(testLifecycle)
	require.NoError(t, scope.Start("kept", kept, StartStateStart))
	require.NoError(t, scope.Start("detached", detached, StartStateStart))
	child := scope.Detach(detached)
	require.NotNil(t, child)
	require.Len(t, scope.cleanups, 1)
	require.NoError(t, child.Close())
	require.NoError(t, scope.Close())
	require.Equal(t, 1, kept.closed)
	require.Equal(t, 1, detached.closed)
}
