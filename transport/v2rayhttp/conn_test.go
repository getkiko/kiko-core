package v2rayhttp

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

type testContextKey struct{}

func TestDupContextKeepsServerContext(t *testing.T) {
	base := context.WithValue(context.Background(), testContextKey{}, "inbound")
	request, cancel := context.WithCancel(log.ContextWithNewID(base))
	id, _ := log.IDFromContext(request)
	ctx := DupContext(base, request)
	cancel()
	require.NoError(t, ctx.Err())
	require.Equal(t, "inbound", ctx.Value(testContextKey{}))
	dupID, loaded := log.IDFromContext(ctx)
	require.True(t, loaded)
	require.Equal(t, id.ID, dupID.ID)
}
