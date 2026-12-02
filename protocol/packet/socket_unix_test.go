//go:build with_gvisor && (darwin || linux)

package packet

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Root binds as the folder's owner; any other user, and root in root's
// folder, binds as itself.
func TestBindIdentity(t *testing.T) {
	uid, gid, as := bindIdentity(0, 501, 20)
	require.True(t, as)
	require.Equal(t, 501, uid)
	require.Equal(t, 20, gid)
	_, _, as = bindIdentity(0, 0, 0)
	require.False(t, as)
	_, _, as = bindIdentity(501, 501, 20)
	require.False(t, as)
	_, _, as = bindIdentity(501, 502, 20)
	require.False(t, as)
}
