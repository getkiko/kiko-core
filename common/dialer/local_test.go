package dialer

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsLoopbackOrUnspecified(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "127.255.255.254", "0.0.0.0", "0.1.2.3", "::1", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0"} {
		require.True(t, IsLoopbackOrUnspecified(netip.MustParseAddr(address)), address)
	}
	// Local networks, link-local and public addresses stay allowed.
	for _, address := range []string{"192.168.1.1", "10.0.0.1", "172.16.0.1", "169.254.1.1", "8.8.8.8", "1.0.0.1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:192.168.1.1"} {
		require.False(t, IsLoopbackOrUnspecified(netip.MustParseAddr(address)), address)
	}
}
