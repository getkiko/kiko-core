package tun_test

import (
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	boxTun "github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-tun"

	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

// fakeRedirect keeps a firewall as the nftables code of sing-tun does: it
// lists the table (delay), which fails before the start, reads the addresses,
// leaves the firewall alone when there are none, and writes them (delay).
type fakeRedirect struct {
	options tun.AutoRedirectOptions
	delay   time.Duration
	// onClose runs once the firewall is closed.
	onClose func()

	access            sync.Mutex
	started, closed   bool
	afterClose        int
	include, excluded []*netipx.IPSet
}

func (f *fakeRedirect) Start() error {
	f.access.Lock()
	f.started = true
	f.access.Unlock()
	f.UpdateRouteAddressSet()
	return nil
}

func (f *fakeRedirect) Close() error {
	f.access.Lock()
	f.closed = true
	f.access.Unlock()
	if f.onClose != nil {
		f.onClose()
	}
	return nil
}

func (f *fakeRedirect) UpdateRouteAddressSet() {
	time.Sleep(f.delay)
	f.access.Lock()
	defer f.access.Unlock()
	if f.closed {
		f.afterClose++
	}
	include, excluded := *f.options.RouteAddressSet, *f.options.RouteExcludeAddressSet
	if !f.started || len(include) == 0 && len(excluded) == 0 {
		return
	}
	time.Sleep(f.delay)
	f.include, f.excluded = include, excluded
}

func (f *fakeRedirect) requireAddresses(t *testing.T, include, excluded []string) {
	t.Helper()
	f.access.Lock()
	defer f.access.Unlock()
	for _, it := range []struct {
		sets []*netipx.IPSet
		want []string
	}{{f.include, include}, {f.excluded, excluded}} {
		var got []string
		for _, set := range it.sets {
			for _, prefix := range set.Prefixes() {
				got = append(got, prefix.String())
			}
		}
		require.ElementsMatch(t, it.want, got)
	}
}

func newRedirectBox(t *testing.T, delay time.Duration) (*routeSetBox, *fakeRedirect) {
	redirect := &fakeRedirect{delay: delay}
	t.Cleanup(boxTun.SetNewAutoRedirect(func(options tun.AutoRedirectOptions) (tun.AutoRedirect, error) {
		redirect.options = options
		return redirect, nil
	}))
	return newRouteSetBoxWith(t, `"auto_redirect": true,`), redirect
}

// The firewall gets the addresses of all rule sets when they change at the
// same time: here a file, and inline rule sets by a live apply.
func TestAutoRedirectRuleSetsUpdatedTogether(t *testing.T) {
	const delay = 200 * time.Microsecond
	b, redirect := newRedirectBox(t, delay)
	b.start()
	redirect.requireAddresses(t, []string{"198.18.0.0/24", "198.18.1.0/24"}, []string{"198.18.0.9/32"})
	network := func(second, third int) string {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{198, byte(second), byte(third), 0}), 24).String()
	}
	for i := 1; i <= 100; i++ {
		var group sync.WaitGroup
		group.Go(func() { b.apply(strconv.Quote(network(18, i)), strconv.Quote(network(20, i))) })
		group.Go(func() {
			// At another point of the live apply each time.
			time.Sleep(time.Duration(i%20) * delay / 2)
			b.updateFile(network(19, i))
		})
		group.Wait()
		redirect.requireAddresses(t, []string{network(18, i), network(19, i)}, []string{network(20, i)})
	}
}

// A rule set that changes between the opening of the interface and the start
// of the firewall leaves the firewall its addresses, and one that changes
// after the closing does not reach it.
func TestAutoRedirectRuleSetUpdatedAroundRun(t *testing.T) {
	b, redirect := newRedirectBox(t, 0)
	b.device.onStart = func() { b.updateFile("198.19.0.0/24") }
	redirect.onClose = func() { b.updateFile("198.19.1.0/24") }
	b.start()
	redirect.requireAddresses(t, []string{"198.18.0.0/24", "198.19.0.0/24"}, []string{"198.18.0.9/32"})
	require.NoError(t, b.box.Close())
	require.True(t, redirect.closed)
	require.Zero(t, redirect.afterClose)
	redirect.requireAddresses(t, []string{"198.18.0.0/24", "198.19.0.0/24"}, []string{"198.18.0.9/32"})
}
