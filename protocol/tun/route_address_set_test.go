package tun_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	boxTun "github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// fakeTun records the routes the inbound asks of its interface.
type fakeTun struct {
	closed chan struct{}
	// onStart and onClose run as the interface starts and closes.
	onStart, onClose func()

	access sync.Mutex
	// routes are the options of each call that sets routes: the creation,
	// then the updates.
	routes []tun.Options
	// failures is how many updates fail from now on.
	failures int
}

func (f *fakeTun) Read([]byte) (int, error) {
	<-f.closed
	return 0, os.ErrClosed
}
func (f *fakeTun) Write(p []byte) (int, error) { return len(p), nil }
func (f *fakeTun) Name() (string, error)       { return "fake", nil }
func (f *fakeTun) Start() error {
	if f.onStart != nil {
		f.onStart()
	}
	return nil
}

func (f *fakeTun) Close() error {
	if f.onClose != nil {
		f.onClose()
	}
	close(f.closed)
	return nil
}

func (f *fakeTun) UpdateRouteOptions(options tun.Options) error {
	f.access.Lock()
	defer f.access.Unlock()
	f.routes = append(f.routes, options)
	if f.failures > 0 {
		f.failures--
		return errors.New("route failure")
	}
	return nil
}

// updates is how often the routes changed after the creation.
func (f *fakeTun) updates() int {
	f.access.Lock()
	defer f.access.Unlock()
	return len(f.routes) - 1
}

func (f *fakeTun) lastRoutes() (included, excluded []string) {
	f.access.Lock()
	defer f.access.Unlock()
	last := f.routes[len(f.routes)-1]
	text := func(prefixes ...[]netip.Prefix) []string {
		return common.Map(common.FlatMap(prefixes, func(it []netip.Prefix) []netip.Prefix { return it }), netip.Prefix.String)
	}
	return text(last.Inet4RouteAddress, last.Inet6RouteAddress), text(last.Inet4RouteExcludeAddress, last.Inet6RouteExcludeAddress)
}

func routeSetConfig(include, exclude, file string) string {
	return `{
  "log": {"disabled": true},
  "inbounds": [{
    "type": "tun", "tag": "tun", "interface_name": "utun250", "stack": "system", "dns_mode": "disabled",
    "address": ["127.0.0.1/8"], "auto_route": true,
    "route_address": ["192.0.2.0/24"], "route_address_set": ["in", "file"], "route_exclude_address_set": ["out"]
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"rule_set": [
    {"type": "inline", "tag": "in", "rules": [{"ip_cidr": [` + include + `]}]},
    {"type": "inline", "tag": "out", "rules": [{"ip_cidr": [` + exclude + `]}]},
    {"type": "local", "tag": "file", "format": "source", "path": ` + strconv.Quote(file) + `}
  ]}
}`
}

type routeSetBox struct {
	t      *testing.T
	ctx    context.Context
	device *fakeTun
	file   string
	box    *box.Box
	// tunOptions are more options of the TUN inbound.
	tunOptions string
}

func (b *routeSetBox) config(include, exclude string) []byte {
	return []byte(strings.Replace(routeSetConfig(include, exclude, b.file), `"auto_route": true,`, `"auto_route": true,`+b.tunOptions, 1))
}

func newRouteSetBox(t *testing.T) *routeSetBox { return newRouteSetBoxWith(t, "") }

// newRouteSetBoxWith is newRouteSetBox with more options of the TUN inbound.
func newRouteSetBoxWith(t *testing.T, tunOptions string) *routeSetBox {
	if runtime.GOOS == "windows" {
		t.Skip("the system stack adds a firewall rule")
	}
	b := &routeSetBox{t: t, tunOptions: tunOptions, device: &fakeTun{closed: make(chan struct{})}, file: filepath.Join(t.TempDir(), "file.json")}
	t.Cleanup(boxTun.SetNewTun(func(options tun.Options) (tun.Tun, error) {
		b.device.routes = append(b.device.routes, options)
		return b.device, nil
	}))
	b.writeFile("198.18.1.0/24")
	b.ctx = include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](b.ctx, b.config(`"198.18.0.0/24"`, `"198.18.0.9/32"`))
	require.NoError(t, err)
	b.box, err = box.New(box.Options{Context: b.ctx, Options: options})
	require.NoError(t, err)
	return b
}

func (b *routeSetBox) start() {
	b.t.Cleanup(func() { b.box.Close() })
	require.NoError(b.t, b.box.Start())
}

func (b *routeSetBox) writeFile(prefix string) {
	require.NoError(b.t, os.WriteFile(b.file, []byte(`{"version":3,"rules":[{"ip_cidr":["`+prefix+`"]}]}`), 0o644))
}

// updateFile gives the rule set of a file a new prefix.
func (b *routeSetBox) updateFile(prefix string) {
	b.writeFile(prefix)
	ruleSet, loaded := service.FromContext[adapter.Router](b.ctx).RuleSet("file")
	require.True(b.t, loaded)
	require.NoError(b.t, ruleSet.(interface {
		Update(ctx context.Context) error
	}).Update(context.Background()))
}

func (b *routeSetBox) tryApply(include, exclude string) adapter.LiveConfigResult {
	result, err := service.FromContext[adapter.LiveConfigApplier](b.ctx).ApplyLiveConfig(context.Background(), b.config(include, exclude), 1)
	require.NoError(b.t, err)
	return result
}

func (b *routeSetBox) apply(include, exclude string) {
	result := b.tryApply(include, exclude)
	require.True(b.t, result.Applied, result.Reason)
}

func (b *routeSetBox) requireRoutes(included, excluded []string) {
	b.t.Helper()
	gotIncluded, gotExcluded := b.device.lastRoutes()
	require.ElementsMatch(b.t, included, gotIncluded)
	require.ElementsMatch(b.t, excluded, gotExcluded)
}

// The routes of a running interface follow the rule sets they come from.
func TestRouteAddressSetFollowsRuleSets(t *testing.T) {
	b := newRouteSetBox(t)
	b.start()
	b.requireRoutes([]string{"192.0.2.0/24", "198.18.0.0/24", "198.18.1.0/24"}, []string{"198.18.0.9/32"})
	require.Zero(t, b.device.updates())

	b.apply(`"198.18.0.0/24", "198.18.7.0/24"`, `"198.18.0.9/32"`)
	b.requireRoutes([]string{"192.0.2.0/24", "198.18.0.0/24", "198.18.7.0/24", "198.18.1.0/24"}, []string{"198.18.0.9/32"})

	b.apply(`"198.18.0.0/24"`, `"198.18.0.10/32"`)
	b.requireRoutes([]string{"192.0.2.0/24", "198.18.0.0/24", "198.18.1.0/24"}, []string{"198.18.0.10/32"})

	b.updateFile("198.18.2.0/24")
	b.requireRoutes([]string{"192.0.2.0/24", "198.18.0.0/24", "198.18.2.0/24"}, []string{"198.18.0.10/32"})

	// Rule sets that change together set the routes once.
	updates := b.device.updates()
	b.apply(`"198.18.6.0/24"`, `"198.18.6.1/32"`)
	b.requireRoutes([]string{"192.0.2.0/24", "198.18.6.0/24", "198.18.2.0/24"}, []string{"198.18.6.1/32"})
	require.Equal(t, updates+1, b.device.updates())

	// The same addresses again leave the routes alone: setting them drops
	// them for a moment.
	updates = b.device.updates()
	b.updateFile("198.18.2.0/24")
	require.Equal(t, updates, b.device.updates())
	// So do IPv6 ones, as the interface has no IPv6 address.
	b.apply(`"198.18.6.0/24", "2001:db8::/32"`, `"198.18.6.1/32"`)
	require.Equal(t, updates, b.device.updates())
	// So do rules in another order.
	b.apply(`"198.18.6.0/24"]}, {"ip_cidr": ["198.18.8.0/24"`, `"2001:db8::1/128"`)
	require.Equal(t, updates+1, b.device.updates())
	b.apply(`"198.18.8.0/24"]}, {"ip_cidr": ["198.18.6.0/24"`, `"2001:db8::1/128"`)
	require.Equal(t, updates+1, b.device.updates())
}

// Rule sets may change before the interface has routes and after it closed:
// the first takes effect once it runs, the second sets no routes.
func TestRouteAddressSetOutsideOfRun(t *testing.T) {
	b := newRouteSetBox(t)
	b.device.onStart = func() {
		b.updateFile("198.18.3.0/24")
		require.Zero(t, b.device.updates())
	}
	b.start()
	b.requireRoutes([]string{"192.0.2.0/24", "198.18.0.0/24", "198.18.3.0/24"}, []string{"198.18.0.9/32"})
	updates := b.device.updates()
	b.device.onClose = func() { b.updateFile("198.18.4.0/24") }
	require.NoError(t, b.box.Close())
	require.Equal(t, updates, b.device.updates())
}

// Routes that cannot be set give way to the ones before, and the next
// change of a rule set tries again.
func TestRouteAddressSetFailureRestores(t *testing.T) {
	b := newRouteSetBox(t)
	b.start()
	b.device.failures = 1
	b.apply(`"198.18.5.0/24"`, `"198.18.0.9/32"`)
	require.Equal(t, 2, b.device.updates())
	b.requireRoutes([]string{"192.0.2.0/24", "198.18.0.0/24", "198.18.1.0/24"}, []string{"198.18.0.9/32"})
	b.apply(`"198.18.5.0/24"`, `"198.18.0.10/32"`)
	b.requireRoutes([]string{"192.0.2.0/24", "198.18.5.0/24", "198.18.1.0/24"}, []string{"198.18.0.10/32"})

	// When those before cannot be set either, the next change sets the
	// routes even if it is back to their addresses.
	b.device.failures = 2
	b.apply(`"198.18.6.0/24"`, `"198.18.0.10/32"`)
	updates := b.device.updates()
	b.apply(`"198.18.5.0/24"`, `"198.18.0.10/32"`)
	require.Equal(t, updates+1, b.device.updates())
}

// An interface that cannot change its routes asks for a restart, and keeps
// them when a rule set updates by itself.
func TestRouteAddressSetFixedRoutes(t *testing.T) {
	t.Cleanup(boxTun.SetCanUpdateRoutes(false))
	b := newRouteSetBox(t)
	b.start()
	for _, change := range [][2]string{{`"198.18.5.0/24"`, `"198.18.0.9/32"`}, {`"198.18.0.0/24"`, `"198.18.0.10/32"`}} {
		result := b.tryApply(change[0], change[1])
		require.True(t, result.RestartRequired)
		require.Contains(t, result.Reason, "TUN")
	}
	b.updateFile("198.18.5.0/24")
	require.Zero(t, b.device.updates())
	// Changes without other addresses need no restart.
	b.apply(`"198.18.0.0/24"], "domain": ["a.test"`, `"198.18.0.9/32"`)
	b.apply(`"198.18.0.0/24"]}, {"ip_cidr": ["198.18.0.0/24"`, `"198.18.0.9/32"`)
}
