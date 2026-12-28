package tun

import "github.com/sagernet/sing-tun"

// SetNewTun replaces how inbounds open their interface until restore.
func SetNewTun(replacement func(options tun.Options) (tun.Tun, error)) (restore func()) {
	previous := newTun
	newTun = replacement
	return func() { newTun = previous }
}

// SetCanUpdateRoutes sets whether inbounds change the routes of a running
// interface until restore.
func SetCanUpdateRoutes(value bool) (restore func()) {
	previous := canUpdateRoutes
	canUpdateRoutes = value
	return func() { canUpdateRoutes = previous }
}
