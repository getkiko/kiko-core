package tun

import "github.com/sagernet/sing-tun"

// SetNewTun replaces how inbounds open their interface until restore.
func SetNewTun(replacement func(options tun.Options) (tun.Tun, error)) (restore func()) {
	previous := newTun
	newTun = replacement
	return func() { newTun = previous }
}

// SetNewAutoRedirect replaces the firewall of auto_redirect, on systems
// without it too, until restore.
func SetNewAutoRedirect(replacement func(options tun.AutoRedirectOptions) (tun.AutoRedirect, error)) (restore func()) {
	previousCan, previousNew := canAutoRedirect, newAutoRedirect
	canAutoRedirect, newAutoRedirect = true, replacement
	return func() { canAutoRedirect, newAutoRedirect = previousCan, previousNew }
}

// SetCanUpdateRoutes sets whether inbounds change the routes of a running
// interface until restore.
func SetCanUpdateRoutes(value bool) (restore func()) {
	previous := canUpdateRoutes
	canUpdateRoutes = value
	return func() { canUpdateRoutes = previous }
}
