package inbound

import (
	"context"
	"os"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
)

// Staging changes the inbounds of a running manager for a live apply.
// Start closes the inbounds that go and starts the new ones; connections a
// new inbound accepts wait in TrackConnection until Commit, so that they are
// routed by the rules applied together with the inbound. Discard closes the
// new inbounds; the closed ones stay closed.
type Staging struct {
	manager   *Manager
	logger    log.ContextLogger
	removed   []string
	closed    []string
	staged    []adapter.Inbound
	stagedTag map[string]bool
	finished  chan struct{}
	committed bool
	done      bool
}

func (m *Manager) NewStaging(logger log.ContextLogger) *Staging {
	return &Staging{
		manager:   m,
		logger:    logger,
		stagedTag: make(map[string]bool),
		finished:  make(chan struct{}),
	}
}

func (s *Staging) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, inboundType string, options any) error {
	if tag == "" {
		return os.ErrInvalid
	}
	if s.stagedTag[tag] {
		return E.New("duplicate inbound tag: ", tag)
	}
	inbound, err := s.manager.registry.Create(ctx, router, logger, tag, inboundType, options)
	if err != nil {
		return err
	}
	s.staged = append(s.staged, inbound)
	s.stagedTag[tag] = true
	return nil
}

// Remove marks a running inbound to be closed by Start.
func (s *Staging) Remove(tag string) {
	s.removed = append(s.removed, tag)
}

// Closed returns the tags of the running inbounds that Start closed.
func (s *Staging) Closed() []string {
	return s.closed
}

// Start closes the removed inbounds, then runs all start stages for the
// staged ones.
func (s *Staging) Start() error {
	m := s.manager
	m.access.Lock()
	scope := m.scope
	if scope == nil {
		m.access.Unlock()
		return E.New("inbound manager is not started")
	}
	for _, inbound := range s.staged {
		m.pending[inbound.Tag()] = s
	}
	m.access.Unlock()
	for _, tag := range s.removed {
		m.access.Lock()
		_, loaded := m.inboundByTag[tag]
		m.access.Unlock()
		if !loaded {
			return E.New("inbound not found: ", tag)
		}
		err := m.Remove(tag)
		s.closed = append(s.closed, tag)
		if err != nil {
			s.logger.Warn(E.Cause(err, "close inbound[", tag, "]"))
		}
	}
	for _, stage := range adapter.ListStartStages {
		for _, inbound := range s.staged {
			err := scope.Start(inboundName(inbound), inbound, stage)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// Commit adds the staged inbounds to the live tables and lets their waiting
// connections through.
func (s *Staging) Commit() {
	if s.done {
		return
	}
	s.done = true
	m := s.manager
	m.access.Lock()
	inbounds := slices.Clone(m.inbounds)
	for _, inbound := range s.staged {
		inbounds = append(inbounds, inbound)
		m.inboundByTag[inbound.Tag()] = inbound
		if m.pending[inbound.Tag()] == s {
			delete(m.pending, inbound.Tag())
		}
	}
	m.inbounds = inbounds
	s.committed = true
	m.access.Unlock()
	close(s.finished)
}

// Discard closes the staged inbounds and fails their waiting connections.
func (s *Staging) Discard() {
	if s.done {
		return
	}
	s.done = true
	m := s.manager
	for _, inbound := range s.staged {
		err := m.closeInbound(inbound)
		if err != nil {
			s.logger.Warn(E.Cause(err, "close ", inboundName(inbound)))
		}
	}
	m.access.Lock()
	for _, inbound := range s.staged {
		if m.pending[inbound.Tag()] == s {
			delete(m.pending, inbound.Tag())
		}
	}
	m.access.Unlock()
	close(s.finished)
}
