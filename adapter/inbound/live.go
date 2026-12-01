package inbound

import (
	"context"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
)

// Staging changes the inbounds of a running manager for a live apply.
// Start closes the inbounds that go and starts the new ones; connections a
// new inbound accepts wait in TrackConnection until Commit, so that they are
// routed by the rules applied together with the inbound. Discard closes the
// new inbounds and refuses their connections; the closed ones stay closed.
type Staging struct {
	manager   *Manager
	logger    log.ContextLogger
	order     []string
	removed   []string
	closed    []string
	staged    []*instance
	stagedTag map[string]bool
	finished  chan struct{}
	done      bool
}

// NewStaging returns a staging whose Commit orders the inbounds by order,
// the tags of the configuration being applied.
func (m *Manager) NewStaging(logger log.ContextLogger, order []string) *Staging {
	return &Staging{
		manager:   m,
		logger:    logger,
		order:     order,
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
	inst := &instance{tag: tag, staging: s}
	inbound, err := s.manager.registry.Create(contextWithInstance(ctx, inst), router, logger, tag, inboundType, options)
	if err != nil {
		return err
	}
	inst.inbound = inbound
	s.staged = append(s.staged, inst)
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
	m.access.Unlock()
	// A connection without the instance context that reaches the router
	// while a changed inbound's old instance closes is refused as one of a
	// removed tag; once the new instance is pending, it waits for it.
	for _, tag := range s.removed {
		m.access.Lock()
		_, loaded := m.instanceByTag[tag]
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
	m.access.Lock()
	for _, inst := range s.staged {
		m.pending[inst.tag] = inst
	}
	m.access.Unlock()
	for _, stage := range adapter.ListStartStages {
		for _, inst := range s.staged {
			err := scope.Start(inboundName(inst.inbound), inst.inbound, stage)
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
	for _, inst := range s.staged {
		m.inboundByTag[inst.tag] = inst.inbound
		m.instanceByTag[inst.tag] = inst
		delete(m.removedTags, inst.tag)
		if m.pending[inst.tag] == inst {
			delete(m.pending, inst.tag)
		}
		inst.staging = nil
	}
	inbounds := make([]adapter.Inbound, 0, len(m.inboundByTag))
	added := make(map[string]bool)
	for _, tag := range s.order {
		if inbound, loaded := m.inboundByTag[tag]; loaded && !added[tag] {
			added[tag] = true
			inbounds = append(inbounds, inbound)
		}
	}
	for _, inbound := range m.inbounds {
		if !added[inbound.Tag()] && m.inboundByTag[inbound.Tag()] == inbound {
			added[inbound.Tag()] = true
			inbounds = append(inbounds, inbound)
		}
	}
	for _, inst := range s.staged {
		if !added[inst.tag] {
			added[inst.tag] = true
			inbounds = append(inbounds, inst.inbound)
		}
	}
	m.inbounds = inbounds
	m.access.Unlock()
	close(s.finished)
}

// Discard closes the staged inbounds and refuses their waiting connections.
func (s *Staging) Discard() {
	if s.done {
		return
	}
	s.done = true
	m := s.manager
	m.access.Lock()
	for _, inst := range s.staged {
		inst.removed = true
		inst.staging = nil
		if m.pending[inst.tag] == inst {
			delete(m.pending, inst.tag)
		}
		// The discarded instance listened: its connections without the
		// instance context are refused like those of a removed inbound.
		if _, running := m.instanceByTag[inst.tag]; !running {
			m.removedTags[inst.tag] = true
		}
	}
	m.access.Unlock()
	close(s.finished)
	for _, inst := range s.staged {
		err := m.closeInbound(inst.inbound)
		if err != nil {
			s.logger.Warn(E.Cause(err, "close ", inboundName(inst.inbound)))
		}
	}
}
