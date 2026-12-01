package inbound

import (
	"context"
	"io"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
)

var _ adapter.InboundManager = (*Manager)(nil)

type Manager struct {
	registry     adapter.InboundRegistry
	endpoint     adapter.EndpointManager
	access       sync.Mutex
	scope        *adapter.Scope
	inbounds     []adapter.Inbound
	inboundByTag map[string]adapter.Inbound
	connections  map[string]*list.List[io.Closer]
	pending      map[string]*Staging
}

func NewManager(registry adapter.InboundRegistry, endpoint adapter.EndpointManager) *Manager {
	return &Manager{
		registry:     registry,
		endpoint:     endpoint,
		inboundByTag: make(map[string]adapter.Inbound),
		connections:  make(map[string]*list.List[io.Closer]),
		pending:      make(map[string]*Staging),
	}
}

func (m *Manager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.access.Lock()
	m.scope = scope
	inbounds := m.inbounds
	m.access.Unlock()
	for _, inbound := range inbounds {
		err := scope.Start(inboundName(inbound), inbound, stage)
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) Inbounds() []adapter.Inbound {
	m.access.Lock()
	defer m.access.Unlock()
	return m.inbounds
}

func (m *Manager) Get(tag string) (adapter.Inbound, bool) {
	m.access.Lock()
	inbound, found := m.inboundByTag[tag]
	m.access.Unlock()
	if found {
		return inbound, true
	}
	return m.endpoint.Get(tag)
}

func (m *Manager) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, outboundType string, options any) error {
	inbound, err := m.registry.Create(ctx, router, logger, tag, outboundType, options)
	if err != nil {
		return err
	}
	m.access.Lock()
	defer m.access.Unlock()
	_, loaded := m.inboundByTag[tag]
	if loaded {
		return E.New("duplicate inbound tag: ", tag)
	}
	m.inbounds = append(m.inbounds, inbound)
	m.inboundByTag[tag] = inbound
	return nil
}

// Remove takes an inbound out of the live tables, closes its listener and
// then the connections it accepted.
func (m *Manager) Remove(tag string) error {
	m.access.Lock()
	inbound, loaded := m.inboundByTag[tag]
	if !loaded {
		m.access.Unlock()
		return E.New("inbound not found: ", tag)
	}
	// Inbounds() hands out the slice, so it is replaced, never changed in place.
	m.inbounds = common.Filter(m.inbounds, func(it adapter.Inbound) bool {
		return it != inbound
	})
	delete(m.inboundByTag, tag)
	connections := m.connections[tag]
	delete(m.connections, tag)
	var closers []io.Closer
	if connections != nil {
		for element := connections.Front(); element != nil; element = element.Next() {
			closers = append(closers, element.Value)
		}
	}
	m.access.Unlock()
	err := m.closeInbound(inbound)
	for _, closer := range closers {
		common.Close(closer)
	}
	return err
}

// closeInbound closes what an inbound opened when it started: its start
// stages register that on the scope the manager started it with.
func (m *Manager) closeInbound(inbound adapter.Inbound) error {
	m.access.Lock()
	scope := m.scope
	m.access.Unlock()
	if scope == nil {
		return nil
	}
	child := scope.Detach(inbound)
	if child == nil {
		return nil
	}
	return child.Close()
}

func (m *Manager) TrackConnection(tag string, conn io.Closer) (func(), error) {
	m.access.Lock()
	for {
		staging := m.pending[tag]
		if staging == nil {
			break
		}
		m.access.Unlock()
		<-staging.finished
		if !staging.committed {
			return nil, E.New("inbound ", tag, " was not applied")
		}
		m.access.Lock()
	}
	if _, loaded := m.inboundByTag[tag]; !loaded {
		m.access.Unlock()
		return func() {}, nil
	}
	connections := m.connections[tag]
	if connections == nil {
		connections = new(list.List[io.Closer])
		m.connections[tag] = connections
	}
	element := connections.PushBack(conn)
	m.access.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.access.Lock()
			connections.Remove(element)
			m.access.Unlock()
		})
	}, nil
}

func inboundName(inbound adapter.Inbound) string {
	return "inbound/" + inbound.Type() + "[" + inbound.Tag() + "]"
}
