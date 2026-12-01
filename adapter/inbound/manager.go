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
	registry      adapter.InboundRegistry
	endpoint      adapter.EndpointManager
	access        sync.Mutex
	scope         *adapter.Scope
	inbounds      []adapter.Inbound
	inboundByTag  map[string]adapter.Inbound
	instanceByTag map[string]*instance
	// pending holds the instances a live apply has staged.
	pending map[string]*instance
	// removedTags are the tags of inbounds removed, or staged and
	// discarded, and not created again. It grows by the distinct tags
	// that live applies removed, and is cleared when the manager closes.
	removedTags map[string]bool
	// waiting counts connections waiting for a staged instance.
	waiting int
}

// instance is one inbound object and the connections it accepted. A
// changed inbound is a new instance under the same tag.
type instance struct {
	tag     string
	inbound adapter.Inbound
	// staging is set while a live apply has the instance staged.
	staging     *Staging
	removed     bool
	connections list.List[io.Closer]
}

type instanceContextKey struct{}

// contextWithInstance gives an inbound a context that the connections it
// accepts carry, so that they are tracked with the instance that accepted
// them.
func contextWithInstance(ctx context.Context, inst *instance) context.Context {
	return context.WithValue(ctx, instanceContextKey{}, inst)
}

func instanceFromContext(ctx context.Context) *instance {
	if ctx == nil {
		return nil
	}
	inst, _ := ctx.Value(instanceContextKey{}).(*instance)
	return inst
}

func NewManager(registry adapter.InboundRegistry, endpoint adapter.EndpointManager) *Manager {
	return &Manager{
		registry:      registry,
		endpoint:      endpoint,
		inboundByTag:  make(map[string]adapter.Inbound),
		instanceByTag: make(map[string]*instance),
		pending:       make(map[string]*instance),
		removedTags:   make(map[string]bool),
	}
}

func (m *Manager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.access.Lock()
	m.scope = scope
	inbounds := m.inbounds
	m.access.Unlock()
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			m.access.Lock()
			clear(m.removedTags)
			m.access.Unlock()
			return nil
		})
	}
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
	inst := &instance{tag: tag}
	inbound, err := m.registry.Create(contextWithInstance(ctx, inst), router, logger, tag, outboundType, options)
	if err != nil {
		return err
	}
	inst.inbound = inbound
	m.access.Lock()
	defer m.access.Unlock()
	_, loaded := m.inboundByTag[tag]
	if loaded {
		return E.New("duplicate inbound tag: ", tag)
	}
	m.inbounds = append(m.inbounds, inbound)
	m.inboundByTag[tag] = inbound
	m.instanceByTag[tag] = inst
	delete(m.removedTags, tag)
	return nil
}

// Remove takes an inbound out of the live tables, closes its listener and
// then the connections it accepted. Connections it accepted that reach the
// router later are refused.
func (m *Manager) Remove(tag string) error {
	m.access.Lock()
	inst, loaded := m.instanceByTag[tag]
	if !loaded {
		m.access.Unlock()
		return E.New("inbound not found: ", tag)
	}
	// Inbounds() hands out the slice, so it is replaced, never changed in place.
	m.inbounds = common.Filter(m.inbounds, func(it adapter.Inbound) bool {
		return it != inst.inbound
	})
	delete(m.inboundByTag, tag)
	delete(m.instanceByTag, tag)
	m.removedTags[tag] = true
	inst.removed = true
	var closers []io.Closer
	for element := inst.connections.Front(); element != nil; element = element.Next() {
		closers = append(closers, element.Value)
	}
	m.access.Unlock()
	err := m.closeInbound(inst.inbound)
	for _, closer := range closers {
		closeConnection(closer)
	}
	return err
}

// closeConnection closes the connection under the protocol wrappers of
// conn. The goroutines that copy conn see it fail and close the wrappers
// themselves: closing a wrapper from here would race with its writes.
func closeConnection(conn io.Closer) {
	if closer, isCloser := common.Top(conn).(io.Closer); isCloser {
		closer.Close()
		return
	}
	conn.Close()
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

func (m *Manager) TrackConnection(ctx context.Context, tag string, conn io.Closer) (func(), error) {
	m.access.Lock()
	inst := instanceFromContext(ctx)
	if inst == nil || inst.tag != tag {
		// The inbound did not pass its context on, or the connection was
		// injected into another inbound: the instance running under tag.
		inst = m.pending[tag]
		if inst == nil {
			inst = m.instanceByTag[tag]
		}
		if inst == nil {
			removed := m.removedTags[tag]
			m.access.Unlock()
			if removed {
				return nil, E.New("inbound ", tag, " is removed")
			}
			return func() {}, nil
		}
	}
	if staging := inst.staging; staging != nil {
		m.waiting++
		m.access.Unlock()
		<-staging.finished
		m.access.Lock()
		m.waiting--
	}
	if inst.removed {
		m.access.Unlock()
		return nil, E.New("inbound ", tag, " is removed")
	}
	element := inst.connections.PushBack(conn)
	m.access.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.access.Lock()
			inst.connections.Remove(element)
			m.access.Unlock()
		})
	}, nil
}

// Waiting returns the number of connections that wait for a live apply to
// commit the inbound that accepted them.
func (m *Manager) Waiting() int {
	m.access.Lock()
	defer m.access.Unlock()
	return m.waiting
}

func inboundName(inbound adapter.Inbound) string {
	return "inbound/" + inbound.Type() + "[" + inbound.Tag() + "]"
}
