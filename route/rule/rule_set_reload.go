package rule

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"

	"go4.org/netipx"
)

// PreparedReload is the new content of a running rule set for a live
// apply: built, but not in use yet. The rule set takes no other content
// until Commit or Close. The DNS rules in use have not checked it: those of
// the live apply are built for its metadata instead.
type PreparedReload struct {
	content   *ruleSetContent
	commit    func()
	committed bool
	// notify runs the update callbacks.
	notify  func()
	release func()
}

// Metadata is the metadata of the new content.
func (p *PreparedReload) Metadata() adapter.RuleSetMetadata {
	return p.content.metadata
}

// ExtractIPSet is the addresses of the new content.
func (p *PreparedReload) ExtractIPSet() []*netipx.IPSet {
	return common.FlatMap(p.content.rules, extractIPSetFromRule)
}

// Commit puts the new content in use. It takes no time: what follows the
// rule set, as the routes of a TUN do, learns of it at Close.
func (p *PreparedReload) Commit() {
	p.commit()
	p.committed = true
}

// Close runs the update callbacks after a Commit, and drops the new content
// without one. Other updates of the rule set go on after it.
func (p *PreparedReload) Close() {
	if p.release == nil {
		return
	}
	if p.committed {
		p.notify()
	}
	p.release()
	p.release = nil
}
