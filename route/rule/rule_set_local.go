package rule

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service/filemanager"

	"go4.org/netipx"
)

var _ adapter.RuleSet = (*LocalRuleSet)(nil)

type LocalRuleSet struct {
	ctx        context.Context
	logger     logger.Logger
	tag        string
	content    atomic.Pointer[ruleSetContent]
	fileFormat string
	path       string
	// sourceAccess serializes loads of the source content and guards
	// inlineRules and overrides.
	sourceAccess sync.Mutex
	inlineRules  []option.HeadlessRule
	overrides    *option.RuleSetOverrides
	lastError    atomic.Pointer[string]
	access       sync.Mutex
	callbacks    list.List[adapter.RuleSetUpdateCallback]
	refs         atomic.Int32
}

func NewLocalRuleSet(ctx context.Context, logger logger.Logger, tag string, options option.RuleSet) (*LocalRuleSet, error) {
	ruleSet := &LocalRuleSet{
		ctx:        ctx,
		logger:     logger,
		tag:        tag,
		fileFormat: options.Format,
		overrides:  options.Overrides,
	}
	if options.Type == C.RuleSetTypeInline {
		if len(options.InlineOptions.Rules) == 0 {
			return nil, E.New("empty inline rule-set")
		}
		ruleSet.inlineRules = options.InlineOptions.Rules
		err := ruleSet.reloadRules(options.InlineOptions.Rules)
		if err != nil {
			return nil, err
		}
	} else {
		filePath := filemanager.BasePath(ctx, strings.ReplaceAll(options.LocalOptions.Path, C.RuleSetTagPlaceholder, tag))
		filePath, _ = filepath.Abs(filePath)
		ruleSet.path = filePath
		err := ruleSet.reloadFile()
		if err != nil {
			return nil, err
		}
	}
	return ruleSet, nil
}

func (s *LocalRuleSet) Name() string {
	return s.tag
}

func (s *LocalRuleSet) String() string {
	return s.content.Load().String()
}

func (s *LocalRuleSet) StartContext(ctx context.Context, startContext *adapter.HTTPStartContext) error {
	return nil
}

// IsInline reports whether the rule set holds inline rules.
func (s *LocalRuleSet) IsInline() bool {
	return s.path == ""
}

// updateOnce reads the rule set file again after a change. An unreferenced
// rule set keeps the content: a live apply may add rules that use it.
func (s *LocalRuleSet) updateOnce() {
	s.sourceAccess.Lock()
	defer s.sourceAccess.Unlock()
	err := s.reloadFile()
	s.setLastError(err)
	if err != nil {
		s.logger.Error(E.Cause(err, "reload rule-set ", s.tag))
	}
}

// reloadFile loads the rule set file with the current overrides; callers
// hold sourceAccess or own the rule set exclusively.
func (s *LocalRuleSet) reloadFile() error {
	ruleSet, err := s.readFile(false)
	if err != nil {
		return err
	}
	return s.reloadRules(ruleSet.Options.Rules)
}

// readFile decodes the rule set file; recover keeps the domain and address
// lists of binary files, as the source content view needs them.
func (s *LocalRuleSet) readFile(recover bool) (option.PlainRuleSetCompat, error) {
	var ruleSet option.PlainRuleSetCompat
	switch s.fileFormat {
	case C.RuleSetFormatSource, "":
		content, err := filemanager.ReadFile(s.ctx, s.path)
		if err != nil {
			return ruleSet, err
		}
		ruleSet, err = json.UnmarshalExtended[option.PlainRuleSetCompat](content)
		if err != nil {
			return ruleSet, err
		}
	case C.RuleSetFormatBinary:
		setFile, err := filemanager.Open(s.ctx, s.path)
		if err != nil {
			return ruleSet, err
		}
		defer setFile.Close()
		ruleSet, err = srs.Read(setFile, recover)
		if err != nil {
			return ruleSet, err
		}
	default:
		return ruleSet, E.New("unknown rule-set format: ", s.fileFormat)
	}
	_, err := ruleSet.Upgrade()
	return ruleSet, err
}

// reloadRules loads source rules with the current overrides; callers hold
// sourceAccess or own the rule set exclusively.
func (s *LocalRuleSet) reloadRules(headlessRules []option.HeadlessRule) error {
	content, err := loadRuleSetContent(s.ctx, s.tag, headlessRules, s.overrides)
	if err != nil {
		return err
	}
	s.content.Store(content)
	s.notifyUpdate()
	return nil
}

// notifyUpdate runs the update callbacks.
func (s *LocalRuleSet) notifyUpdate() {
	s.access.Lock()
	callbacks := s.callbacks.Array()
	s.access.Unlock()
	for _, callback := range callbacks {
		callback(s)
	}
}

// PrepareReload builds the content of a live apply: the inline rules of
// options, or the file as it is now, with the overrides of options.
func (s *LocalRuleSet) PrepareReload(options option.RuleSet) (*PreparedReload, error) {
	s.sourceAccess.Lock()
	reload, err := s.prepareReload(options)
	if err != nil {
		s.sourceAccess.Unlock()
		return nil, err
	}
	return reload, nil
}

func (s *LocalRuleSet) prepareReload(options option.RuleSet) (*PreparedReload, error) {
	rules := options.InlineOptions.Rules
	if !s.IsInline() {
		ruleSet, err := s.readFile(false)
		if err != nil {
			return nil, err
		}
		rules = ruleSet.Options.Rules
	} else if len(rules) == 0 {
		return nil, E.New("empty inline rule-set")
	}
	content, err := newRuleSetContent(s.ctx, rules, options.Overrides)
	if err != nil {
		return nil, err
	}
	return &PreparedReload{
		content: content,
		commit: func() {
			if s.IsInline() {
				s.inlineRules = rules
			} else {
				s.setLastError(nil)
			}
			s.overrides = options.Overrides
			s.content.Store(content)
		},
		notify:  s.notifyUpdate,
		release: s.sourceAccess.Unlock,
	}, nil
}

// Update reads the rule set file again.
func (s *LocalRuleSet) Update(ctx context.Context) error {
	if s.IsInline() {
		return E.New("inline rule-set cannot be updated")
	}
	s.sourceAccess.Lock()
	defer s.sourceAccess.Unlock()
	err := s.reloadFile()
	s.setLastError(err)
	return err
}

// LastError is the error of the last failed read of the file, empty after
// a successful one.
func (s *LocalRuleSet) LastError() string {
	if value := s.lastError.Load(); value != nil {
		return *value
	}
	return ""
}

// FileNotInUse reports whether the file changed to content that is not in
// use, as it could not be read or the DNS rules refused it.
func (s *LocalRuleSet) FileNotInUse() bool {
	return s.lastError.Load() != nil
}

func (s *LocalRuleSet) setLastError(err error) {
	if err == nil {
		s.lastError.Store(nil)
		return
	}
	message := err.Error()
	s.lastError.Store(&message)
}

// SourceContent returns the rules before the overrides apply.
func (s *LocalRuleSet) SourceContent(ctx context.Context) (option.PlainRuleSetCompat, error) {
	if s.IsInline() {
		s.sourceAccess.Lock()
		rules := s.inlineRules
		s.sourceAccess.Unlock()
		return option.PlainRuleSetCompat{
			Version: C.RuleSetVersionCurrent,
			Options: option.PlainRuleSet{Rules: rules},
		}, nil
	}
	return s.readFile(true)
}

func (s *LocalRuleSet) Metadata() adapter.RuleSetMetadata {
	return s.content.Load().metadata
}

func (s *LocalRuleSet) ExtractIPSet() []*netipx.IPSet {
	return common.FlatMap(s.content.Load().rules, extractIPSetFromRule)
}

func (s *LocalRuleSet) IncRef() {
	s.refs.Add(1)
}

func (s *LocalRuleSet) DecRef() {
	if s.refs.Add(-1) < 0 {
		panic("rule-set: negative refs")
	}
}

func (s *LocalRuleSet) Cleanup() {
	if s.refs.Load() == 0 {
		// The metadata stays: a live apply validates new rules against it.
		s.content.Store(&ruleSetContent{metadata: s.content.Load().metadata})
	}
}

func (s *LocalRuleSet) RegisterCallback(callback adapter.RuleSetUpdateCallback) *list.Element[adapter.RuleSetUpdateCallback] {
	s.access.Lock()
	defer s.access.Unlock()
	return s.callbacks.PushBack(callback)
}

func (s *LocalRuleSet) UnregisterCallback(element *list.Element[adapter.RuleSetUpdateCallback]) {
	s.access.Lock()
	defer s.access.Unlock()
	s.callbacks.Remove(element)
}

func (s *LocalRuleSet) Close() error {
	s.content.Store(&ruleSetContent{})
	return nil
}

func (s *LocalRuleSet) Match(metadata *adapter.InboundContext) bool {
	return s.content.Load().Match(metadata)
}

func (s *LocalRuleSet) loadContent() *ruleSetContent {
	return s.content.Load()
}
