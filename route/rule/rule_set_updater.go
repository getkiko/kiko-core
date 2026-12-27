package rule

import (
	"context"
	"maps"
	"runtime"
	"slices"
	"time"

	"github.com/sagernet/fswatch"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// ruleSetUpdateRetry is the wait before a scheduled update that found the
// rule set busy runs again.
var ruleSetUpdateRetry = time.Minute

type RuleSetUpdater struct {
	ctx           context.Context
	cancel        context.CancelFunc
	logger        logger.Logger
	ruleSets      []*RemoteRuleSet
	localRuleSets []*LocalRuleSet
	watcher       *fswatch.Watcher
}

func NewRuleSetUpdater(ctx context.Context, logger logger.Logger, ruleSets []adapter.RuleSet) *RuleSetUpdater {
	var (
		remoteRuleSets []*RemoteRuleSet
		localRuleSets  []*LocalRuleSet
	)
	for _, ruleSet := range ruleSets {
		switch typedRuleSet := ruleSet.(type) {
		case *RemoteRuleSet:
			remoteRuleSets = append(remoteRuleSets, typedRuleSet)
		case *LocalRuleSet:
			if typedRuleSet.path != "" {
				localRuleSets = append(localRuleSets, typedRuleSet)
			}
		}
	}
	if len(remoteRuleSets) == 0 && len(localRuleSets) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	return &RuleSetUpdater{
		ctx:           ctx,
		cancel:        cancel,
		logger:        logger,
		ruleSets:      remoteRuleSets,
		localRuleSets: localRuleSets,
	}
}

func (u *RuleSetUpdater) Start() {
	u.startWatcher()
	if len(u.ruleSets) > 0 {
		go u.loopUpdate()
	}
}

func (u *RuleSetUpdater) startWatcher() {
	// Unreferenced rule sets are watched too: a live apply may add rules that
	// use them.
	watchedRuleSets := make(map[string][]*LocalRuleSet)
	for _, ruleSet := range u.localRuleSets {
		watchedRuleSets[ruleSet.path] = append(watchedRuleSets[ruleSet.path], ruleSet)
	}
	u.localRuleSets = nil
	if len(watchedRuleSets) == 0 {
		return
	}
	watcher, err := fswatch.NewWatcher(fswatch.Options{
		Path: slices.Collect(maps.Keys(watchedRuleSets)),
		Callback: func(path string) {
			for _, ruleSet := range watchedRuleSets[path] {
				ruleSet.updateOnce()
			}
		},
		Logger: u.logger,
	})
	if err != nil {
		u.logger.Error(E.Cause(err, "create rule-set file watcher"))
		return
	}
	err = watcher.Start()
	if err != nil {
		u.logger.Error(E.Cause(err, "watch rule-set files"))
		return
	}
	u.watcher = watcher
}

func (u *RuleSetUpdater) Close() error {
	u.cancel()
	return common.Close(common.PtrOrNil(u.watcher))
}

func (u *RuleSetUpdater) loopUpdate() {
	nextUpdates := make([]time.Time, len(u.ruleSets))
	for i, ruleSet := range u.ruleSets {
		nextUpdates[i] = ruleSet.lastUpdatedTime().Add(ruleSet.updateInterval)
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-u.ctx.Done():
			return
		case <-timer.C:
		}
		now := time.Now()
		var updated bool
		for i, ruleSet := range u.ruleSets {
			if now.Before(nextUpdates[i]) {
				continue
			}
			if !ruleSet.updateOnce() {
				// A manual update or a source read holds the rule set.
				nextUpdates[i] = now.Add(ruleSetUpdateRetry)
				continue
			}
			nextUpdates[i] = now.Add(ruleSet.updateInterval)
			updated = true
		}
		if updated {
			runtime.GC()
		}
		timer.Reset(waitUntilNext(nextUpdates))
	}
}

func waitUntilNext(nextUpdates []time.Time) time.Duration {
	next := nextUpdates[0]
	for _, nextUpdate := range nextUpdates[1:] {
		if nextUpdate.Before(next) {
			next = nextUpdate
		}
	}
	wait := time.Until(next)
	if wait < 0 {
		return 0
	}
	return wait
}
