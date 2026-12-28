package box

import "time"

// SetLiveRetireTiming shortens the retire grace period and poll interval for
// tests and returns a function that restores them.
func SetLiveRetireTiming(delay, poll time.Duration) func() {
	oldDelay, oldPoll := liveRetireDelay, liveRetirePoll
	liveRetireDelay, liveRetirePoll = delay, poll
	return func() {
		liveRetireDelay, liveRetirePoll = oldDelay, oldPoll
	}
}

// LiveRetiring returns the number of retirements still waiting to close.
func (s *Box) LiveRetiring() int64 {
	return s.liveRetiring.Load()
}

// SetLiveInboundsStartedHook sets a function that a live apply runs while
// its new inbounds listen and its rules are not committed yet, and returns
// a function that removes it.
func SetLiveInboundsStartedHook(hook func()) func() {
	liveInboundsStartedHook = hook
	return func() {
		liveInboundsStartedHook = nil
	}
}

// SetLiveRulesCommittedHook sets a function that a live apply runs once its
// rules are in use and before the callbacks of the rule sets run, and returns
// a function that removes it.
func SetLiveRulesCommittedHook(hook func()) func() {
	liveRulesCommittedHook = hook
	return func() {
		liveRulesCommittedHook = nil
	}
}

// SetLiveWIFIMonitor sets whether the core can watch the Wi-Fi state here,
// and returns a function that restores it.
func SetLiveWIFIMonitor(value bool) func() {
	previous := liveWIFIMonitor
	liveWIFIMonitor = value
	return func() {
		liveWIFIMonitor = previous
	}
}
