//go:build race

package box_test

// raceEnabled: tests of libraries that race on their own skip parts under
// the race detector.
const raceEnabled = true
