package box

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// takeFiles takes all files the DNS rules accept, those too that they accept
// only together or after another one, and builds once when that is all.
func TestTakeFiles(t *testing.T) {
	for name, it := range map[string]struct {
		files string
		// refuses is whether the rules refuse the files used.
		refuses func(used string) bool
		taken   string
		builds  int
	}{
		"none":          {"", func(string) bool { panic("nothing to try") }, "", 0},
		"all":           {"abc", func(string) bool { return false }, "abc", 1},
		"only together": {"ab", func(used string) bool { return used != "ab" }, "ab", 1},
		"one refused":   {"abc", func(used string) bool { return slices.Contains([]byte(used), 'b') }, "ac", 5},
		"all refused":   {"ab", func(string) bool { return true }, "", 3},
		"after another": {"abc", func(used string) bool { return used == "a" || slices.Contains([]byte(used), 'c') }, "ba", 7},
	} {
		t.Run(name, func(t *testing.T) {
			reloads := &liveRuleSetReloads{}
			for _, tag := range it.files {
				reloads.files = append(reloads.files, liveRuleSetReload{tag: string(tag)})
			}
			used := func() (tags string) {
				for _, reload := range reloads.used() {
					tags += reload.tag
				}
				return
			}
			var builds int
			var last string
			reloads.takeFiles(func() bool {
				builds++
				if it.refuses(used()) {
					return false
				}
				last = used()
				return true
			})
			require.Equal(t, it.taken, used())
			require.Equal(t, it.builds, builds)
			// What was accepted last is what is taken.
			require.Equal(t, it.taken, last)
			require.Len(t, reloads.files, len(it.files))
		})
	}
}
