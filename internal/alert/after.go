package alert

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	// quietFor is how long repeats of a critical alert are held back. They
	// then go out as one count.
	quietFor = 10 * time.Minute
	// infoWindow is the same for an info alert. Its events are also counted
	// over this time.
	infoWindow = time.Hour
	// MaxInfoAfter is the most events an info alert can wait for.
	MaxInfoAfter = 1000
)

// infoAfter is how many events within infoWindow send an info alert. 0 keeps
// the alert in the log. Critical alerts never wait.
var infoAfter = map[Kind]int{
	AgentSignin: 1,
	// The hub counts these two before it raises them.
	DenialBurst: 1, RateSpike: 1,
	SigninRejected: 5,
	BadCredential:  20,
	// These ask nothing of the owner. A client has no access until it signs
	// in, and storage that keeps failing is critical.
	ClientRegistered: 0, StorageFailure: 0, NameFlagged: 0,
}

// CheckInfoAfter reports whether the owner's own numbers can be used.
func CheckInfoAfter(own map[Kind]int) error {
	for _, k := range slices.Sorted(maps.Keys(own)) {
		if _, ok := infoAfter[k]; !ok {
			var names []string
			for _, n := range slices.Sorted(maps.Keys(infoAfter)) {
				names = append(names, string(n))
			}
			return fmt.Errorf("%q is not an info alert. They are %s", k, strings.Join(names, ", "))
		}
		if own[k] < 0 || own[k] > MaxInfoAfter {
			return fmt.Errorf("%s must be from 0 to %d", k, MaxInfoAfter)
		}
	}
	return nil
}

// rule is when an alert goes out.
type rule struct {
	need   int           // events within window. 0 is never
	window time.Duration // also how long repeats are held back after it
	always bool          // repeats are not held back
}

func (q *Queue) rule(a Alert) rule {
	if severity(a) == Critical {
		return rule{need: 1, window: quietFor, always: a.Kind == CuratorSignin}
	}
	need, ok := q.opts.InfoAfter[a.Kind]
	if !ok {
		need = infoAfter[a.Kind]
	}
	// One sign-in that is not the owner's is the one to hear about.
	return rule{need: need, window: infoWindow, always: a.Kind == AgentSignin && need == 1}
}
