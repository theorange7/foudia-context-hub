package alert

import (
	"strings"
	"time"
	"unicode"
)

// AllKinds is every alert the hub can send.
var AllKinds = []Kind{
	SigninRejected, BadCredential, ClientRegistered, CuratorSignin, AgentSignin,
	DenialBurst, RateSpike, ChainBreak, StorageFailure, LeaseConflict, NameFlagged,
}

// wording is what a message says, and which details it may carry. Whatever
// is not listed stays in the log. An alert crosses a third party's servers,
// so an enrolled agent's device, model, client and address stay out.
var wording = map[Kind]struct {
	title  string
	fields []string
}{
	SigninRejected:   {"A sign-in was rejected", []string{"detail", "address"}},
	BadCredential:    {"A request had no valid credential", []string{"reason", "alias", "endpoint", "address"}},
	ClientRegistered: {"A new client was registered. It has no access until you sign in and pick a credential", []string{"client", "detail"}},
	CuratorSignin:    {"The curator signed in", []string{"alias"}},
	AgentSignin:      {"An app signed in as an agent", []string{"alias"}},
	DenialBurst:      {"An agent keeps asking for things it has no access to", []string{"alias", "count"}},
	RateSpike:        {"Requests are over the limit", []string{"alias", "count"}},
	ChainBreak:       {"An audit chain is broken. Run hubctl verify-log", []string{"container", "detail"}},
	StorageFailure:   {"A storage call failed", []string{"container", "detail"}},
	LeaseConflict:    {"Two hubs may be running, or the last one stopped without a clean exit", []string{"detail"}},
	NameFlagged:      {"A write names a vendor or model", []string{"alias", "space", "path", "word"}},
}

// Severity says how soon the owner should look.
type Severity string

const (
	// Info can wait. The hub refused it, or it is worth knowing.
	Info Severity = "info"
	// Critical needs a look now: data, access or the hub itself is at risk.
	Critical Severity = "critical"
)

// severity rates an alert. A curator sign-in is critical although it is
// mostly the owner's own, because a stranger's would open every space.
func severity(a Alert) Severity {
	switch a.Kind {
	case ChainBreak, LeaseConflict, CuratorSignin:
		return Critical
	case StorageFailure:
		// One failed call is often a brief fault.
		if r := a.Detail["reason"]; r == ReasonNotStarted || r == ReasonRepeated {
			return Critical
		}
	case BadCredential:
		// A used token that comes back may be a stolen one. The others were
		// refused.
		if a.Detail["reason"] == "refresh_reused" {
			return Critical
		}
	}
	return Info
}

// NewMessage writes an alert for a channel.
func NewMessage(instance string, a Alert) Message {
	return Message{Kind: a.Kind, Severity: severity(a), Text: Text(instance, a)}
}

// clean keeps a value on one line. Some values come from strangers.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return strings.TrimSpace(s)
}

// Text writes an alert as a plain message.
func Text(instance string, a Alert) string {
	w := wording[a.Kind]
	if w.title == "" {
		w.title = string(a.Kind)
	}
	var b strings.Builder
	b.WriteString(w.title + "\n")
	for _, f := range w.fields {
		if v := clean(a.Detail[f]); v != "" {
			b.WriteString(f + ": " + v + "\n")
		}
	}
	b.WriteString("alert: " + string(a.Kind) + "\ninstance: " + instance + "\ntime: " + a.Time.UTC().Format(time.RFC3339))
	return b.String()
}
