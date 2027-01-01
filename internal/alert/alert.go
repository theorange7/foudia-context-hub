// Package alert sends notices about events the owner should see.
package alert

import (
	"context"
	"sync"
	"time"
)

// Kind names an alert. The full table is in the design note.
type Kind string

const (
	SigninRejected   Kind = "signin_rejected"
	BadCredential    Kind = "bad_credential"
	ClientRegistered Kind = "client_registered"
	CuratorSignin    Kind = "curator_signin"
	AgentSignin      Kind = "agent_signin"
	DenialBurst      Kind = "denial_burst"
	RateSpike        Kind = "rate_spike"
	ChainBreak       Kind = "chain_break"
	StorageFailure   Kind = "storage_failure"
	LeaseConflict    Kind = "lease_conflict"
	NameFlagged      Kind = "name_flagged"
)

// Reasons that decide how grave an alert is.
const (
	// ReasonNotStarted marks a hub that could not start.
	ReasonNotStarted = "not_started"
	// ReasonRepeated marks a storage call that is not the first to fail.
	ReasonRepeated = "repeated"
)

// Alert is one notice.
type Alert struct {
	Kind   Kind
	Time   time.Time
	Detail map[string]string
}

// Notifier delivers alerts. Notify must not block the request for long.
type Notifier interface {
	Notify(ctx context.Context, a Alert)
}

// Recorder keeps alerts in memory. Tests and development use it.
type Recorder struct {
	mu     sync.Mutex
	alerts []Alert
}

// Notify records the alert.
func (r *Recorder) Notify(_ context.Context, a Alert) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alerts = append(r.alerts, a)
}

// Alerts returns a copy of what was recorded.
func (r *Recorder) Alerts() []Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Alert(nil), r.alerts...)
}
