package server

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/audit"
	"github.com/theorange7/foudia-context-hub/internal/identity"
	"github.com/theorange7/foudia-context-hub/internal/limit"
)

// trace is one HTTP request on its way through the hub. Each layer adds what
// it knows, and the outermost one logs the line.
type trace struct {
	id       string
	start    time.Time
	protocol string

	mu      sync.Mutex
	alias   string
	device  string
	app     string
	method  string
	outcome string
	reason  string
	known   identity.Caller // whom a refused token belonged to
	calls   int             // tool calls that logged their own line
}

type traceKey struct{}

func traceOf(ctx context.Context) *trace {
	if t, ok := ctx.Value(traceKey{}).(*trace); ok {
		return t
	}
	return &trace{}
}

func (t *trace) set(f func(*trace)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f(t)
}

// observe writes one log line for each request. A tool call writes its own,
// with more in it.
func (h *Hub) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := &trace{id: newRequestID(), start: h.opts.Now(), protocol: short(r.Header.Get("Mcp-Protocol-Version"), 20)}
		if ok, first := h.spike.Allow("all"); !ok && first {
			h.opts.Alerts.Notify(r.Context(), alert.Alert{Kind: alert.RateSpike, Time: t.start.UTC(), Detail: map[string]string{
				"alias": "all callers together", "count": perMinute(h.opts.Limits.RateSpike)}})
		}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), traceKey{}, t)))
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.calls > 0 {
			return
		}
		if t.outcome == "" {
			t.outcome = outcomeOf(sw.status)
		}
		h.opts.Logger.LogAttrs(r.Context(), slog.LevelInfo, "request",
			slog.String("request_id", t.id),
			slog.String("alias", t.alias),
			slog.String("device", t.device),
			slog.String("app", t.app),
			slog.String("endpoint", short(r.URL.Path, 100)),
			slog.String("method", t.method),
			slog.String("outcome", t.outcome),
			slog.String("reason", t.reason),
			slog.Int("status", sw.status),
			slog.Int64("latency_ms", h.opts.Now().Sub(t.start).Milliseconds()),
			slog.String("protocol", t.protocol),
		)
	})
}

func outcomeOf(status int) string {
	switch {
	case status < 400:
		return "ok"
	case status == http.StatusUnauthorized:
		return "unauthenticated"
	case status == http.StatusForbidden:
		return "forbidden"
	case status == http.StatusNotFound:
		return "not_found"
	case status == http.StatusTooManyRequests:
		return "rate_limited"
	case status < 500:
		return "invalid"
	}
	return "error"
}

// short cuts a value that a caller chose.
func short(s string, n int) string { return s[:min(len(s), n)] }

// noteMethod is SDK middleware. It names the MCP method in the log, and
// records a tool call that the SDK turned away before the tool ran.
func (h *Hub) noteMethod(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		var t *trace
		if x := req.GetExtra(); x != nil && x.TokenInfo != nil {
			t, _ = x.TokenInfo.Extra[extraTrace].(*trace)
		}
		if t == nil {
			return next(ctx, method, req)
		}
		before := 0
		t.set(func(t *trace) { t.method, before = short(method, 60), t.calls })
		res, err := next(ctx, method, req)
		call, isCall := req.(*mcp.CallToolRequest)
		after := 0
		t.set(func(t *trace) { after = t.calls })
		if !isCall || after > before {
			return res, err
		}
		caller, _ := req.GetExtra().TokenInfo.Extra[extraCaller].(identity.Caller)
		t.set(func(t *trace) { t.outcome = "invalid" })
		h.recordOnInstance(ctx, audit.Record{
			Time: t.start.UTC(), Credential: caller.CredentialID, Alias: caller.Alias, Device: caller.Device, App: caller.App, Tool: short(call.Params.Name, 60), Outcome: "invalid",
		})
		return res, err
	}
}

func (h *Hub) recordOnInstance(ctx context.Context, r audit.Record) {
	if _, err := h.instance.Append(context.WithoutCancel(ctx), r); err != nil {
		h.StorageFailed(ctx, "instance", err)
	}
}

// limitCaller refuses a credential that calls too often. It comes after the
// bearer check, so nobody can use up another's allowance.
func (h *Hub) limitCaller(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := auth.TokenInfoFromContext(r.Context())
		if info == nil {
			next.ServeHTTP(w, r)
			return
		}
		caller, _ := info.Extra[extraCaller].(identity.Caller)
		ok, first := h.perCaller.Allow(caller.CredentialID)
		if ok {
			next.ServeHTTP(w, r)
			return
		}
		h.record(r.Context(), first, audit.Record{
			Time: traceOf(r.Context()).start.UTC(), Credential: caller.CredentialID, Alias: caller.Alias, Device: caller.Device, App: caller.App,
			Event: "request_refused", Path: r.URL.Path, Outcome: "rate_limited",
		})
		if first {
			h.opts.Alerts.Notify(r.Context(), alert.Alert{Kind: alert.RateSpike, Time: h.opts.Now().UTC(), Detail: map[string]string{
				"alias": caller.Alias, "count": perMinute(h.opts.Limits.PerCredential)}})
		}
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many requests for this credential, wait a minute", http.StatusTooManyRequests)
	})
}

// record puts a refused request on the instance chain, or counts it. A flood
// of refusals must not become a flood of storage writes.
func (h *Hub) record(ctx context.Context, store bool, r audit.Record) {
	if store {
		h.recordOnInstance(ctx, r)
		return
	}
	h.uncounted.Lock()
	defer h.uncounted.Unlock()
	if h.skipped == nil {
		h.skipped = map[string]int{}
	}
	h.skipped[r.Outcome]++
}

// recordSkipped writes how many refusals were counted and not recorded.
func (h *Hub) recordSkipped(ctx context.Context) {
	h.uncounted.Lock()
	skipped := h.skipped
	h.skipped = nil
	h.uncounted.Unlock()
	for outcome, n := range skipped {
		h.recordOnInstance(ctx, audit.Record{
			Time: h.opts.Now().UTC(), Event: "requests_refused", Outcome: outcome,
			Detail: plural(n, "more request") + " refused and not recorded one by one",
		})
	}
}

// storeRefusal says whether a refusal gets its own record: so many a minute
// from one address, and so many from all of them.
func (h *Hub) storeRefusal(address string) bool {
	one, _ := h.refusals.Allow(limit.Address(address))
	if !one {
		return false
	}
	all, _ := h.allRefusals.Allow("all")
	return all
}

// noteDenial counts what a credential asked for and may not have.
func (h *Hub) noteDenial(ctx context.Context, c *call) {
	if !strings.HasPrefix(c.outcome, "denied_") {
		return
	}
	if ok, first := h.denials.Allow(c.caller.CredentialID); !ok && first {
		h.opts.Alerts.Notify(ctx, alert.Alert{Kind: alert.DenialBurst, Time: h.opts.Now().UTC(), Detail: map[string]string{
			"alias": c.caller.Alias, "count": plural(h.opts.Limits.DenialBurst, "denial") + " within " + denialWindow.String()}})
	}
}
