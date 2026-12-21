// Package detect runs server-side detections and correlation.
package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andyredo/ai-edr/server/internal/bundle"
	"github.com/andyredo/ai-edr/server/internal/model"
	"github.com/andyredo/ai-edr/server/internal/sigma"
	"github.com/andyredo/ai-edr/server/internal/store"
	"github.com/andyredo/ai-edr/server/internal/util"
)

type Config struct {
	ServerSideSigma bool
	HostThreshold   int
	HostWindow      time.Duration
	HashHosts       int
	HashWindow      time.Duration
	DedupeWindow    time.Duration
}

// Result is a created alert plus, for server-originated detections, the
// synthetic detection_finding event that should be stored and exported.
type Result struct {
	Alert   *store.Alert
	Finding *model.Event
}

const (
	maxTrackedHosts  = 100000
	maxTrackedHashes = 200000
	maxDedupe        = 200000
)

type Engine struct {
	cfg Config
	st  *store.Store
	log *slog.Logger
	now func() time.Time

	rules atomic.Pointer[[]*sigma.Rule]

	mu        sync.Mutex
	hostHits  map[string][]time.Time
	hostFired map[string]time.Time
	hashHosts map[string]map[string]time.Time
	hashFired map[string]time.Time
	dedupe    map[string]time.Time
}

func New(cfg Config, st *store.Store, log *slog.Logger) *Engine {
	if cfg.HostThreshold <= 0 {
		cfg.HostThreshold = 5
	}
	if cfg.HostWindow <= 0 {
		cfg.HostWindow = 10 * time.Minute
	}
	if cfg.HashHosts <= 0 {
		cfg.HashHosts = 3
	}
	if cfg.HashWindow <= 0 {
		cfg.HashWindow = 24 * time.Hour
	}
	if cfg.DedupeWindow <= 0 {
		cfg.DedupeWindow = time.Minute
	}
	e := &Engine{cfg: cfg, st: st, log: log, now: time.Now,
		hostHits: map[string][]time.Time{}, hostFired: map[string]time.Time{},
		hashHosts: map[string]map[string]time.Time{}, hashFired: map[string]time.Time{}, dedupe: map[string]time.Time{}}
	empty := []*sigma.Rule{}
	e.rules.Store(&empty)
	return e
}

// LoadBundle compiles the rules flagged `server_side: true`.
func (e *Engine) LoadBundle(b *bundle.Bundle) int {
	var out []*sigma.Rule
	for _, r := range b.Sigma {
		rule, err := sigma.Parse([]byte(r.YAML))
		if err != nil {
			e.log.Warn("skipping invalid sigma rule", "id", r.ID, "err", err)
			continue
		}
		if rule.ServerSide {
			out = append(out, rule)
		}
	}
	e.rules.Store(&out)
	return len(out)
}

// RuleCount returns the number of active server-side rules.
func (e *Engine) RuleCount() int { return len(*e.rules.Load()) }

// Process inspects one event and returns any alerts it produced.
func (e *Engine) Process(ctx context.Context, ev *model.Event) []Result {
	var results []Result
	switch {
	case ev.Class == "detection_finding" && ev.Finding != nil:
		if r, ok := e.fromAgentFinding(ctx, ev); ok {
			results = append(results, r)
		}
	case e.cfg.ServerSideSigma:
		rules := *e.rules.Load()
		if len(rules) == 0 {
			break
		}
		var m map[string]any
		for _, r := range rules {
			if !r.AppliesTo(ev.Class, ev.Activity, ev.OS) {
				continue
			}
			if m == nil {
				if m = ev.Map(); m == nil {
					break
				}
			}
			if r.Matches(m) {
				if res, ok := e.fromSigma(ctx, ev, r); ok {
					results = append(results, res)
				}
			}
		}
	}
	// correlation on every created alert
	for _, r := range append([]Result(nil), results...) {
		results = append(results, e.correlate(ctx, ev, r.Alert)...)
	}
	return results
}

func (e *Engine) isDup(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if t, ok := e.dedupe[key]; ok && now.Sub(t) < e.cfg.DedupeWindow {
		return true
	}
	if len(e.dedupe) >= maxDedupe {
		for k, t := range e.dedupe {
			if now.Sub(t) >= e.cfg.DedupeWindow {
				delete(e.dedupe, k)
			}
		}
		if len(e.dedupe) >= maxDedupe {
			e.dedupe = map[string]time.Time{}
		}
	}
	e.dedupe[key] = now
	return false
}

func (e *Engine) fromAgentFinding(ctx context.Context, ev *model.Event) (Result, bool) {
	f := ev.Finding
	if e.isDup(ev.AgentID + "|" + f.RuleID + "|" + ev.ProcessUID() + "|" + ev.SHA256()) {
		return Result{}, false
	}
	title := f.RuleTitle
	if title == "" {
		title = f.RuleID
	}
	ids := append([]string{ev.ID}, f.RelatedEventIDs...)
	a := &store.Alert{AgentID: ev.AgentID, Hostname: ev.Hostname, RuleID: f.RuleID, Title: title, Severity: ev.Severity,
		Source: "agent", Mitre: f.Mitre, EventIDs: ids, EventJSON: json.RawMessage(ev.Raw),
		ProcessUID: ev.ProcessUID(), SHA256: ev.SHA256(), Summary: fmt.Sprintf("agent %s detection (%s)", f.RuleSource, ev.OS)}
	if err := e.st.InsertAlert(ctx, a); err != nil {
		e.log.Error("insert alert", "err", err)
		return Result{}, false
	}
	return Result{Alert: a}, true
}

func (e *Engine) fromSigma(ctx context.Context, ev *model.Event, r *sigma.Rule) (Result, bool) {
	if e.isDup(ev.AgentID + "|" + r.ID + "|" + ev.ProcessUID() + "|" + ev.SHA256()) {
		return Result{}, false
	}
	a := &store.Alert{AgentID: ev.AgentID, Hostname: ev.Hostname, RuleID: r.ID, Title: r.Title, Severity: r.Severity,
		Source: "server", Mitre: r.Mitre, EventIDs: []string{ev.ID}, EventJSON: json.RawMessage(ev.Raw),
		ProcessUID: ev.ProcessUID(), SHA256: ev.SHA256(), Summary: "server-side sigma match"}
	if err := e.st.InsertAlert(ctx, a); err != nil {
		e.log.Error("insert alert", "err", err)
		return Result{}, false
	}
	return Result{Alert: a, Finding: e.syntheticFinding(ev, a, "sigma", 70)}, true
}

func (e *Engine) syntheticFinding(trigger *model.Event, a *store.Alert, source string, conf int) *model.Event {
	now := e.now().UTC()
	f := &model.Event{
		ID: util.NewUUIDv7(), Time: now.Format(time.RFC3339Nano), AgentID: trigger.AgentID, Hostname: trigger.Hostname,
		OS: trigger.OS, Class: "detection_finding", Activity: "create", Severity: a.Severity,
		Process: trigger.Process, Actor: trigger.Actor,
		Finding:    &model.Finding{RuleID: a.RuleID, RuleTitle: a.Title, RuleSource: source, Mitre: a.Mitre, Confidence: conf, RelatedEventIDs: a.EventIDs},
		ParsedTime: now,
	}
	f.Raw, _ = json.Marshal(f)
	return f
}

// correlate implements the two correlation rules.
func (e *Engine) correlate(ctx context.Context, ev *model.Event, a *store.Alert) []Result {
	var out []Result
	now := e.now()
	e.mu.Lock()
	// (a) N detections on one host within T.
	hits := e.hostHits[ev.AgentID]
	cut := now.Add(-e.cfg.HostWindow)
	kept := hits[:0]
	for _, t := range hits {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	if len(kept) > e.cfg.HostThreshold*4 {
		kept = kept[len(kept)-e.cfg.HostThreshold*4:]
	}
	if _, ok := e.hostHits[ev.AgentID]; !ok && len(e.hostHits) >= maxTrackedHosts {
		e.pruneHostsLocked(now)
	}
	e.hostHits[ev.AgentID] = kept
	fireHost := false
	if len(kept) >= e.cfg.HostThreshold {
		if last, ok := e.hostFired[ev.AgentID]; !ok || now.Sub(last) >= e.cfg.HostWindow {
			e.hostFired[ev.AgentID] = now
			fireHost = true
		}
	}
	// (b) same sha256 flagged on >= K hosts.
	fireHash, hash, nHosts := false, a.SHA256, 0
	if hash != "" {
		hosts := e.hashHosts[hash]
		if hosts == nil {
			if len(e.hashHosts) >= maxTrackedHashes {
				e.pruneHashesLocked(now)
			}
			hosts = map[string]time.Time{}
			if len(e.hashHosts) < maxTrackedHashes {
				e.hashHosts[hash] = hosts
			}
		}
		hosts[ev.AgentID] = now
		for h, t := range hosts {
			if now.Sub(t) > e.cfg.HashWindow {
				delete(hosts, h)
			}
		}
		nHosts = len(hosts)
		if nHosts >= e.cfg.HashHosts {
			if last, ok := e.hashFired[hash]; !ok || now.Sub(last) >= e.cfg.HashWindow {
				e.hashFired[hash] = now
				fireHash = true
			}
		}
	}
	nHits := len(kept)
	e.mu.Unlock()

	if fireHost {
		ca := &store.Alert{AgentID: ev.AgentID, Hostname: ev.Hostname, RuleID: "corr.host.multi_detection", Severity: 3, Source: "correlation",
			Title:    fmt.Sprintf("%d detections on %s within %s", nHits, ev.Hostname, e.cfg.HostWindow),
			Summary:  "multiple detections on one host in a short window",
			EventIDs: []string{ev.ID}, ProcessUID: ev.ProcessUID(), EventJSON: json.RawMessage(ev.Raw)}
		if err := e.st.InsertAlert(ctx, ca); err == nil {
			out = append(out, Result{Alert: ca, Finding: e.syntheticFinding(ev, ca, "correlation", 80)})
		}
	}
	if fireHash {
		ca := &store.Alert{AgentID: ev.AgentID, Hostname: ev.Hostname, RuleID: "corr.sha256.multi_host", Severity: 3, Source: "correlation", SHA256: hash,
			Title:    fmt.Sprintf("sha256 %s flagged on %d hosts", util.Trunc(hash, 16), nHosts),
			Summary:  "same file hash detected on multiple hosts",
			EventIDs: []string{ev.ID}, EventJSON: json.RawMessage(ev.Raw)}
		if err := e.st.InsertAlert(ctx, ca); err == nil {
			out = append(out, Result{Alert: ca, Finding: e.syntheticFinding(ev, ca, "correlation", 85)})
		}
	}
	return out
}

func (e *Engine) pruneHostsLocked(now time.Time) {
	cut := now.Add(-e.cfg.HostWindow)
	for k, v := range e.hostHits {
		if len(v) == 0 || !v[len(v)-1].After(cut) {
			delete(e.hostHits, k)
			delete(e.hostFired, k)
		}
	}
}

func (e *Engine) pruneHashesLocked(now time.Time) {
	for h, hosts := range e.hashHosts {
		live := false
		for _, t := range hosts {
			if now.Sub(t) <= e.cfg.HashWindow {
				live = true
				break
			}
		}
		if !live {
			delete(e.hashHosts, h)
			delete(e.hashFired, h)
		}
	}
}
