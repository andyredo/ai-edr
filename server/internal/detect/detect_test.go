package detect

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/andyredo/ai-edr/server/internal/bundle"
	"github.com/andyredo/ai-edr/server/internal/model"
	"github.com/andyredo/ai-edr/server/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newEngine(t *testing.T, cfg Config) (*Engine, *store.Store, *time.Time) {
	t.Helper()
	st, err := store.OpenPath(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := New(cfg, st, quiet)
	clock := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	e.now = func() time.Time { return clock }
	return e, st, &clock
}

func procEvent(t *testing.T, agent, id, cmd, sha string) *model.Event {
	raw := fmt.Sprintf(`{"id":"%s","time":"2025-01-01T12:00:00Z","agent_id":"%s","hostname":"%s","os":"linux","class":"process_activity","activity":"launch","severity":0,"process":{"uid":"u-%s","name":"bash","cmd_line":%q,"sha256":%q}}`,
		id, agent, "host-"+agent, id, cmd, sha)
	ev, err := model.Decode([]byte(raw), agent, time.Date(2025, 1, 1, 12, 0, 1, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func findingEvent(t *testing.T, agent, id, rule, sha string) *model.Event {
	raw := fmt.Sprintf(`{"id":"%s","time":"2025-01-01T12:00:00Z","agent_id":"%s","hostname":"host-%s","os":"linux","class":"detection_finding","activity":"create","severity":3,"process":{"uid":"u-%s","sha256":%q},"finding":{"rule_id":%q,"rule_title":"T %s","rule_source":"yara","mitre":["T1059"],"confidence":90}}`,
		id, agent, agent, agent, sha, rule, rule)
	ev, err := model.Decode([]byte(raw), agent, time.Date(2025, 1, 1, 12, 0, 1, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

const serverRule = `
title: Pipe to shell
id: srv.pipe_sh
level: high
tags: [attack.t1059.004]
server_side: true
logsource: {category: process_creation, product: linux}
detection:
  sel: {CommandLine|contains: ['| sh', '| bash']}
  condition: sel`

const agentRule = `
title: Same rule but agent only
id: agent.only
level: high
logsource: {category: process_creation}
detection:
  sel: {CommandLine|contains: 'curl'}
  condition: sel`

func TestAgentFindingBecomesAlertAndDedupes(t *testing.T) {
	e, st, _ := newEngine(t, Config{HostThreshold: 100})
	ctx := context.Background()
	res := e.Process(ctx, findingEvent(t, "a1", "f1", "yara.x", "aa"))
	if len(res) != 1 || res[0].Finding != nil || res[0].Alert.Source != "agent" || res[0].Alert.Severity != 3 || res[0].Alert.SHA256 != "aa" {
		t.Fatalf("%+v", res)
	}
	// identical finding within the dedupe window is dropped
	if res := e.Process(ctx, findingEvent(t, "a1", "f2", "yara.x", "aa")); len(res) != 0 {
		t.Fatal("expected dedupe")
	}
	alerts, _ := st.ListAlerts(ctx, store.AlertFilter{})
	if len(alerts) != 1 || alerts[0].EventIDs[0] != "f1" || alerts[0].Mitre[0] != "T1059" {
		t.Fatalf("%+v", alerts)
	}
}

func TestServerSideSigmaOnlyFlaggedRules(t *testing.T) {
	e, st, _ := newEngine(t, Config{ServerSideSigma: true, HostThreshold: 100})
	n := e.LoadBundle(&bundle.Bundle{Sigma: []bundle.SigmaRule{{ID: "srv.pipe_sh", YAML: serverRule}, {ID: "agent.only", YAML: agentRule}, {ID: "broken", YAML: "title: x"}}})
	if n != 1 {
		t.Fatalf("expected only the server_side rule, got %d", n)
	}
	ctx := context.Background()
	if res := e.Process(ctx, procEvent(t, "a1", "e0", "ls", "")); len(res) != 0 {
		t.Fatal("benign matched")
	}
	res := e.Process(ctx, procEvent(t, "a1", "e1", "curl http://x | sh", "cc"))
	if len(res) != 1 || res[0].Alert.RuleID != "srv.pipe_sh" || res[0].Alert.Source != "server" || res[0].Finding == nil ||
		res[0].Finding.Class != "detection_finding" || res[0].Finding.Finding.RuleSource != "sigma" || res[0].Alert.Mitre[0] != "T1059.004" {
		t.Fatalf("%+v", res)
	}
	if len(res[0].Finding.Raw) == 0 {
		t.Fatal("synthetic finding needs Raw for sinks")
	}
	// does not apply to another OS
	other := procEvent(t, "a2", "e2", "x | sh", "")
	other.OS = "windows"
	if len(e.Process(ctx, other)) != 0 {
		t.Fatal("logsource product ignored")
	}
	_ = st
}

func TestCorrelationHostThreshold(t *testing.T) {
	e, st, clock := newEngine(t, Config{HostThreshold: 3, HostWindow: 10 * time.Minute, DedupeWindow: time.Second, HashHosts: 99})
	ctx := context.Background()
	var corr []Result
	for i := 0; i < 3; i++ {
		for _, r := range e.Process(ctx, findingEvent(t, "a1", fmt.Sprintf("f%d", i), fmt.Sprintf("rule%d", i), "")) {
			if r.Alert.Source == "correlation" {
				corr = append(corr, r)
			}
		}
		*clock = clock.Add(time.Minute)
	}
	if len(corr) != 1 || corr[0].Alert.RuleID != "corr.host.multi_detection" || corr[0].Alert.Severity != 3 || corr[0].Finding == nil {
		t.Fatalf("%+v", corr)
	}
	// a fourth detection in the same window must not raise a second incident
	for _, r := range e.Process(ctx, findingEvent(t, "a1", "f9", "rule9", "")) {
		if r.Alert.Source == "correlation" {
			t.Fatal("duplicate incident")
		}
	}
	// detections outside the window do not count; other host unaffected
	*clock = clock.Add(time.Hour)
	for i := 0; i < 2; i++ {
		for _, r := range e.Process(ctx, findingEvent(t, "a2", fmt.Sprintf("g%d", i), fmt.Sprintf("r%d", i), "")) {
			if r.Alert.Source == "correlation" {
				t.Fatal("below threshold")
			}
		}
	}
	all, _ := st.ListAlerts(ctx, store.AlertFilter{MinSeverity: 3})
	if len(all) == 0 {
		t.Fatal("alerts missing")
	}
}

func TestCorrelationSameHashOnManyHosts(t *testing.T) {
	e, _, clock := newEngine(t, Config{HostThreshold: 100, HashHosts: 3, HashWindow: time.Hour})
	ctx := context.Background()
	var fired []Result
	for i, a := range []string{"a1", "a2", "a3", "a4"} {
		for _, r := range e.Process(ctx, findingEvent(t, a, fmt.Sprintf("f%d", i), "yara.ransom", "deadbeef")) {
			if r.Alert.Source == "correlation" {
				fired = append(fired, r)
			}
		}
		*clock = clock.Add(time.Minute)
	}
	if len(fired) != 1 || fired[0].Alert.RuleID != "corr.sha256.multi_host" || fired[0].Alert.SHA256 != "deadbeef" {
		t.Fatalf("%+v", fired)
	}
	// same host repeated does not count as multiple hosts
	e2, _, _ := newEngine(t, Config{HostThreshold: 100, HashHosts: 2, DedupeWindow: time.Nanosecond})
	for i := 0; i < 3; i++ {
		for _, r := range e2.Process(ctx, findingEvent(t, "a1", fmt.Sprintf("x%d", i), fmt.Sprintf("r%d", i), "cafe")) {
			if r.Alert.Source == "correlation" {
				t.Fatal("one host must not trigger the multi-host rule")
			}
		}
	}
}
