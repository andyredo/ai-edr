package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/andyredo/ai-edr/server/internal/model"
)

func mk(t *testing.T, id, agent, class, name string, when time.Time) *model.Event {
	raw := fmt.Sprintf(`{"id":"%s","time":"%s","agent_id":"%s","hostname":"h","os":"linux","class":"%s","activity":"launch","severity":2,"process":{"uid":"u%s","name":"%s","cmd_line":"%s -x"}}`,
		id, when.Format(time.RFC3339Nano), agent, class, id, name, name)
	ev, err := model.Decode([]byte(raw), agent, when.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestFileSinkWriteSearchRotatePrune(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFileSink(dir, 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	var evs []*model.Event
	for i := 0; i < 5; i++ {
		evs = append(evs, mk(t, fmt.Sprintf("e%d", i), "a1", "process_activity", []string{"bash", "curl", "ls", "bash", "nc"}[i], now.Add(-time.Duration(i)*time.Minute)))
	}
	evs = append(evs, mk(t, "x", "a2", "file_activity", "vim", now))
	if err := s.Write(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	q := Query{From: now.Add(-time.Hour), To: now.Add(time.Minute), Filters: []QueryFilter{{Field: "process.name", Op: "eq", Value: "BASH"}, {Field: "agent_id", Op: "eq", Value: "a1"}}}
	if err := q.Normalize(now); err != nil {
		t.Fatal(err)
	}
	res, err := s.Search(context.Background(), q)
	if err != nil || len(res) != 2 {
		t.Fatalf("%v %d", err, len(res))
	}
	var first map[string]any
	_ = json.Unmarshal(res[0], &first)
	if first["id"] != "e0" { // newest first
		t.Fatalf("order: %v", first["id"])
	}
	q2 := Query{From: now.Add(-time.Hour), To: now.Add(time.Minute), Text: "NC -x", Filters: []QueryFilter{{Field: "severity", Op: "gte", Value: "2"}, {Field: "process.cmd_line", Op: "startswith", Value: "nc"}}}
	_ = q2.Normalize(now)
	if res, _ := s.Search(context.Background(), q2); len(res) != 1 {
		t.Fatalf("got %d", len(res))
	}
	q3 := Query{From: now.Add(-time.Hour), To: now.Add(time.Minute), Filters: []QueryFilter{{Field: "process.name", Op: "in", Values: []string{"curl", "ls"}}}}
	_ = q3.Normalize(now)
	if res, _ := s.Search(context.Background(), q3); len(res) != 2 {
		t.Fatalf("in: got %d", len(res))
	}
	// time range excludes
	q4 := Query{From: now.Add(-30 * time.Second), To: now.Add(time.Minute)}
	_ = q4.Normalize(now)
	if res, _ := s.Search(context.Background(), q4); len(res) != 2 {
		t.Fatalf("time: got %d", len(res))
	}
	// rotation: force tiny files via internal field
	s.maxBytes = 200
	for i := 0; i < 10; i++ {
		_ = s.Write(context.Background(), []*model.Event{mk(t, fmt.Sprintf("r%d", i), "a1", "process_activity", "bash", now)})
		time.Sleep(2 * time.Millisecond)
	}
	s.mu.Lock()
	n := len(s.filesLocked())
	s.mu.Unlock()
	if n > 3 {
		t.Fatalf("pruning failed: %d files", n)
	}
}

func TestQueryValidation(t *testing.T) {
	now := time.Now()
	bad := []Query{
		{Filters: []QueryFilter{{Field: "raw", Op: "eq", Value: "x"}}},
		{Filters: []QueryFilter{{Field: "class", Op: "regex", Value: "x"}}},
		{Filters: []QueryFilter{{Field: "severity", Op: "eq", Value: "high"}}},
		{Filters: []QueryFilter{{Field: "class", Op: "gte", Value: "1"}}},
		{Filters: []QueryFilter{{Field: "class", Op: "in"}}},
		{From: now.Add(-100 * 24 * time.Hour), To: now},
		{From: now, To: now.Add(-time.Hour)},
	}
	for i, q := range bad {
		if err := q.Normalize(now); err == nil {
			t.Errorf("query %d accepted", i)
		}
	}
	q := Query{Limit: 99999}
	if err := q.Normalize(now); err != nil || q.Limit != MaxQueryLimit {
		t.Fatal("limit clamp")
	}
}

func TestCHQueryBuilderIsParameterised(t *testing.T) {
	q := Query{From: time.Unix(1, 0), To: time.Unix(2, 0), Limit: 10, Text: "x'; DROP TABLE t; --", Filters: []QueryFilter{
		{Field: "process.name", Op: "eq", Value: "a' OR 1=1 --"}, {Field: "network.dst_port", Op: "in", Values: []string{"1", "2"}},
		{Field: "file.path", Op: "startswith", Value: "100%_x"}}}
	if err := q.Normalize(time.Unix(3, 0)); err != nil {
		t.Fatal(err)
	}
	sql, args := buildCHQuery("edr.events", q)
	for _, bad := range []string{"DROP", "OR 1=1", "a'"} {
		if contains(sql, bad) {
			t.Fatalf("value leaked into SQL: %s", sql)
		}
	}
	if len(args) != 2+1+1+2+1 {
		t.Fatalf("args=%d sql=%s", len(args), sql)
	}
	if args[len(args)-1] != `100\%\_x%` {
		t.Fatalf("like escape: %v", args[len(args)-1])
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestSQLiteTokensAgentsCommands(t *testing.T) {
	st, err := OpenPath(t.TempDir() + "/x.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	tok, _, _ := st.CreateToken(ctx, time.Hour, 2, "n")
	for i := 0; i < 2; i++ {
		if ok, _ := st.ConsumeToken(ctx, tok); !ok {
			t.Fatalf("use %d", i)
		}
	}
	if ok, _ := st.ConsumeToken(ctx, tok); ok {
		t.Fatal("token exceeded max uses")
	}
	exp, _, _ := st.CreateToken(ctx, -time.Hour, 1, "")
	if ok, _ := st.ConsumeToken(ctx, exp); ok {
		t.Fatal("expired token accepted")
	}
	if ok, _ := st.ConsumeToken(ctx, "nope"); ok {
		t.Fatal("unknown token accepted")
	}

	a := &Agent{ID: "ag1", Hostname: "h", OS: "linux", EnrolledAt: time.Now()}
	if err := st.CreateAgent(ctx, a); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	c := &Command{ID: "c1", AgentID: "ag1", Type: "kill_process", Args: json.RawMessage(`{"pid":5}`), IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	old := &Command{ID: "c0", AgentID: "ag1", Type: "release_host", IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
	_ = st.CreateCommand(ctx, c)
	_ = st.CreateCommand(ctx, old)
	got, err := st.ClaimCommands(ctx, "ag1", 10)
	if err != nil || len(got) != 1 || got[0].ID != "c1" {
		t.Fatalf("%v %+v", err, got)
	}
	if again, _ := st.ClaimCommands(ctx, "ag1", 10); len(again) != 0 {
		t.Fatal("command delivered twice")
	}
	if e, _ := st.GetCommand(ctx, "c0"); e.Status != "expired" {
		t.Fatalf("status=%s", e.Status)
	}
	if _, err := st.CompleteCommand(ctx, "c1", "other-agent", "success", ""); err == nil {
		t.Fatal("another agent completed my command")
	}
	done, err := st.CompleteCommand(ctx, "c1", "ag1", "success", "killed")
	if err != nil || done.Status != "success" || done.Output != "killed" || done.CompletedAt == nil {
		t.Fatalf("%v %+v", err, done)
	}
}
