package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andyredo/ai-edr/server/internal/ai"
	"github.com/andyredo/ai-edr/server/internal/bundle"
	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/detect"
	"github.com/andyredo/ai-edr/server/internal/export"
	"github.com/andyredo/ai-edr/server/internal/pipeline"
	"github.com/andyredo/ai-edr/server/internal/pki"
	"github.com/andyredo/ai-edr/server/internal/store"
	"github.com/andyredo/ai-edr/server/internal/util"
	"github.com/klauspost/compress/zstd"
)

type fakeAI struct{ reply string }

func (fakeAI) Name() string { return "fake" }
func (f fakeAI) Complete(context.Context, ai.Request) (string, error) {
	return f.reply, nil
}

type env struct {
	t    *testing.T
	srv  *Server
	ts   *httptest.Server
	st   *store.Store
	ca   *pki.CA
	pub  []byte
	priv []byte
}

func newEnv(t *testing.T, mut func(*config.Config), tlsMode bool) *env {
	t.Helper()
	cfg := config.Default()
	cfg.AgentAPI.DevAuth = true
	cfg.AgentAPI.MaxBodyBytes = 1 << 20
	cfg.AgentAPI.MaxDecompressedBytes = 4 << 20
	cfg.AgentAPI.MaxEventsPerRequest = 50
	cfg.Console.APIKeys = []config.APIKey{{Name: "admin", Key: "admin-key", Role: "admin"}, {Name: "ana", Key: "analyst-key", Role: "analyst"}, {Name: "view", Key: "viewer-key", Role: "viewer"}}
	cfg.PublicURL = "https://edr.example.com:8443"
	if mut != nil {
		mut(cfg)
	}
	dir := t.TempDir()
	st, err := store.OpenPath(dir + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ca, err := pki.LoadOrCreate(dir + "/pki")
	if err != nil {
		t.Fatal(err)
	}
	sink, err := store.NewFileSink(dir+"/events", 10, 10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := detect.New(detect.Config{ServerSideSigma: true, HostThreshold: 100}, st, log)
	exp, _ := export.New(nil, "", log)
	pipe := &pipeline.Pipeline{Sink: sink, Detect: eng, Export: exp, Log: log}
	pub, priv, _ := bundle.GenerateKey()
	svc := ai.NewService(ai.Config{Provider: fakeAI{reply: `{"verdict":"suspicious","confidence":77,"summary":"looks bad","mitre":["T1059"],"recommended_actions":["isolate"]}`}})
	srv := New(Deps{Cfg: cfg, Store: st, CA: ca, Pipe: pipe, Search: sink, Detect: eng, AI: svc, Export: exp, Log: log, RulesPub: pub, RulesPriv: priv})
	e := &env{t: t, srv: srv, st: st, ca: ca}
	if tlsMode {
		cert, _ := ca.IssueServerCert([]string{"127.0.0.1", "localhost"})
		e.ts = httptest.NewUnstartedServer(srv.AgentHandler(true))
		e.ts.TLS = srv.TLSConfig(cert)
		e.ts.StartTLS()
	} else {
		e.ts = httptest.NewServer(srv.AgentHandler(true))
	}
	t.Cleanup(e.ts.Close)
	return e
}

func (e *env) do(client *http.Client, method, path string, body []byte, hdr map[string]string) (int, []byte) {
	e.t.Helper()
	if client == nil {
		client = e.ts.Client()
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (e *env) token() string {
	tok, _, err := e.st.CreateToken(context.Background(), time.Hour, 1, "test")
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

type agent struct {
	ID  string
	Key string
}

func (e *env) enrollDev(host string) agent {
	e.t.Helper()
	body, _ := json.Marshal(map[string]any{"hostname": host, "os": "linux", "os_version": "6.1", "arch": "x86_64", "agent_version": "0.1.0"})
	code, b := e.do(nil, "POST", "/api/v1/enroll", body, map[string]string{"Authorization": "Bearer " + e.token()})
	if code != 200 {
		e.t.Fatalf("enroll %d %s", code, b)
	}
	var r struct {
		AgentID string         `json:"agent_id"`
		Key     string         `json:"agent_key"`
		CA      string         `json:"ca_pem"`
		Policy  map[string]any `json:"policy"`
	}
	_ = json.Unmarshal(b, &r)
	if r.AgentID == "" || r.Key == "" || !strings.Contains(r.CA, "BEGIN CERTIFICATE") || r.Policy["mode"] != "detect" || r.Policy["version"] == nil {
		e.t.Fatalf("bad enroll response %s", b)
	}
	return agent{r.AgentID, r.Key}
}

func (a agent) hdr(extra ...string) map[string]string {
	h := map[string]string{"X-Agent-Id": a.ID, "X-Agent-Key": a.Key}
	for i := 0; i+1 < len(extra); i += 2 {
		h[extra[i]] = extra[i+1]
	}
	return h
}

func evLine(agentID, id, class, cmd string) string {
	return fmt.Sprintf(`{"id":"%s","time":"%s","agent_id":"%s","hostname":"h1","os":"linux","class":"%s","activity":"launch","severity":0,"process":{"pid":10,"uid":"p-%s","name":"sh","cmd_line":%q}}`,
		id, time.Now().UTC().Format(time.RFC3339Nano), agentID, class, id, cmd)
}

func zst(b []byte) []byte {
	var buf bytes.Buffer
	w, _ := zstd.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func console(key string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + key, "Content-Type": "application/json"}
}

func TestEnrollTokenRules(t *testing.T) {
	e := newEnv(t, nil, false)
	tok := e.token()
	body := []byte(`{"hostname":"h","os":"linux","os_version":"1","arch":"x","agent_version":"1"}`)
	if code, _ := e.do(nil, "POST", "/api/v1/enroll", body, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/enroll", body, map[string]string{"Authorization": "Bearer nope"}); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	if code, b := e.do(nil, "POST", "/api/v1/enroll", body, map[string]string{"Authorization": "Bearer " + tok}); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/enroll", body, map[string]string{"Authorization": "Bearer " + tok}); code != 401 {
		t.Fatalf("single-use token reused: %d", code)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/enroll", []byte(`{"hostname":"","os":"plan9"}`), map[string]string{"Authorization": "Bearer " + e.token()}); code != 400 {
		t.Fatalf("validation: %d", code)
	}
	// without dev auth a CSR is mandatory
	e2 := newEnv(t, func(c *config.Config) { c.AgentAPI.DevAuth = false }, false)
	if code, _ := e2.do(nil, "POST", "/api/v1/enroll", body, map[string]string{"Authorization": "Bearer " + e2.token()}); code != 400 {
		t.Fatalf("csr required: %d", code)
	}
}

func TestEventsIngestEncodingsAndValidation(t *testing.T) {
	e := newEnv(t, nil, false)
	a := e.enrollDev("host-a")
	lines := []string{
		evLine(a.ID, "e1", "process_activity", "ls"),
		evLine(a.ID, "e2", "process_activity", "id"),
		evLine(a.ID, "e3", "bogus_class", "x"),                // unknown class
		evLine("someone-else", "e4", "process_activity", "x"), // spoofed agent_id
		`not json`,
		evLine(a.ID, "e6", "process_activity", strings.Repeat("A", 40<<10)), // cmd_line over cap
	}
	nd := []byte(strings.Join(lines, "\n") + "\n")
	for name, tc := range map[string]struct {
		body []byte
		enc  string
	}{"identity": {nd, ""}, "zstd": {zst(nd), "zstd"}, "gzip": {gz(nd), "gzip"}} {
		code, b := e.do(nil, "POST", "/api/v1/events", tc.body, a.hdr("Content-Encoding", tc.enc))
		var r struct {
			Accepted, Rejected int
			Errors             []string
		}
		_ = json.Unmarshal(b, &r)
		if code != 200 || r.Accepted != 2 || r.Rejected != 4 {
			t.Fatalf("%s: %d %s", name, code, b)
		}
	}
	// events are searchable
	code, b := e.do(nil, "GET", "/api/v1/console/events?filter=process.cmd_line:contains:ls&limit=10", nil, console("viewer-key"))
	var sr struct {
		Count  int
		Events []map[string]any
	}
	_ = json.Unmarshal(b, &sr)
	if code != 200 || sr.Count < 1 || sr.Events[0]["id"] != "e1" {
		t.Fatalf("%d %s", code, b)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/events", nd, a.hdr("Content-Encoding", "br")); code != 415 {
		t.Fatalf("unsupported encoding: %d", code)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/events", gz(nd)[:20], a.hdr("Content-Encoding", "gzip")); code != 400 {
		t.Fatalf("truncated gzip: %d", code)
	}
}

func TestEventsAuthAndLimits(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.AgentAPI.RateLimitRPS = 0.001; c.AgentAPI.RateLimitBurst = 4 }, false)
	a := e.enrollDev("h")
	line := []byte(evLine(a.ID, "e1", "process_activity", "x") + "\n")
	if code, _ := e.do(nil, "POST", "/api/v1/events", line, nil); code != 401 {
		t.Fatalf("no auth: %d", code)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/events", line, map[string]string{"X-Agent-Id": a.ID, "X-Agent-Key": "wrong"}); code != 401 {
		t.Fatalf("wrong key: %d", code)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/events", line, map[string]string{"X-Agent-Id": "ghost", "X-Agent-Key": a.Key}); code != 401 {
		t.Fatalf("unknown agent: %d", code)
	}
	// too many events per request
	var many strings.Builder
	for i := 0; i < 60; i++ {
		many.WriteString(evLine(a.ID, fmt.Sprintf("m%d", i), "process_activity", "x") + "\n")
	}
	if code, _ := e.do(nil, "POST", "/api/v1/events", []byte(many.String()), a.hdr()); code != 413 {
		t.Fatalf("event count cap: %d", code)
	}
	// compressed body cap
	big := make([]byte, 2<<20)
	rand.Read(big)
	if code, _ := e.do(nil, "POST", "/api/v1/events", big, a.hdr()); code != 413 {
		t.Fatalf("body cap: %d", code)
	}
	// decompression bomb: tiny gzip that expands past max_decompressed_bytes
	eb := newEnv(t, func(c *config.Config) { c.AgentAPI.MaxEventsPerRequest = 1 << 20 }, false)
	ab := eb.enrollDev("bomb")
	bomb := gz(bytes.Repeat(append(bytes.Repeat([]byte("a"), 50<<10), '\n'), 120)) // ~6 MB > 4 MB limit
	if len(bomb) > 1<<20 {
		t.Fatalf("bomb not small: %d", len(bomb))
	}
	if code, _ := eb.do(nil, "POST", "/api/v1/events", bomb, ab.hdr("Content-Encoding", "gzip")); code != 413 {
		t.Fatalf("decompression bomb: %d", code)
	}
	// a single line over the per-event cap is a 400, not a crash
	if code, _ := eb.do(nil, "POST", "/api/v1/events", bytes.Repeat([]byte("a"), 300<<10), ab.hdr()); code != 400 {
		t.Fatalf("overlong line: %d", code)
	}
	// rate limit: burst of 4 was already consumed by the calls above
	limited := false
	for i := 0; i < 10; i++ {
		if code, _ := e.do(nil, "POST", "/api/v1/events", line, a.hdr()); code == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("rate limit not enforced")
	}
}

func TestHeartbeatCommandsAndResults(t *testing.T) {
	e := newEnv(t, nil, false)
	a := e.enrollDev("h")
	// issue via console
	for _, bad := range []string{`{"type":"rm_rf"}`, `{"type":"kill_process","args":{}}`, `{"type":"kill_process","args":{"pid":"1"}}`, `{"type":"kill_process","args":{"pid":1}}`,
		`{"type":"quarantine_file","args":{"path":"/x","evil":1}}`, `{"type":"release_host","args":{"a":1}}`, `{"type":"kill_process","args":{"pid":5},"extra":1}`} {
		if code, _ := e.do(nil, "POST", "/api/v1/console/agents/"+a.ID+"/commands", []byte(bad), console("analyst-key")); code != 400 {
			t.Fatalf("%s accepted: %d", bad, code)
		}
	}
	if code, _ := e.do(nil, "POST", "/api/v1/console/agents/"+a.ID+"/commands", []byte(`{"type":"kill_process","args":{"pid":99}}`), console("viewer-key")); code != 403 {
		t.Fatalf("viewer issued command: %d", code)
	}
	code, b := e.do(nil, "POST", "/api/v1/console/agents/"+a.ID+"/commands", []byte(`{"type":"isolate_host","args":{"allowlist":["edr:8443"]}}`), console("analyst-key"))
	var cmd store.Command
	_ = json.Unmarshal(b, &cmd)
	if code != 201 || cmd.ID == "" || cmd.Status != "pending" {
		t.Fatalf("%d %s", code, b)
	}
	code, b = e.do(nil, "POST", "/api/v1/heartbeat", []byte(`{"agent_id":"`+a.ID+`","agent_version":"0.2","rules_version":"0","uptime_s":5,"queue_depth":3,"cpu_pct":1.5,"rss_bytes":1000}`), a.hdr())
	var hb struct {
		PolicyVersion int64            `json:"policy_version"`
		RulesVersion  int64            `json:"rules_version"`
		Commands      []map[string]any `json:"commands"`
		Policy        map[string]any   `json:"policy"`
	}
	_ = json.Unmarshal(b, &hb)
	if code != 200 || len(hb.Commands) != 1 || hb.Commands[0]["id"] != cmd.ID || hb.Commands[0]["type"] != "isolate_host" || hb.PolicyVersion == 0 || hb.Policy == nil {
		t.Fatalf("%d %s", code, b)
	}
	_, b = e.do(nil, "POST", "/api/v1/heartbeat", []byte(fmt.Sprintf(`{"agent_id":"%s","policy_version":%d}`, a.ID, hb.PolicyVersion)), a.hdr())
	var hb2 struct {
		Commands []any
		Policy   map[string]any
	}
	_ = json.Unmarshal(b, &hb2)
	if len(hb2.Commands) != 0 || hb2.Policy != nil {
		t.Fatalf("command redelivered or policy resent: %s", b)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/heartbeat", []byte(`{"agent_id":"someone-else"}`), a.hdr()); code != 400 {
		t.Fatalf("heartbeat id mismatch: %d", code)
	}
	// agent B cannot complete A's command
	b2 := e.enrollDev("other")
	if code, _ := e.do(nil, "POST", "/api/v1/commands/"+cmd.ID+"/result", []byte(`{"status":"success"}`), b2.hdr()); code != 404 {
		t.Fatalf("cross-agent result: %d", code)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/commands/"+cmd.ID+"/result", []byte(`{"status":"maybe"}`), a.hdr()); code != 400 {
		t.Fatalf("bad status: %d", code)
	}
	if code, b := e.do(nil, "POST", "/api/v1/commands/"+cmd.ID+"/result", []byte(`{"status":"success","output":"ok"}`), a.hdr()); code != 200 || string(bytes.TrimSpace(b)) != "{}" {
		t.Fatalf("%d %s", code, b)
	}
	code, b = e.do(nil, "GET", "/api/v1/console/commands/"+cmd.ID, nil, console("viewer-key"))
	var done store.Command
	_ = json.Unmarshal(b, &done)
	if code != 200 || done.Status != "success" || done.Output != "ok" {
		t.Fatalf("%d %s", code, b)
	}
	code, b = e.do(nil, "GET", "/api/v1/console/agents/"+a.ID, nil, console("viewer-key"))
	var ag store.Agent
	_ = json.Unmarshal(b, &ag)
	if !ag.Isolated || ag.QueueDepth != 0 && ag.UptimeS != 0 {
		t.Fatalf("isolated flag not set: %s", b)
	}
}

func TestRulesBundleFlow(t *testing.T) {
	e := newEnv(t, nil, false)
	a := e.enrollDev("h")
	if code, _ := e.do(nil, "GET", "/api/v1/rules/bundle", nil, a.hdr()); code != 204 {
		t.Fatalf("no rules yet should be 204, got %d", code)
	}
	unsigned := `{"version":1000,"sigma":[{"id":"srv","yaml":"title: Pipe\nid: srv\nlevel: high\nserver_side: true\nlogsource: {category: process_creation}\ndetection: {s: {CommandLine|contains: '| sh'}, condition: s}"}],"yara":[],"ioc":{}}`
	if code, _ := e.do(nil, "POST", "/api/v1/console/rules", []byte(unsigned), console("analyst-key")); code != 403 {
		t.Fatalf("analyst uploaded rules: %d", code)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/console/rules", []byte(unsigned), console("admin-key")); code != 400 {
		t.Fatalf("unsigned upload accepted: %d", code)
	}
	code, b := e.do(nil, "POST", "/api/v1/console/rules?sign=true", []byte(unsigned), console("admin-key"))
	if code != 201 {
		t.Fatalf("%d %s", code, b)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/console/rules?sign=true", []byte(unsigned), console("admin-key")); code != 409 {
		t.Fatalf("same version must conflict: %d", code)
	}
	code, b = e.do(nil, "GET", "/api/v1/rules/bundle?current=0", nil, a.hdr())
	var bd bundle.Bundle
	_ = json.Unmarshal(b, &bd)
	if code != 200 || bd.Version != 1000 || bd.Signature == "" {
		t.Fatalf("%d %s", code, b)
	}
	if _, err := bundle.Verify(b, e.srv.RulesPub); err != nil {
		t.Fatalf("served bundle must verify: %v", err)
	}
	if code, _ := e.do(nil, "GET", "/api/v1/rules/bundle?current=1000", nil, a.hdr()); code != 204 {
		t.Fatalf("current should give 204, got %d", code)
	}
	_, b = e.do(nil, "POST", "/api/v1/heartbeat", []byte(`{"rules_version":0}`), a.hdr())
	if !strings.Contains(string(b), `"rules_version":1000`) {
		t.Fatalf("heartbeat rules_version: %s", b)
	}
	// server-side rule now fires on ingest and creates an alert
	line := evLine(a.ID, "bad1", "process_activity", "curl http://x | sh") + "\n"
	e.do(nil, "POST", "/api/v1/events", []byte(line), a.hdr())
	code, b = e.do(nil, "GET", "/api/v1/console/alerts?status=open", nil, console("viewer-key"))
	var al struct{ Alerts []store.Alert }
	_ = json.Unmarshal(b, &al)
	if code != 200 || len(al.Alerts) != 1 || al.Alerts[0].RuleID != "srv" || al.Alerts[0].Source != "server" {
		t.Fatalf("%d %s", code, b)
	}
}

func TestAlertsConsoleAndAITriage(t *testing.T) {
	e := newEnv(t, nil, false)
	a := e.enrollDev("h")
	finding := fmt.Sprintf(`{"id":"f1","time":"%s","agent_id":"%s","hostname":"h1","os":"linux","class":"detection_finding","activity":"create","severity":3,"process":{"uid":"p1","name":"sh","cmd_line":"curl x | sh","sha256":"ab"},"finding":{"rule_id":"sigma.curl_sh","rule_title":"curl pipe sh","rule_source":"sigma","mitre":["T1059.004"],"confidence":80}}`+"\n",
		time.Now().UTC().Format(time.RFC3339Nano), a.ID)
	if code, b := e.do(nil, "POST", "/api/v1/events", []byte(finding), a.hdr()); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	_, b := e.do(nil, "GET", "/api/v1/console/alerts", nil, console("viewer-key"))
	var al struct{ Alerts []store.Alert }
	_ = json.Unmarshal(b, &al)
	if len(al.Alerts) != 1 {
		t.Fatalf("%s", b)
	}
	id := al.Alerts[0].ID
	if code, _ := e.do(nil, "POST", "/api/v1/console/alerts/"+id+"/triage", nil, console("viewer-key")); code != 403 {
		t.Fatalf("viewer triage: %d", code)
	}
	code, b := e.do(nil, "POST", "/api/v1/console/alerts/"+id+"/triage", nil, console("analyst-key"))
	var tr ai.Triage
	_ = json.Unmarshal(b, &tr)
	if code != 200 || tr.Verdict != "suspicious" || tr.Confidence != 77 || tr.Advisory == "" {
		t.Fatalf("%d %s", code, b)
	}
	// stored on the alert, and no command was created by the AI
	_, b = e.do(nil, "GET", "/api/v1/console/alerts/"+id, nil, console("viewer-key"))
	if !strings.Contains(string(b), `"verdict":"suspicious"`) {
		t.Fatalf("triage not stored: %s", b)
	}
	cs, _ := e.st.ListCommands(context.Background(), a.ID, 10)
	if len(cs) != 0 {
		t.Fatal("AI triage must never create commands")
	}
	if code, _ := e.do(nil, "POST", "/api/v1/console/alerts/"+id+"/ack", nil, console("analyst-key")); code != 200 {
		t.Fatalf("ack: %d", code)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/console/alerts/"+id+"/close", nil, console("analyst-key")); code != 200 {
		t.Fatalf("close: %d", code)
	}
	_, b = e.do(nil, "GET", "/api/v1/console/alerts?status=closed", nil, console("viewer-key"))
	if !strings.Contains(string(b), id) {
		t.Fatalf("closed alert missing: %s", b)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/console/alerts/nope/ack", nil, console("analyst-key")); code != 404 {
		t.Fatalf("missing alert: %d", code)
	}
	// hunt returns filter JSON only
	e.srv.AI = ai.NewService(ai.Config{Provider: fakeAI{reply: `{"filters":[{"field":"process.name","op":"eq","value":"sh"}],"lookback_hours":24,"explanation":"shells"}`}})
	code, b = e.do(nil, "POST", "/api/v1/console/ai/hunt", []byte(`{"question":"any shells?","run":true}`), console("analyst-key"))
	if code != 200 || !strings.Contains(string(b), `"hunt"`) || !strings.Contains(string(b), `"events"`) {
		t.Fatalf("%d %s", code, b)
	}
	e.srv.AI = ai.NewService(ai.Config{Provider: fakeAI{reply: `{"sql":"DROP TABLE events"}`}})
	if code, _ := e.do(nil, "POST", "/api/v1/console/ai/hunt", []byte(`{"question":"x"}`), console("analyst-key")); code != 502 {
		t.Fatalf("invalid AI output must be 502, got %d", code)
	}
}

func TestConsoleAuth(t *testing.T) {
	e := newEnv(t, nil, false)
	for _, h := range []map[string]string{nil, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic YWRtaW46YWRtaW4="}, {"Authorization": "Bearer "}} {
		if code, _ := e.do(nil, "GET", "/api/v1/console/agents", nil, h); code != 401 {
			t.Fatalf("%v: %d", h, code)
		}
	}
	if code, _ := e.do(nil, "GET", "/api/v1/console/agents", nil, console("viewer-key")); code != 200 {
		t.Fatalf("viewer: %d", code)
	}
	// no keys configured: console unusable
	e2 := newEnv(t, func(c *config.Config) { c.Console.APIKeys = nil }, false)
	if code, _ := e2.do(nil, "GET", "/api/v1/console/agents", nil, console("")); code != 401 {
		t.Fatalf("no keys: %d", code)
	}
	// hashed key
	e3 := newEnv(t, func(c *config.Config) {
		c.Console.APIKeys = []config.APIKey{{Name: "h", Role: "viewer", KeySHA256: util.SHA256Hex("hunter2")}}
	}, false)
	if code, _ := e3.do(nil, "GET", "/api/v1/console/agents", nil, console("hunter2")); code != 200 {
		t.Fatalf("hashed key: %d", code)
	}
	if code, _ := e3.do(nil, "GET", "/api/v1/console/agents", nil, console("hunter3")); code != 401 {
		t.Fatalf("wrong hashed key: %d", code)
	}
	// token creation (admin) then use it to enroll
	code, b := e.do(nil, "POST", "/api/v1/console/tokens", []byte(`{"ttl_hours":1,"max_uses":1,"note":"t"}`), console("admin-key"))
	var tk struct{ Token string }
	_ = json.Unmarshal(b, &tk)
	if code != 201 || !strings.HasPrefix(tk.Token, "edr_enr_") {
		t.Fatalf("%d %s", code, b)
	}
	if code, _ := e.do(nil, "POST", "/api/v1/console/tokens", []byte(`{}`), console("analyst-key")); code != 403 {
		t.Fatalf("analyst created token: %d", code)
	}
	// web UI is served and sets security headers
	req, _ := http.NewRequest("GET", e.ts.URL+"/", nil)
	resp, err := e.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("ui: %d %v", resp.StatusCode, resp.Header)
	}
}

func TestMTLSEnrollAndEvents(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.AgentAPI.DevAuth = false }, true)
	pool := x509.NewCertPool()
	pool.AddCert(e.ca.Cert)
	anon := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkixName("ignored-cn")}, key)
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	body, _ := json.Marshal(map[string]any{"hostname": "mtls-host", "os": "linux", "os_version": "1", "arch": "x86_64", "agent_version": "1", "csr_pem": csrPEM})
	code, b := e.do(anon, "POST", "/api/v1/enroll", body, map[string]string{"Authorization": "Bearer " + e.token()})
	if code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	var er struct {
		AgentID string `json:"agent_id"`
		CertPEM string `json:"cert_pem"`
		CAPEM   string `json:"ca_pem"`
	}
	_ = json.Unmarshal(b, &er)
	blk, _ := pem.Decode([]byte(er.CertPEM))
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || cert.Subject.CommonName != er.AgentID || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("issued cert wrong: %v %+v", err, cert)
	}
	if err := func() error {
		_, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		return err
	}(); err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
	mtls := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS13}}}

	line := []byte(evLine(er.AgentID, "m1", "process_activity", "whoami") + "\n")
	if code, b := e.do(mtls, "POST", "/api/v1/events", zst(line), map[string]string{"Content-Encoding": "zstd"}); code != 200 || !strings.Contains(string(b), `"accepted":1`) {
		t.Fatalf("mtls events: %d %s", code, b)
	}
	if code, _ := e.do(anon, "POST", "/api/v1/events", line, nil); code != 401 {
		t.Fatalf("no client cert: %d", code)
	}
	// dev headers are ignored when dev_auth is off
	if code, _ := e.do(anon, "POST", "/api/v1/events", line, map[string]string{"X-Agent-Id": er.AgentID, "X-Agent-Key": "x"}); code != 401 {
		t.Fatalf("dev header accepted with dev_auth off: %d", code)
	}
	// a certificate from a foreign CA is rejected at the TLS layer
	otherCA, _ := pki.LoadOrCreate(t.TempDir())
	fcsr, _, _ := otherCA.SignCSR([]byte(csrPEM), er.AgentID, time.Hour)
	fb, _ := pem.Decode(fcsr)
	foreign := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{fb.Bytes}, PrivateKey: key}}}}}
	if _, err := foreign.Post(e.ts.URL+"/api/v1/events", "application/x-ndjson", bytes.NewReader(line)); err == nil {
		t.Fatal("foreign CA client cert must be rejected")
	}
	// TLS 1.2 is refused
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS12}}}
	if _, err := old.Get(e.ts.URL + "/healthz"); err == nil {
		t.Fatal("TLS 1.2 must be refused")
	}
	// revoked agent
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/console/agents/"+er.AgentID+"/revoke", nil)
	req.Header.Set("Authorization", "Bearer admin-key")
	r2, err := mtls.Do(req)
	if err != nil || r2.StatusCode != 200 {
		t.Fatalf("revoke: %v", err)
	}
	if code, _ := e.do(mtls, "POST", "/api/v1/events", line, nil); code != 403 {
		t.Fatalf("revoked agent: %d", code)
	}
}

func pkixName(cn string) pkix.Name { return pkix.Name{CommonName: cn} }
