package export

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/model"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func mkEvent(id string, class string, sev int) *model.Event {
	raw := `{"id":"` + id + `","time":"2025-03-01T10:00:00.123456789Z","agent_id":"a1","hostname":"host-1","os":"linux","class":"` + class +
		`","activity":"launch","severity":` + string(rune('0'+sev)) + `,"process":{"pid":7,"name":"bash","cmd_line":"bash -c \"curl x|sh\"","user":"root","sha256":"ab"}}`
	if class == "detection_finding" {
		raw = strings.Replace(raw, `"process"`, `"finding":{"rule_id":"R1","rule_title":"Bad | thing","mitre":["T1059"],"confidence":80},"process"`, 1)
	}
	ev, err := model.Decode([]byte(raw), "a1", time.Date(2025, 3, 1, 10, 0, 1, 0, time.UTC))
	if err != nil {
		panic(err)
	}
	return ev
}

type fakeSender struct {
	mu      sync.Mutex
	batches [][]*model.Event
	fail    int // fail this many calls first
	err     error
	calls   int
}

func (f *fakeSender) Send(_ context.Context, b []*model.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.fail > 0 {
		f.fail--
		return f.err
	}
	f.batches = append(f.batches, b)
	return nil
}
func (f *fakeSender) Close() error { return nil }
func (f *fakeSender) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, b := range f.batches {
		n += len(b)
	}
	return n
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timeout")
}

func TestRunnerBatchingAndFilter(t *testing.T) {
	fs := &fakeSender{}
	r, err := NewRunner(Options{Name: "t", BatchSize: 3, FlushInterval: 50 * time.Millisecond, Classes: []string{"process_activity"}, MinSeverity: 1}, fs, quiet)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		r.Enqueue(mkEvent("e"+string(rune('a'+i)), "process_activity", 2))
	}
	r.Enqueue(mkEvent("lowsev", "process_activity", 0))  // filtered: severity
	r.Enqueue(mkEvent("otherclass", "file_activity", 3)) // filtered: class
	waitFor(t, func() bool { return fs.total() == 7 })
	r.Close(time.Second)
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, b := range fs.batches {
		if len(b) > 3 {
			t.Fatalf("batch of %d exceeds batch size", len(b))
		}
	}
	if len(fs.batches) < 3 {
		t.Fatalf("expected >=3 batches, got %d", len(fs.batches))
	}
}

func TestRunnerRetryThenSuccess(t *testing.T) {
	fs := &fakeSender{fail: 2, err: errors.New("boom")}
	r, _ := NewRunner(Options{Name: "t", BatchSize: 1, RetryBase: time.Millisecond, RetryMax: 5 * time.Millisecond, MaxRetries: 5}, fs, quiet)
	r.Enqueue(mkEvent("e1", "process_activity", 1))
	waitFor(t, func() bool { return fs.total() == 1 })
	if st := r.Stats(); st.Retries != 2 || st.DeadLettered != 0 {
		t.Fatalf("%+v", st)
	}
	r.Close(time.Second)
}

func TestRunnerDeadLetterOnExhaustionAndPermanent(t *testing.T) {
	dir := t.TempDir()
	fs := &fakeSender{fail: 100, err: errors.New("down")}
	r, _ := NewRunner(Options{Name: "dl", BatchSize: 1, RetryBase: time.Millisecond, RetryMax: 2 * time.Millisecond, MaxRetries: 2, DeadLetterDir: dir}, fs, quiet)
	r.Enqueue(mkEvent("e1", "process_activity", 1))
	waitFor(t, func() bool { return r.Stats().DeadLettered == 1 })
	if fs.calls != 3 {
		t.Fatalf("calls=%d want 3 (1+2 retries)", fs.calls)
	}
	r.Close(time.Second)
	data, _ := os.ReadFile(filepath.Join(dir, "dl.dlq.ndjson"))
	if !strings.Contains(string(data), `"id":"e1"`) {
		t.Fatalf("dead letter file: %q", data)
	}

	fs2 := &fakeSender{fail: 100, err: &PermanentError{errors.New("400")}}
	r2, _ := NewRunner(Options{Name: "perm", BatchSize: 1, RetryBase: time.Millisecond, DeadLetterDir: dir}, fs2, quiet)
	r2.Enqueue(mkEvent("e2", "process_activity", 1))
	waitFor(t, func() bool { return r2.Stats().DeadLettered == 1 })
	if fs2.calls != 1 {
		t.Fatalf("permanent errors must not retry, calls=%d", fs2.calls)
	}
	r2.Close(time.Second)
}

func TestRunnerQueueOverflowGoesToDeadLetter(t *testing.T) {
	dir := t.TempDir()
	block := make(chan struct{})
	bs := &blockingSender{block: block}
	r, _ := NewRunner(Options{Name: "of", QueueSize: 2, BatchSize: 1, DeadLetterDir: dir}, bs, quiet)
	for i := 0; i < 20; i++ {
		r.Enqueue(mkEvent("e"+string(rune('a'+i)), "process_activity", 1))
	}
	if r.Stats().Dropped == 0 {
		t.Fatal("expected overflow to be counted")
	}
	close(block)
	r.Close(time.Second)
	data, _ := os.ReadFile(filepath.Join(dir, "of.dlq.ndjson"))
	if len(data) == 0 {
		t.Fatal("overflow events should be in dead-letter file")
	}
}

type blockingSender struct{ block chan struct{} }

func (b *blockingSender) Send(ctx context.Context, _ []*model.Event) error {
	select {
	case <-b.block:
	case <-ctx.Done():
	}
	return nil
}
func (b *blockingSender) Close() error { return nil }

func TestSplunkHEC(t *testing.T) {
	var got struct {
		auth string
		body []string
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "busy", 503)
			return
		}
		got.auth = r.Header.Get("Authorization")
		sc := bufio.NewScanner(r.Body)
		for sc.Scan() {
			got.body = append(got.body, sc.Text())
		}
	}))
	defer srv.Close()
	s, err := buildSender(config.Exporter{Name: "s", Type: "splunk_hec", URL: srv.URL, Token: "tok", Index: "edr"})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := NewRunner(Options{Name: "splunk", BatchSize: 2, RetryBase: time.Millisecond, RetryMax: 2 * time.Millisecond}, s, quiet)
	r.Enqueue(mkEvent("e1", "process_activity", 1))
	r.Enqueue(mkEvent("e2", "process_activity", 1))
	waitFor(t, func() bool { return r.Stats().Sent == 2 })
	r.Close(time.Second)
	if calls.Load() != 2 || got.auth != "Splunk tok" || len(got.body) != 2 {
		t.Fatalf("calls=%d auth=%q body=%v", calls.Load(), got.auth, got.body)
	}
	var rec map[string]any
	_ = json.Unmarshal([]byte(got.body[0]), &rec)
	if rec["index"] != "edr" || rec["host"] != "host-1" || rec["sourcetype"] != "edr:process_activity" || rec["event"].(map[string]any)["id"] != "e1" {
		t.Fatalf("%v", rec)
	}
}

func TestWebhookHMAC(t *testing.T) {
	var sig, ts string
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sig, ts = r.Header.Get("X-EDR-Signature"), r.Header.Get("X-EDR-Timestamp")
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	s, _ := buildSender(config.Exporter{Type: "webhook", URL: srv.URL, Secret: "s3cret"})
	if err := s.Send(context.Background(), []*model.Event{mkEvent("e1", "process_activity", 1)}); err != nil {
		t.Fatal(err)
	}
	if sig != "sha256="+Sign("s3cret", ts, body) || len(sig) != len("sha256=")+64 {
		t.Fatalf("bad signature %q", sig)
	}
	if sig == "sha256="+Sign("other", ts, body) {
		t.Fatal("signature must depend on secret")
	}
	if _, err := buildSender(config.Exporter{Type: "webhook", URL: srv.URL}); err == nil {
		t.Fatal("webhook without secret must be rejected")
	}
}

func TestElasticPartialFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if len(strings.Split(strings.TrimSpace(string(b)), "\n")) != 6 || !strings.Contains(string(b), `"@timestamp":"2025-03-01T10:00:00.123456789Z"`) {
			t.Errorf("unexpected bulk body: %s", b)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errors":true,"items":[{"index":{"status":201}},{"index":{"status":429}},{"index":{"status":400}}]}`))
	}))
	defer srv.Close()
	s, _ := buildSender(config.Exporter{Type: "elasticsearch", URL: srv.URL, Index: "edr"})
	evs := []*model.Event{mkEvent("e1", "process_activity", 1), mkEvent("e2", "process_activity", 1), mkEvent("e3", "process_activity", 1)}
	err := s.Send(context.Background(), evs)
	var pe *PartialError
	if !errors.As(err, &pe) || len(pe.Retry) != 1 || pe.Retry[0].ID != "e2" || len(pe.Dead) != 1 || pe.Dead[0].ID != "e3" {
		t.Fatalf("err=%v", err)
	}
}

func TestSentinelOAuthAndIngest(t *testing.T) {
	var tokenCalls, ingestCalls atomic.Int32
	var auth, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			tokenCalls.Add(1)
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("scope") != "https://monitor.azure.com/.default" || r.Form.Get("client_secret") != "sec" {
				http.Error(w, "bad", 400)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"AT","expires_in":3600}`))
			return
		}
		ingestCalls.Add(1)
		auth, path = r.Header.Get("Authorization"), r.URL.RequestURI()
		var arr []map[string]any
		if err := json.NewDecoder(r.Body).Decode(&arr); err != nil || len(arr) == 0 || arr[0]["TimeGenerated"] == nil {
			t.Errorf("bad body %v %v", err, arr)
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	s, err := buildSender(config.Exporter{Type: "sentinel", TenantID: "t", ClientID: "c", ClientSecret: "sec", DCEURL: srv.URL, DCRID: "dcr-1", Stream: "Custom-X_CL", TokenURL: srv.URL + "/token"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := s.Send(context.Background(), []*model.Event{mkEvent("e1", "process_activity", 1)}); err != nil {
			t.Fatal(err)
		}
	}
	if tokenCalls.Load() != 1 || ingestCalls.Load() != 2 || auth != "Bearer AT" || path != "/dataCollectionRules/dcr-1/streams/Custom-X_CL?api-version=2023-01-01" {
		t.Fatalf("token=%d ingest=%d auth=%q path=%q", tokenCalls.Load(), ingestCalls.Load(), auth, path)
	}
}

func TestSigV4AWSExample(t *testing.T) {
	// AWS documentation example: GET Object with Range header.
	ts := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	hdrs := map[string]string{"host": "examplebucket.s3.amazonaws.com", "range": "bytes=0-9",
		"x-amz-content-sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "x-amz-date": "20130524T000000Z"}
	got := SigV4Authorization("GET", "/test.txt", "", hdrs, hdrs["x-amz-content-sha256"],
		"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", "s3", ts)
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got != want {
		t.Fatalf("\n%s\n%s", got, want)
	}
}

func TestS3Upload(t *testing.T) {
	var key, auth string
	var lines []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, auth = r.URL.Path, r.Header.Get("Authorization")
		if r.Method != "PUT" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			t.Errorf("bad request %s", r.Method)
		}
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		sc := bufio.NewScanner(gz)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
	}))
	defer srv.Close()
	s, err := buildSender(config.Exporter{Type: "s3", Endpoint: srv.URL, Bucket: "bkt", Prefix: "ev", AccessKey: "AK", SecretKey: "SK", Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(context.Background(), []*model.Event{mkEvent("e1", "process_activity", 1), mkEvent("e2", "process_activity", 1)}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key, "/bkt/ev/dt=") || !strings.HasSuffix(key, ".ndjson.gz") || len(lines) != 2 ||
		!strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AK/") || !strings.Contains(auth, "/eu-west-1/s3/aws4_request") {
		t.Fatalf("key=%q auth=%q lines=%d", key, auth, len(lines))
	}
}

func TestSyslogRFC5424AndCEF(t *testing.T) {
	ev := mkEvent("e1", "detection_finding", 3)
	line := SyslogLine(ev, "json", 1)
	if !strings.HasPrefix(line, "<11>1 2025-03-01T10:00:00.123456789Z host-1 ai-edr - detection_finding [edr@32473 agent_id=\"a1\" class=\"detection_finding\" severity=\"3\"] {") {
		t.Fatalf("%s", line)
	}
	cef := ToCEF(ev)
	if !strings.HasPrefix(cef, `CEF:0|ai-edr|sentinel|1.0|R1|Bad \| thing|8|`) || !strings.Contains(cef, "dvchost=host-1") || !strings.Contains(cef, "cs2=T1059") {
		t.Fatalf("%s", cef)
	}
	if strings.Contains(SyslogLine(ev, "cef", 1), "\n") {
		t.Fatal("newline in syslog line")
	}

	// over a real TCP socket with octet counting
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	recv := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(io.LimitReader(c, 1<<16))
		recv <- string(b)
	}()
	s, err := buildSender(config.Exporter{Type: "syslog", Address: ln.Addr().String(), Network: "tcp", Format: "cef", Framing: "octet"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(context.Background(), []*model.Event{ev}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	got := <-recv
	want := SyslogLine(ev, "cef", 0)
	if !strings.HasPrefix(got, itoa(len(want))+" <") || !strings.HasSuffix(got, want) {
		t.Fatalf("got %q", got)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestOCSFMapping(t *testing.T) {
	m := ToOCSF(mkEvent("e1", "process_activity", 3))
	if m["class_uid"] != 1007 || m["activity_id"] != 1 || m["severity_id"] != 4 || m["type_uid"] != 100701 {
		t.Fatalf("%v", m)
	}
	p := m["process"].(map[string]any)
	if p["cmd_line"] == "" || m["device"].(map[string]any)["hostname"] != "host-1" {
		t.Fatalf("%v", m)
	}
}
