package ai

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andyredo/ai-edr/server/internal/store"
)

func timeNowForValidation() time.Time { return time.Now() }

type Config struct {
	Provider      Provider
	MaxInputBytes int
	MaxTokens     int
	LLMMinScore   int
	CacheSize     int
	CacheTTL      time.Duration
	MaxConcurrent int
}

type Service struct {
	cfg   Config
	cache *lru
	sem   chan struct{}
}

func NewService(c Config) *Service {
	if c.Provider == nil {
		c.Provider = Noop{}
	}
	if c.MaxInputBytes <= 0 {
		c.MaxInputBytes = 24 << 10
	}
	if c.MaxTokens <= 0 {
		c.MaxTokens = 1500
	}
	if c.CacheSize <= 0 {
		c.CacheSize = 1000
	}
	if c.CacheTTL <= 0 {
		c.CacheTTL = 24 * time.Hour
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 4
	}
	return &Service{cfg: c, cache: newLRU(c.CacheSize, c.CacheTTL), sem: make(chan struct{}, c.MaxConcurrent)}
}

// Enabled reports whether an LLM backs the service.
func (s *Service) Enabled() bool        { _, off := s.cfg.Provider.(Noop); return !off }
func (s *Service) ProviderName() string { return s.cfg.Provider.Name() }

// ---------- LRU cache keyed by content hash ----------

type lru struct {
	mu  sync.Mutex
	cap int
	ttl time.Duration
	ll  *list.List
	m   map[string]*list.Element
}
type lruEntry struct {
	key string
	val []byte
	exp time.Time
}

func newLRU(cap int, ttl time.Duration) *lru {
	return &lru{cap: cap, ttl: ttl, ll: list.New(), m: map[string]*list.Element{}}
}

func (c *lru) get(k string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[k]; ok {
		ent := e.Value.(*lruEntry)
		if time.Now().After(ent.exp) {
			c.ll.Remove(e)
			delete(c.m, k)
			return nil, false
		}
		c.ll.MoveToFront(e)
		return ent.val, true
	}
	return nil, false
}

func (c *lru) put(k string, v []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[k]; ok {
		e.Value = &lruEntry{k, v, time.Now().Add(c.ttl)}
		c.ll.MoveToFront(e)
		return
	}
	c.m[k] = c.ll.PushFront(&lruEntry{k, v, time.Now().Add(c.ttl)})
	for c.ll.Len() > c.cap {
		b := c.ll.Back()
		c.ll.Remove(b)
		delete(c.m, b.Value.(*lruEntry).key)
	}
}

func hashKey(kind, model string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(kind + "\x00" + model))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Service) complete(ctx context.Context, system, user string) (string, error) {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	return s.cfg.Provider.Complete(ctx, Request{System: system, User: user, MaxTokens: s.cfg.MaxTokens})
}

// ---------- triage ----------

// TriageInput is built by the API layer from stored alert and telemetry.
type TriageInput struct {
	AlertID  string
	RuleID   string
	Title    string
	Severity int
	Source   string
	Mitre    []string
	Hostname string
	OS       string
	Trigger  json.RawMessage   // event that caused the alert
	Lineage  []json.RawMessage // process events of ancestors, oldest first
	Related  []json.RawMessage // other nearby events
}

const triageSchema = `JSON schema:
{"verdict":"malicious|suspicious|benign|unknown","confidence":<integer 0-100>,"summary":"<=1500 chars, plain text","mitre":["T1059.001",...],"recommended_actions":["short imperative advice for a human analyst",...]}
All fields are required. mitre may be empty. Do not add other fields.`

func (s *Service) Triage(ctx context.Context, in TriageInput) (*Triage, error) {
	max := s.cfg.MaxInputBytes
	// content hash over everything that influences the verdict
	rel := make([]string, 0, len(in.Lineage)+len(in.Related))
	for _, r := range in.Lineage {
		rel = append(rel, string(r))
	}
	for _, r := range in.Related {
		rel = append(rel, string(r))
	}
	heurInput := string(in.Trigger) + " " + in.Title
	heur := Score(heurInput)
	key := hashKey("triage", s.cfg.Provider.Name(), in.RuleID, in.Title, string(in.Trigger), strings.Join(rel, "\n"))
	if b, ok := s.cache.get(key); ok {
		var t Triage
		if json.Unmarshal(b, &t) == nil {
			return &t, nil
		}
	}
	if !s.Enabled() {
		return heuristicTriage(in, heur), nil
	}
	nonce := NewNonce()
	sys := fmt.Sprintf(injectionPreamble, nonce) + "\n\nYou are a senior SOC analyst. Triage the EDR alert below: decide whether the behaviour is malicious, using process lineage and related events.\n\n" + triageSchema
	var u strings.Builder
	fmt.Fprintf(&u, "Alert metadata (from the EDR, severity 0-4): rule_id and title are endpoint-reported.\n")
	u.WriteString(Wrap("alert", fmt.Sprintf("rule_id=%s\ntitle=%s\nseverity=%d\nsource=%s\nhostname=%s\nos=%s\nmitre=%s",
		in.RuleID, in.Title, in.Severity, in.Source, in.Hostname, in.OS, strings.Join(in.Mitre, ",")), nonce, 2000) + "\n")
	u.WriteString(Wrap("trigger_event", string(in.Trigger), nonce, max/3) + "\n")
	budget := max / 3
	if len(in.Lineage) > 0 {
		u.WriteString(Wrap("process_lineage", joinRaw(in.Lineage), nonce, budget) + "\n")
	}
	if len(in.Related) > 0 {
		u.WriteString(Wrap("related_events", joinRaw(in.Related), nonce, budget) + "\n")
	}
	u.WriteString(Wrap("local_heuristics", heurSummary(heur), nonce, 2000) + "\n")
	u.WriteString("Return the JSON object now.")
	reply, err := s.complete(ctx, sys, u.String())
	if err != nil {
		return nil, err
	}
	t, err := ParseTriage(reply)
	if err != nil {
		return nil, err
	}
	t.Model, t.Heuristic = s.cfg.Provider.Name(), &heur
	if b, err := json.Marshal(t); err == nil {
		s.cache.put(key, b)
	}
	return t, nil
}

func joinRaw(items []json.RawMessage) string {
	parts := make([]string, len(items))
	for i, r := range items {
		parts[i] = string(r)
	}
	return strings.Join(parts, "\n")
}

func heurSummary(h Heuristic) string {
	return fmt.Sprintf("score=%d entropy=%.2f reasons=%s decoded_blobs=%s", h.Score, h.Entropy, strings.Join(h.Reasons, "; "), strings.Join(h.Decoded, " | "))
}

// heuristicTriage is the no-LLM fallback.
func heuristicTriage(in TriageInput, h Heuristic) *Triage {
	verdict, conf := "unknown", 30
	switch {
	case h.Score >= 80:
		verdict, conf = "malicious", 60
	case h.Score >= 35:
		verdict, conf = "suspicious", 45
	case in.Severity >= 3:
		verdict, conf = "suspicious", 35
	}
	sum := fmt.Sprintf("Local heuristics only (no LLM configured). Rule %q fired with severity %d.", Clean(in.Title, 200), in.Severity)
	if len(h.Reasons) > 0 {
		sum += " Indicators: " + strings.Join(h.Reasons, "; ") + "."
	}
	acts := []string{"Review the process tree and command line on the host", "Check the file hash against threat intelligence"}
	if verdict != "unknown" {
		acts = append(acts, "Consider isolating the host pending investigation")
	}
	return &Triage{Verdict: verdict, Confidence: conf, Summary: sum, Mitre: append([]string{}, in.Mitre...), RecommendedActions: acts,
		Source: "heuristic", Heuristic: &h, Advisory: advisoryText}
}

// ---------- script intent ----------

const scriptSchema = `JSON schema:
{"verdict":"malicious|suspicious|benign|unknown","score":<integer 0-100 malicious intent>,"categories":[subset of "downloader","execution","persistence","credential_access","defense_evasion","discovery","lateral_movement","c2","exfiltration","ransomware","reverse_shell","obfuscation","benign_admin","other"],"reasons":["<=300 chars each, at most 12"],"deobfuscation_notes":"what the script decodes/does after de-obfuscation, <=2500 chars"}
All fields are required. Do not add other fields.`

type ScriptInput struct {
	Kind        string // "command_line" | "script"
	Interpreter string
	Text        string
}

func (s *Service) AnalyzeScript(ctx context.Context, in ScriptInput) (*ScriptAnalysis, error) {
	text := Clean(in.Text, s.cfg.MaxInputBytes)
	heur := Score(text)
	key := hashKey("script", s.cfg.Provider.Name(), in.Kind, in.Interpreter, text)
	if b, ok := s.cache.get(key); ok {
		var a ScriptAnalysis
		if json.Unmarshal(b, &a) == nil {
			return &a, nil
		}
	}
	local := &ScriptAnalysis{Heuristic: &heur, Source: "heuristic", Advisory: advisoryText, Categories: []string{}, Reasons: heur.Reasons, Score: heur.Score}
	switch {
	case heur.Score >= 80:
		local.Verdict = "malicious"
	case heur.Score >= 35:
		local.Verdict = "suspicious"
	default:
		local.Verdict = "unknown"
	}
	if local.Reasons == nil {
		local.Reasons = []string{}
	}
	if len(heur.Decoded) > 0 {
		local.DeobfuscationNotes = "Decoded base64 content: " + strings.Join(heur.Decoded, " | ")
	}
	// Heuristics first: skip the LLM when disabled or when nothing is suspicious.
	if !s.Enabled() || heur.Score < s.cfg.LLMMinScore {
		return local, nil
	}
	nonce := NewNonce()
	sys := fmt.Sprintf(injectionPreamble, nonce) + "\n\nYou are a malware analyst. Assess the intent of the script or command line below. Mentally de-obfuscate encodings and string tricks. Score malicious intent, not mere use of admin tools.\n\n" + scriptSchema
	user := Wrap(safeLabel(in.Kind+"_"+in.Interpreter), text, nonce, s.cfg.MaxInputBytes) + "\n" +
		Wrap("local_heuristics", heurSummary(heur), nonce, 2000) + "\nReturn the JSON object now."
	reply, err := s.complete(ctx, sys, user)
	if err != nil {
		return nil, err
	}
	a, err := ParseScript(reply)
	if err != nil {
		return nil, err
	}
	a.Model, a.Heuristic = s.cfg.Provider.Name(), &heur
	if b, err := json.Marshal(a); err == nil {
		s.cache.put(key, b)
	}
	return a, nil
}

// ---------- natural-language hunt ----------

func huntSchema() string {
	fields := make([]string, 0, len(store.SearchFields))
	for f := range store.SearchFields {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	return `You translate an analyst's question into a console search filter. You never write SQL. Output schema:
{"filters":[{"field":"<one of the allowed fields>","op":"eq|ne|contains|startswith|endswith|in|gte|lte","value":"string","values":["only for op in"]}],"text":"optional free-text substring over the raw event, <=200 chars","lookback_hours":<integer 1-744>,"explanation":"one sentence"}
Allowed fields: ` + strings.Join(fields, ", ") + `.
Allowed classes for field "class": process_activity, file_activity, network_activity, dns_activity, module_activity, registry_activity, script_activity, authentication, browser_activity, detection_finding, response_action.
gte/lte only work on severity (0-4) and network.dst_port. At most 10 filters. All fields shown are required except "value"/"values" (use the one that fits the op) and "text".`
}

func (s *Service) Hunt(ctx context.Context, question string) (*HuntQuery, error) {
	if !s.Enabled() {
		return nil, ErrDisabled
	}
	q := Clean(question, 1000)
	if strings.TrimSpace(q) == "" {
		return nil, errors.New("empty question")
	}
	key := hashKey("hunt", s.cfg.Provider.Name(), q)
	if b, ok := s.cache.get(key); ok {
		var h HuntQuery
		if json.Unmarshal(b, &h) == nil {
			return &h, nil
		}
	}
	nonce := NewNonce()
	sys := fmt.Sprintf(injectionPreamble, nonce) + "\n\n" + huntSchema()
	user := Wrap("analyst_question", q, nonce, 1000) + "\nReturn the JSON object now."
	reply, err := s.complete(ctx, sys, user)
	if err != nil {
		return nil, err
	}
	h, err := ParseHunt(reply)
	if err != nil {
		return nil, err
	}
	if b, err := json.Marshal(h); err == nil {
		s.cache.put(key, b)
	}
	return h, nil
}
