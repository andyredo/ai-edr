package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/andyredo/ai-edr/server/internal/ai"
	"github.com/andyredo/ai-edr/server/internal/bundle"
	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/store"
	"github.com/andyredo/ai-edr/server/internal/util"
)

// ---------- console auth ----------

type consoleKey struct {
	name string
	role int
	hash [32]byte
}

const (
	roleViewer = iota + 1
	roleAnalyst
	roleAdmin
)

var roleNames = map[string]int{"viewer": roleViewer, "analyst": roleAnalyst, "admin": roleAdmin}

func loadConsoleKeys(keys []config.APIKey) []consoleKey {
	var out []consoleKey
	for _, k := range keys {
		ck := consoleKey{name: k.Name, role: roleNames[k.Role]}
		if k.KeySHA256 != "" {
			if b, err := hex.DecodeString(k.KeySHA256); err == nil && len(b) == 32 {
				copy(ck.hash[:], b)
			}
		} else {
			ck.hash = sha256.Sum256([]byte(k.Key))
		}
		out = append(out, ck)
	}
	return out
}

type principal struct {
	Name string
	Role int
}

type ctxKey struct{}

func (s *Server) authenticate(r *http.Request) (principal, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" || len(tok) > 512 {
		return principal{}, false
	}
	h := sha256.Sum256([]byte(tok))
	var found principal
	ok = false
	for _, k := range s.console { // no early exit: constant work per request
		if subtle.ConstantTimeCompare(h[:], k.hash[:]) == 1 {
			found, ok = principal{k.name, k.role}, true
		}
	}
	return found, ok
}

func (s *Server) need(role int, h func(w http.ResponseWriter, r *http.Request, p principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="edr-console"`)
			writeErr(w, http.StatusUnauthorized, "valid API key required")
			return
		}
		if p.Role < role {
			writeErr(w, http.StatusForbidden, "insufficient role")
			return
		}
		h(w, r, p)
	}
}

func (s *Server) registerConsole(mux *http.ServeMux) {
	const p = "/api/v1/console"
	mux.HandleFunc("GET "+p+"/status", s.need(roleViewer, s.cStatus))
	mux.HandleFunc("GET "+p+"/agents", s.need(roleViewer, s.cListAgents))
	mux.HandleFunc("GET "+p+"/agents/{id}", s.need(roleViewer, s.cGetAgent))
	mux.HandleFunc("POST "+p+"/agents/{id}/revoke", s.need(roleAdmin, s.cRevokeAgent))
	mux.HandleFunc("GET "+p+"/events", s.need(roleViewer, s.cSearchEventsGET))
	mux.HandleFunc("POST "+p+"/events/search", s.need(roleViewer, s.cSearchEventsPOST))
	mux.HandleFunc("GET "+p+"/alerts", s.need(roleViewer, s.cListAlerts))
	mux.HandleFunc("GET "+p+"/alerts/{id}", s.need(roleViewer, s.cGetAlert))
	mux.HandleFunc("POST "+p+"/alerts/{id}/ack", s.need(roleAnalyst, s.cSetAlert("acked")))
	mux.HandleFunc("POST "+p+"/alerts/{id}/close", s.need(roleAnalyst, s.cSetAlert("closed")))
	mux.HandleFunc("POST "+p+"/alerts/{id}/triage", s.need(roleAnalyst, s.cTriage))
	mux.HandleFunc("POST "+p+"/agents/{id}/commands", s.need(roleAnalyst, s.cIssueCommand))
	mux.HandleFunc("GET "+p+"/agents/{id}/commands", s.need(roleViewer, s.cListCommands))
	mux.HandleFunc("GET "+p+"/commands/{id}", s.need(roleViewer, s.cGetCommand))
	mux.HandleFunc("GET "+p+"/rules", s.need(roleViewer, s.cListRules))
	mux.HandleFunc("POST "+p+"/rules", s.need(roleAdmin, s.cUploadRules))
	mux.HandleFunc("GET "+p+"/tokens", s.need(roleAdmin, s.cListTokens))
	mux.HandleFunc("POST "+p+"/tokens", s.need(roleAdmin, s.cCreateToken))
	mux.HandleFunc("POST "+p+"/ai/script", s.need(roleAnalyst, s.cAIScript))
	mux.HandleFunc("POST "+p+"/ai/hunt", s.need(roleAnalyst, s.cAIHunt))
}

func (s *Server) internalErr(w http.ResponseWriter, err error) {
	s.Log.Error("console", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

func (s *Server) notFound(w http.ResponseWriter, err error) bool {
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not found")
		return true
	}
	return false
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// ---------- status / agents ----------

func (s *Server) cStatus(w http.ResponseWriter, r *http.Request, _ principal) {
	ver, _, _ := s.Store.ActiveRules(r.Context())
	writeJSON(w, 200, map[string]any{
		"sink": s.Cfg.Sink.Type, "ai_provider": s.AI.ProviderName(), "ai_enabled": s.AI.Enabled(),
		"rules_version": ver, "server_side_rules": s.Detect.RuleCount(), "exporters": s.Export.Stats(),
		"dev_auth": s.Cfg.AgentAPI.DevAuth, "policy_mode": s.Cfg.Policy.Mode,
	})
}

func (s *Server) cListAgents(w http.ResponseWriter, r *http.Request, _ principal) {
	as, err := s.Store.ListAgents(r.Context(), atoi(r.URL.Query().Get("limit")))
	if err != nil {
		s.internalErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"agents": nilSlice(as)})
}

func nilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (s *Server) cGetAgent(w http.ResponseWriter, r *http.Request, _ principal) {
	a, err := s.Store.GetAgent(r.Context(), r.PathValue("id"))
	if s.notFound(w, err) {
		return
	}
	if err != nil {
		s.internalErr(w, err)
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) cRevokeAgent(w http.ResponseWriter, r *http.Request, p principal) {
	err := s.Store.SetAgentStatus(r.Context(), r.PathValue("id"), "revoked")
	if s.notFound(w, err) {
		return
	}
	if err != nil {
		s.internalErr(w, err)
		return
	}
	s.Log.Info("agent revoked", "agent_id", r.PathValue("id"), "by", p.Name)
	writeJSON(w, 200, map[string]string{"status": "revoked"})
}

// ---------- events ----------

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	n, err := strconv.ParseInt(s, 10, 64) // unix seconds
	if err != nil {
		return time.Time{}, errors.New("bad time (use RFC3339 or unix seconds)")
	}
	return time.Unix(n, 0), nil
}

// GET /events?from=&to=&q=&limit=&agent_id=&class=&min_severity=&filter=field:op:value
func (s *Server) cSearchEventsGET(w http.ResponseWriter, r *http.Request, p principal) {
	v := r.URL.Query()
	var q store.Query
	var err error
	if q.From, err = parseTime(v.Get("from")); err == nil {
		q.To, err = parseTime(v.Get("to"))
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	q.Text, q.Limit = v.Get("q"), atoi(v.Get("limit"))
	add := func(f, op, val string) {
		if val != "" {
			q.Filters = append(q.Filters, store.QueryFilter{Field: f, Op: op, Value: val})
		}
	}
	add("agent_id", "eq", v.Get("agent_id"))
	add("class", "eq", v.Get("class"))
	add("hostname", "eq", v.Get("hostname"))
	add("severity", "gte", v.Get("min_severity"))
	for _, f := range v["filter"] {
		parts := strings.SplitN(f, ":", 3)
		if len(parts) != 3 {
			writeErr(w, 400, "filter must be field:op:value")
			return
		}
		qf := store.QueryFilter{Field: parts[0], Op: parts[1]}
		if parts[1] == "in" {
			qf.Values = strings.Split(parts[2], ",")
		} else {
			qf.Value = parts[2]
		}
		q.Filters = append(q.Filters, qf)
	}
	s.runSearch(w, r, q)
}

func (s *Server) cSearchEventsPOST(w http.ResponseWriter, r *http.Request, _ principal) {
	var q store.Query
	if !readJSON(w, r, 64<<10, true, &q) {
		return
	}
	s.runSearch(w, r, q)
}

func (s *Server) runSearch(w http.ResponseWriter, r *http.Request, q store.Query) {
	if err := q.Normalize(time.Now()); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if s.Search == nil {
		writeErr(w, http.StatusNotImplemented, "search not available for this sink")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := s.Search.Search(ctx, q)
	if err != nil {
		s.internalErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"count": len(res), "events": nilSlice(res), "query": q})
}

// ---------- alerts ----------

func (s *Server) cListAlerts(w http.ResponseWriter, r *http.Request, _ principal) {
	v := r.URL.Query()
	as, err := s.Store.ListAlerts(r.Context(), store.AlertFilter{Status: v.Get("status"), MinSeverity: atoi(v.Get("min_severity")),
		AgentID: v.Get("agent_id"), Limit: atoi(v.Get("limit"))})
	if err != nil {
		s.internalErr(w, err)
		return
	}
	for _, a := range as {
		a.EventJSON = nil // keep the list light
	}
	writeJSON(w, 200, map[string]any{"alerts": nilSlice(as)})
}

func (s *Server) cGetAlert(w http.ResponseWriter, r *http.Request, _ principal) {
	a, err := s.Store.GetAlert(r.Context(), r.PathValue("id"))
	if s.notFound(w, err) {
		return
	}
	if err != nil {
		s.internalErr(w, err)
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) cSetAlert(status string) func(http.ResponseWriter, *http.Request, principal) {
	return func(w http.ResponseWriter, r *http.Request, p principal) {
		err := s.Store.SetAlertStatus(r.Context(), r.PathValue("id"), status, p.Name)
		if s.notFound(w, err) {
			return
		}
		if err != nil {
			s.internalErr(w, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": status})
	}
}

// cTriage gathers the process lineage and related events for the alert and
// asks the AI service for a verdict. The result is stored on the alert and is
// advisory only: nothing here issues commands.
func (s *Server) cTriage(w http.ResponseWriter, r *http.Request, p principal) {
	a, err := s.Store.GetAlert(r.Context(), r.PathValue("id"))
	if s.notFound(w, err) {
		return
	}
	if err != nil {
		s.internalErr(w, err)
		return
	}
	in := ai.TriageInput{AlertID: a.ID, RuleID: a.RuleID, Title: a.Title, Severity: a.Severity, Source: a.Source, Mitre: a.Mitre,
		Hostname: a.Hostname, Trigger: a.EventJSON}
	var trig struct {
		OS      string `json:"os"`
		Process struct {
			Lineage []string `json:"lineage"`
		} `json:"process"`
	}
	_ = json.Unmarshal(a.EventJSON, &trig)
	in.OS = trig.OS
	if s.Search != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		around := a.CreatedAt
		if len(trig.Process.Lineage) > 0 {
			q := store.Query{From: around.Add(-24 * time.Hour), To: around.Add(time.Hour), Limit: 20, Filters: []store.QueryFilter{
				{Field: "agent_id", Op: "eq", Value: a.AgentID}, {Field: "class", Op: "eq", Value: "process_activity"},
				{Field: "process.uid", Op: "in", Values: trig.Process.Lineage}}}
			if q.Normalize(time.Now()) == nil {
				in.Lineage, _ = s.Search.Search(ctx, q)
			}
		}
		if a.ProcessUID != "" {
			q := store.Query{From: around.Add(-time.Hour), To: around.Add(time.Hour), Limit: 30, Filters: []store.QueryFilter{
				{Field: "agent_id", Op: "eq", Value: a.AgentID}, {Field: "process.uid", Op: "eq", Value: a.ProcessUID}}}
			if q.Normalize(time.Now()) == nil {
				in.Related, _ = s.Search.Search(ctx, q)
			}
		}
	}
	cctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	res, err := s.AI.Triage(cctx, in)
	if err != nil {
		s.Log.Warn("ai triage failed", "alert", a.ID, "err", err)
		if errors.Is(err, ai.ErrInvalidOutput) {
			writeErr(w, http.StatusBadGateway, "AI model returned output that failed validation")
		} else {
			writeErr(w, http.StatusBadGateway, "AI provider error")
		}
		return
	}
	b, _ := json.Marshal(res)
	if err := s.Store.SetAlertTriage(r.Context(), a.ID, b); err != nil {
		s.internalErr(w, err)
		return
	}
	s.Log.Info("ai triage stored", "alert", a.ID, "verdict", res.Verdict, "by", p.Name)
	writeJSON(w, 200, res)
}

// ---------- commands ----------

type commandReq struct {
	Type string         `json:"type"`
	Args map[string]any `json:"args"`
	TTLS int            `json:"ttl_s"`
}

var allowedCommandArgs = map[string][]string{
	"kill_process":    {"pid", "uid", "start_time"},
	"quarantine_file": {"path"},
	"isolate_host":    {"allowlist"},
	"release_host":    {},
	"collect_file":    {"path", "max_bytes"},
	"update_rules":    {},
}

func validateArgs(t string, args map[string]any) error {
	allowed, ok := allowedCommandArgs[t]
	if !ok {
		return fmt.Errorf("unsupported command type %q", t)
	}
	for k := range args {
		found := false
		for _, a := range allowed {
			if a == k {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("unknown arg %q for %s", k, t)
		}
	}
	str := func(k string, required bool) error {
		v, ok := args[k]
		if !ok {
			if required {
				return fmt.Errorf("arg %s required", k)
			}
			return nil
		}
		sv, ok := v.(string)
		if !ok || len(sv) > 4096 || (required && sv == "") || strings.ContainsRune(sv, 0) {
			return fmt.Errorf("arg %s must be a non-empty string up to 4096 bytes", k)
		}
		return nil
	}
	num := func(k string, lo, hi float64, required bool) error {
		v, ok := args[k]
		if !ok {
			if required {
				return fmt.Errorf("arg %s required", k)
			}
			return nil
		}
		f, ok := v.(float64)
		if !ok || f != float64(int64(f)) || f < lo || f > hi {
			return fmt.Errorf("arg %s must be an integer in [%g,%g]", k, lo, hi)
		}
		return nil
	}
	switch t {
	case "kill_process":
		return firstError(num("pid", 2, 4294967295, true), str("uid", false), str("start_time", false))
	case "quarantine_file":
		return str("path", true)
	case "collect_file":
		return firstError(str("path", true), num("max_bytes", 1, 2<<20, false))
	case "isolate_host":
		if v, ok := args["allowlist"]; ok {
			l, ok := v.([]any)
			if !ok || len(l) > 32 {
				return errors.New("allowlist must be an array of up to 32 host:port strings")
			}
			for _, e := range l {
				if es, ok := e.(string); !ok || es == "" || len(es) > 255 {
					return errors.New("allowlist entries must be non-empty strings")
				}
			}
		}
	}
	return nil
}

func firstError(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func (s *Server) cIssueCommand(w http.ResponseWriter, r *http.Request, p principal) {
	agentID := r.PathValue("id")
	a, err := s.Store.GetAgent(r.Context(), agentID)
	if s.notFound(w, err) {
		return
	}
	if err != nil {
		s.internalErr(w, err)
		return
	}
	if a.Status != "active" {
		writeErr(w, http.StatusConflict, "agent is not active")
		return
	}
	var req commandReq
	if !readJSON(w, r, 64<<10, true, &req) {
		return
	}
	if req.Args == nil {
		req.Args = map[string]any{}
	}
	if err := validateArgs(req.Type, req.Args); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ttl := time.Duration(req.TTLS) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	args, _ := json.Marshal(req.Args)
	now := time.Now().UTC()
	c := &store.Command{ID: util.NewUUIDv7(), AgentID: agentID, Type: req.Type, Args: args, IssuedAt: now, ExpiresAt: now.Add(ttl), IssuedBy: p.Name}
	if err := s.Store.CreateCommand(r.Context(), c); err != nil {
		s.internalErr(w, err)
		return
	}
	s.Log.Warn("command issued", "id", c.ID, "type", c.Type, "agent_id", agentID, "by", p.Name)
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) cGetCommand(w http.ResponseWriter, r *http.Request, _ principal) {
	c, err := s.Store.GetCommand(r.Context(), r.PathValue("id"))
	if s.notFound(w, err) {
		return
	}
	if err != nil {
		s.internalErr(w, err)
		return
	}
	writeJSON(w, 200, c)
}

func (s *Server) cListCommands(w http.ResponseWriter, r *http.Request, _ principal) {
	cs, err := s.Store.ListCommands(r.Context(), r.PathValue("id"), atoi(r.URL.Query().Get("limit")))
	if err != nil {
		s.internalErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"commands": nilSlice(cs)})
}

// ---------- rules ----------

func (s *Server) cListRules(w http.ResponseWriter, r *http.Request, _ principal) {
	vs, err := s.Store.ListRuleVersions(r.Context())
	if err != nil {
		s.internalErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"versions": nilSlice(vs), "server_side_rules": s.Detect.RuleCount()})
}

// InstallBundle verifies, stores and activates a signed bundle.
func (s *Server) InstallBundle(ctx context.Context, raw []byte, by string) (*bundle.Bundle, error) {
	if s.RulesPub == nil {
		return nil, errors.New("no rules public key configured")
	}
	b, err := bundle.Verify(raw, s.RulesPub)
	if err != nil {
		return nil, err
	}
	cur, _, _ := s.Store.ActiveRules(ctx)
	if b.Version <= cur {
		return nil, fmt.Errorf("%w: version %d is not greater than active version %d", errVersion, b.Version, cur)
	}
	s.Detect.LoadBundle(b) // invalid rules are skipped and logged
	rv := store.RuleVersion{Version: b.Version, SignedAt: b.SignedAt, SigmaCount: len(b.Sigma), YaraCount: len(b.Yara), UploadedBy: by}
	if err := s.Store.InsertRuleVersion(ctx, rv, raw); err != nil {
		return nil, err
	}
	return b, nil
}

var errVersion = errors.New("version conflict")

// POST /rules: body is a signed bundle. With ?sign=true and a configured
// private key, an unsigned bundle is signed by the server.
func (s *Server) cUploadRules(w http.ResponseWriter, r *http.Request, p principal) {
	raw, err := readAll(w, r, 32<<20)
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "bundle too large")
		return
	}
	if r.URL.Query().Get("sign") == "true" {
		if s.RulesPriv == nil {
			writeErr(w, http.StatusConflict, "server has no rules signing key configured")
			return
		}
		var b bundle.Bundle
		if err := json.Unmarshal(raw, &b); err != nil {
			writeErr(w, 400, "invalid bundle JSON")
			return
		}
		if b.SignedAt == "" {
			b.SignedAt = time.Now().UTC().Format(time.RFC3339)
		}
		if b.Version == 0 {
			b.Version = time.Now().Unix()
		}
		if raw, err = bundle.Sign(&b, s.RulesPriv); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	b, err := s.InstallBundle(r.Context(), raw, p.Name)
	switch {
	case errors.Is(err, errVersion):
		writeErr(w, http.StatusConflict, err.Error())
	case err != nil:
		writeErr(w, 400, err.Error())
	default:
		s.Log.Info("rules bundle installed", "version", b.Version, "by", p.Name)
		writeJSON(w, http.StatusCreated, map[string]any{"version": b.Version, "sigma": len(b.Sigma), "yara": len(b.Yara), "server_side_rules": s.Detect.RuleCount()})
	}
}

func readAll(w http.ResponseWriter, r *http.Request, max int64) ([]byte, error) {
	body, closeFn, err := decodedBody(w, r, max, max*4)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	return io.ReadAll(body)
}

// ---------- tokens ----------

func (s *Server) cListTokens(w http.ResponseWriter, r *http.Request, _ principal) {
	ts, err := s.Store.ListTokens(r.Context())
	if err != nil {
		s.internalErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"tokens": nilSlice(ts)})
}

func (s *Server) cCreateToken(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		TTLH int    `json:"ttl_hours"`
		Uses int    `json:"max_uses"`
		Note string `json:"note"`
	}
	if !readJSON(w, r, 4<<10, true, &req) {
		return
	}
	if req.TTLH <= 0 {
		req.TTLH = 24
	}
	if req.TTLH > 24*90 {
		req.TTLH = 24 * 90
	}
	if req.Uses <= 0 {
		req.Uses = 1
	}
	if req.Uses > 100000 {
		req.Uses = 100000
	}
	plain, t, err := s.Store.CreateToken(r.Context(), time.Duration(req.TTLH)*time.Hour, req.Uses, util.Trunc(req.Note, 200))
	if err != nil {
		s.internalErr(w, err)
		return
	}
	s.Log.Info("enrollment token created", "id", t.ID, "by", p.Name)
	writeJSON(w, http.StatusCreated, map[string]any{"token": plain, "id": t.ID, "expires_at": t.ExpiresAt, "max_uses": t.MaxUses})
}

// ---------- AI ----------

func (s *Server) cAIScript(w http.ResponseWriter, r *http.Request, _ principal) {
	var req struct {
		Kind        string `json:"kind"`
		Interpreter string `json:"interpreter"`
		Text        string `json:"text"`
	}
	if !readJSON(w, r, 256<<10, true, &req) {
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeErr(w, 400, "text required")
		return
	}
	if req.Kind != "script" {
		req.Kind = "command_line"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	res, err := s.AI.AnalyzeScript(ctx, ai.ScriptInput{Kind: req.Kind, Interpreter: util.Trunc(req.Interpreter, 32), Text: req.Text})
	if err != nil {
		s.aiError(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) aiError(w http.ResponseWriter, err error) {
	s.Log.Warn("ai request failed", "err", err)
	switch {
	case errors.Is(err, ai.ErrDisabled):
		writeErr(w, http.StatusConflict, "AI provider not configured")
	case errors.Is(err, ai.ErrInvalidOutput):
		writeErr(w, http.StatusBadGateway, "AI model returned output that failed validation")
	default:
		writeErr(w, http.StatusBadGateway, "AI provider error")
	}
}

// POST /ai/hunt {question, run}: returns the validated filter JSON only; with
// run=true it also executes the (validated) query through the normal search.
func (s *Server) cAIHunt(w http.ResponseWriter, r *http.Request, _ principal) {
	var req struct {
		Question string `json:"question"`
		Run      bool   `json:"run"`
	}
	if !readJSON(w, r, 8<<10, true, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	h, err := s.AI.Hunt(ctx, req.Question)
	if err != nil {
		if err.Error() == "empty question" {
			writeErr(w, 400, err.Error())
			return
		}
		s.aiError(w, err)
		return
	}
	resp := map[string]any{"hunt": h}
	if req.Run && s.Search != nil {
		now := time.Now()
		q := store.Query{From: now.Add(-time.Duration(h.LookbackH) * time.Hour), To: now, Text: h.Text, Filters: h.Filters, Limit: 100}
		if err := q.Normalize(now); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		res, err := s.Search.Search(ctx, q)
		if err != nil {
			s.internalErr(w, err)
			return
		}
		resp["events"], resp["query"] = nilSlice(res), q
	}
	writeJSON(w, 200, resp)
}
