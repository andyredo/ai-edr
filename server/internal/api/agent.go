package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/andyredo/ai-edr/server/internal/model"
	"github.com/andyredo/ai-edr/server/internal/store"
	"github.com/andyredo/ai-edr/server/internal/util"
)

type agentHandler func(w http.ResponseWriter, r *http.Request, a *store.Agent)

// agentAuth authenticates by mTLS client cert (CN = agent id) or, when
// enabled, the dev headers X-Agent-Id / X-Agent-Key.
func (s *Server) agentAuth(next agentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var agent *store.Agent
		var err error
		switch {
		case r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0:
			leaf := r.TLS.PeerCertificates[0]
			agent, err = s.Store.GetAgent(r.Context(), leaf.Subject.CommonName)
			if err == nil && agent.CertSerial != "" && agent.CertSerial != leaf.SerialNumber.Text(16) {
				err = store.ErrNotFound // superseded certificate
			}
		case s.Cfg.AgentAPI.DevAuth && r.Header.Get("X-Agent-Id") != "":
			agent, err = s.Store.GetAgent(r.Context(), r.Header.Get("X-Agent-Id"))
			if err == nil {
				key := r.Header.Get("X-Agent-Key")
				// always compare, even for unknown keys, to keep timing flat
				if agent.KeyHash == "" || !util.SecureEqual(util.SHA256Hex(key), agent.KeyHash) {
					err = store.ErrNotFound
				}
			} else {
				util.SecureEqual("x", "y")
			}
		default:
			writeErr(w, http.StatusUnauthorized, "client certificate required")
			return
		}
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.Log.Error("agent auth", "err", err)
			}
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if agent.Status != "active" {
			writeErr(w, http.StatusForbidden, "agent disabled")
			return
		}
		if !s.events.allow(agent.ID) {
			w.Header().Set("Retry-After", "5")
			writeErr(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next(w, r, agent)
	}
}

// ---------- enroll ----------

type enrollReq struct {
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	OSVersion    string `json:"os_version"`
	Arch         string `json:"arch"`
	AgentVersion string `json:"agent_version"`
	CSRPEM       string `json:"csr_pem"`
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.enroll.allow(ip) {
		w.Header().Set("Retry-After", "30")
		writeErr(w, http.StatusTooManyRequests, "too many enrollment attempts")
		return
	}
	auth := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || token == "" || len(token) > 256 {
		writeErr(w, http.StatusUnauthorized, "enrollment token required")
		return
	}
	var req enrollReq
	if !readJSON(w, r, 64<<10, false, &req) {
		return
	}
	if req.Hostname == "" || len(req.Hostname) > 255 || !model.OSes[req.OS] || len(req.CSRPEM) > 16<<10 ||
		len(req.OSVersion) > 128 || len(req.Arch) > 32 || len(req.AgentVersion) > 64 {
		writeErr(w, http.StatusBadRequest, "invalid enrollment request")
		return
	}
	agentID := util.NewUUIDv4()
	var certPEM []byte
	var serial string
	if req.CSRPEM != "" {
		var err error
		certPEM, serial, err = s.CA.SignCSR([]byte(req.CSRPEM), agentID, s.Cfg.AgentAPI.CertValidity)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid csr: "+err.Error())
			return
		}
	} else if !s.Cfg.AgentAPI.DevAuth {
		writeErr(w, http.StatusBadRequest, "csr_pem required")
		return
	}
	okTok, err := s.Store.ConsumeToken(r.Context(), token)
	if err != nil {
		s.Log.Error("consume token", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !okTok {
		writeErr(w, http.StatusUnauthorized, "invalid, expired or exhausted enrollment token")
		return
	}
	a := &store.Agent{ID: agentID, Hostname: req.Hostname, OS: req.OS, OSVersion: req.OSVersion, Arch: req.Arch,
		AgentVersion: req.AgentVersion, EnrolledAt: time.Now().UTC(), LastIP: ip, CertSerial: serial}
	resp := map[string]any{"agent_id": agentID, "cert_pem": string(certPEM), "ca_pem": string(s.CA.CertPEM), "policy": s.Policy()}
	if s.Cfg.AgentAPI.DevAuth {
		key := util.RandomToken(32)
		a.KeyHash = util.SHA256Hex(key)
		resp["agent_key"] = key // dev auth only: send as X-Agent-Key
	}
	if err := s.Store.CreateAgent(r.Context(), a); err != nil {
		s.Log.Error("create agent", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.Log.Info("agent enrolled", "agent_id", agentID, "hostname", req.Hostname, "os", req.OS)
	writeJSON(w, http.StatusOK, resp)
}

// ---------- events ----------

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, a *store.Agent) {
	c := s.Cfg.AgentAPI
	body, closeFn, err := decodedBody(w, r, c.MaxBodyBytes, c.MaxDecompressedBytes)
	if err != nil {
		writeBodyErr(w, err)
		return
	}
	defer closeFn()
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64<<10), model.MaxLineBytes+1)
	now := time.Now()
	var evs []*model.Event
	rejected := 0
	var reasons []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if len(evs)+rejected >= c.MaxEventsPerRequest {
			writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("more than %d events in one request", c.MaxEventsPerRequest))
			return
		}
		ev, err := model.Decode([]byte(line), a.ID, now)
		if err != nil {
			rejected++
			if len(reasons) < 5 {
				reasons = append(reasons, err.Error())
			}
			continue
		}
		evs = append(evs, ev)
	}
	if err := sc.Err(); err != nil {
		var mb *http.MaxBytesError
		switch {
		case errors.As(err, &mb), errors.Is(err, errTooLarge):
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		case errors.Is(err, bufio.ErrTooLong):
			writeErr(w, http.StatusBadRequest, "event line too long")
		default:
			writeErr(w, http.StatusBadRequest, "invalid request body")
		}
		return
	}
	if err := s.Pipe.Ingest(r.Context(), evs); err != nil {
		if errors.Is(err, store.ErrBackpressure) {
			w.Header().Set("Retry-After", "10")
			writeErr(w, http.StatusServiceUnavailable, "server busy, retry later")
			return
		}
		s.Log.Error("ingest", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	_ = s.Store.TouchAgent(r.Context(), a.ID, clientIP(r))
	resp := map[string]any{"accepted": len(evs)}
	if rejected > 0 {
		resp["rejected"] = rejected
		resp["errors"] = reasons
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---------- heartbeat ----------

// flexInt accepts 12, "12" or null.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `" `)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt(n)
	return nil
}

type heartbeatReq struct {
	AgentID       string  `json:"agent_id"`
	AgentVersion  string  `json:"agent_version"`
	RulesVersion  flexInt `json:"rules_version"`
	PolicyVersion flexInt `json:"policy_version"` // optional extension
	UptimeS       int64   `json:"uptime_s"`
	QueueDepth    int64   `json:"queue_depth"`
	CPUPct        float64 `json:"cpu_pct"`
	RSSBytes      int64   `json:"rss_bytes"`
}

func (s *Server) activeRulesVersion(ctx context.Context) int64 {
	v, _, err := s.Store.ActiveRules(ctx)
	if err != nil {
		return 0
	}
	return v
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, a *store.Agent) {
	var req heartbeatReq
	if !readJSON(w, r, 64<<10, false, &req) {
		return
	}
	if req.AgentID != "" && req.AgentID != a.ID {
		writeErr(w, http.StatusBadRequest, "agent_id mismatch")
		return
	}
	hb := store.Heartbeat{AgentVersion: util.Trunc(req.AgentVersion, 64), RulesVersion: int64(req.RulesVersion), UptimeS: req.UptimeS,
		QueueDepth: req.QueueDepth, CPUPct: req.CPUPct, RSSBytes: req.RSSBytes, PolicyVersion: int64(req.PolicyVersion)}
	if err := s.Store.RecordHeartbeat(r.Context(), a.ID, clientIP(r), hb); err != nil {
		s.Log.Error("heartbeat", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	cmds, err := s.Store.ClaimCommands(r.Context(), a.ID, 20)
	if err != nil {
		s.Log.Error("claim commands", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]map[string]any, 0, len(cmds))
	for _, c := range cmds {
		out = append(out, map[string]any{"id": c.ID, "type": c.Type, "args": c.Args,
			"issued_at": c.IssuedAt.Format(time.RFC3339), "expires_at": c.ExpiresAt.Format(time.RFC3339)})
	}
	pol := s.Policy()
	resp := map[string]any{"policy_version": pol["version"], "rules_version": s.activeRulesVersion(r.Context()), "commands": out}
	if int64(req.PolicyVersion) != pol["version"].(int64) {
		resp["policy"] = pol // additive: lets agents pick up policy changes without another call
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request, a *store.Agent) {
	writeJSON(w, http.StatusOK, s.Policy())
}

// ---------- rules bundle ----------

func (s *Server) handleBundle(w http.ResponseWriter, r *http.Request, a *store.Agent) {
	ver, raw, err := s.Store.ActiveRules(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if cur := r.URL.Query().Get("current"); cur != "" {
		if n, err := strconv.ParseInt(cur, 10, 64); err == nil && n >= ver {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", `"`+strconv.FormatInt(ver, 10)+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// ---------- command results ----------

type resultReq struct {
	Status string `json:"status"`
	Output string `json:"output"`
}

func (s *Server) handleCommandResult(w http.ResponseWriter, r *http.Request, a *store.Agent) {
	id := r.PathValue("id")
	var req resultReq
	if !readJSON(w, r, 5<<20, false, &req) {
		return
	}
	status := strings.ToLower(req.Status)
	switch status {
	case "success", "failed":
	case "error", "failure":
		status = "failed"
	default:
		writeErr(w, http.StatusBadRequest, "status must be success or failed")
		return
	}
	c, err := s.Store.CompleteCommand(r.Context(), id, a.ID, status, util.Trunc(req.Output, 4<<20))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown command")
		return
	}
	if err != nil {
		s.Log.Error("complete command", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if status == "success" {
		switch c.Type {
		case "isolate_host":
			_ = s.Store.SetAgentIsolated(r.Context(), a.ID, true)
		case "release_host":
			_ = s.Store.SetAgentIsolated(r.Context(), a.ID, false)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

var _ = json.Marshal
