// Package api implements the agent API (contract section 3) and the analyst
// console REST API.
package api

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"hash/fnv"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/andyredo/ai-edr/server/internal/ai"
	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/detect"
	"github.com/andyredo/ai-edr/server/internal/export"
	"github.com/andyredo/ai-edr/server/internal/pipeline"
	"github.com/andyredo/ai-edr/server/internal/pki"
	"github.com/andyredo/ai-edr/server/internal/store"
	"github.com/andyredo/ai-edr/server/web"
)

// Deps are the collaborators of the API.
type Deps struct {
	Cfg       *config.Config
	Store     *store.Store
	CA        *pki.CA
	Pipe      *pipeline.Pipeline
	Search    store.Searcher
	Detect    *detect.Engine
	AI        *ai.Service
	Export    *export.Manager
	Log       *slog.Logger
	RulesPub  ed25519.PublicKey
	RulesPriv ed25519.PrivateKey // optional
}

type Server struct {
	Deps
	events  *rateLimiter
	enroll  *rateLimiter
	console []consoleKey
}

func New(d Deps) *Server {
	c := d.Cfg.AgentAPI
	s := &Server{Deps: d, events: newRateLimiter(c.RateLimitRPS, c.RateLimitBurst)}
	epm := c.EnrollRatePerMin
	if epm <= 0 {
		epm = 30
	}
	s.enroll = newRateLimiter(float64(epm)/60.0, 5)
	s.console = loadConsoleKeys(d.Cfg.Console.APIKeys)
	return s
}

// Policy builds the policy object (contract section 3).
func (s *Server) Policy() map[string]any {
	p := s.Cfg.Policy
	allow := p.IsolationAllowlist
	if len(allow) == 0 {
		if u, err := url.Parse(s.Cfg.PublicURL); err == nil && u.Host != "" {
			h := u.Host
			if u.Port() == "" {
				if u.Scheme == "https" {
					h = net.JoinHostPort(u.Hostname(), "443")
				} else {
					h = net.JoinHostPort(u.Hostname(), "80")
				}
			}
			allow = []string{h}
		}
	}
	if allow == nil {
		allow = []string{}
	}
	body := map[string]any{
		"mode": p.Mode, "upload_interval_s": p.UploadIntervalS, "max_queue_mb": p.MaxQueueMB,
		"script_capture": p.ScriptCapture, "excerpt_bytes": p.ExcerptBytes,
		"exclusions":          map[string]any{"paths": nz(p.ExclusionPaths), "process_names": nz(p.ExclusionProcesses)},
		"isolation_allowlist": allow,
	}
	// version is derived from content so that any config change bumps it.
	b, _ := json.Marshal(body)
	h := fnv.New32a()
	h.Write(b)
	body["version"] = int64(h.Sum32())
	return body
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// AgentHandler serves /api/v1 agent routes. When includeConsole is true the
// console API and web UI share the same mux/listener.
func (s *Server) AgentHandler(includeConsole bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /api/v1/enroll", s.handleEnroll)
	mux.HandleFunc("POST /api/v1/events", s.agentAuth(s.handleEvents))
	mux.HandleFunc("POST /api/v1/heartbeat", s.agentAuth(s.handleHeartbeat))
	mux.HandleFunc("GET /api/v1/rules/bundle", s.agentAuth(s.handleBundle))
	mux.HandleFunc("GET /api/v1/policy", s.agentAuth(s.handlePolicy))
	mux.HandleFunc("POST /api/v1/commands/{id}/result", s.agentAuth(s.handleCommandResult))
	if includeConsole {
		s.mountConsole(mux)
	}
	return secureHeaders(mux)
}

// ConsoleHandler serves the console API and web UI on a dedicated listener.
func (s *Server) ConsoleHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	s.mountConsole(mux)
	return secureHeaders(mux)
}

func (s *Server) mountConsole(mux *http.ServeMux) {
	s.registerConsole(mux)
	mux.Handle("GET /", web.Handler())
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

// TLSConfig returns the agent listener TLS config: TLS 1.3 only, client
// certificates verified against the internal CA when presented.
func (s *Server) TLSConfig(serverCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    s.CA.Pool(),
	}
}

// NewHTTPServer wraps a handler with sane timeouts.
func NewHTTPServer(addr string, h http.Handler, tc *tls.Config) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h, TLSConfig: tc,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute,
		MaxHeaderBytes: 32 << 10,
	}
}
