// Package store holds the SQLite metadata store and telemetry sinks.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andyredo/ai-edr/server/internal/util"
	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

type Store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY, hostname TEXT, os TEXT, os_version TEXT, arch TEXT, agent_version TEXT,
  enrolled_at INTEGER, last_seen INTEGER, last_ip TEXT, status TEXT NOT NULL DEFAULT 'active',
  key_hash TEXT, cert_serial TEXT, rules_version INTEGER DEFAULT 0, policy_version INTEGER DEFAULT 0,
  queue_depth INTEGER DEFAULT 0, cpu_pct REAL DEFAULT 0, rss_bytes INTEGER DEFAULT 0, uptime_s INTEGER DEFAULT 0,
  isolated INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tokens (
  id TEXT PRIMARY KEY, hash TEXT UNIQUE NOT NULL, note TEXT, created_at INTEGER, expires_at INTEGER,
  max_uses INTEGER NOT NULL DEFAULT 1, uses INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS commands (
  id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, type TEXT NOT NULL, args TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL, issued_at INTEGER, expires_at INTEGER, delivered_at INTEGER, completed_at INTEGER,
  output TEXT DEFAULT '', issued_by TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS commands_agent ON commands(agent_id, status);
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY, created_at INTEGER, updated_at INTEGER, agent_id TEXT, hostname TEXT,
  rule_id TEXT, title TEXT, severity INTEGER, status TEXT NOT NULL DEFAULT 'open', source TEXT,
  mitre TEXT DEFAULT '[]', event_ids TEXT DEFAULT '[]', event_json TEXT DEFAULT '', process_uid TEXT DEFAULT '',
  sha256 TEXT DEFAULT '', summary TEXT DEFAULT '', ai_triage TEXT DEFAULT '', ai_at INTEGER DEFAULT 0, updated_by TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status, created_at);
CREATE INDEX IF NOT EXISTS alerts_agent ON alerts(agent_id, created_at);
CREATE TABLE IF NOT EXISTS rules_versions (
  version INTEGER PRIMARY KEY, signed_at TEXT, created_at INTEGER, sha256 TEXT,
  sigma_count INTEGER, yara_count INTEGER, uploaded_by TEXT, bundle TEXT NOT NULL
);
`

// Open opens (creating if needed) <dir>/edr.db.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return OpenPath(filepath.Join(dir, "edr.db"))
}

func OpenPath(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func ms(t time.Time) int64 { return t.UnixMilli() }
func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

// ---------- tokens ----------

type Token struct {
	ID        string    `json:"id"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxUses   int       `json:"max_uses"`
	Uses      int       `json:"uses"`
}

// CreateToken returns the plaintext token (only shown once; stored hashed).
func (s *Store) CreateToken(ctx context.Context, ttl time.Duration, maxUses int, note string) (string, Token, error) {
	plain := "edr_enr_" + util.RandomToken(32)
	now := time.Now()
	t := Token{ID: util.NewUUIDv4(), Note: note, CreatedAt: now, ExpiresAt: now.Add(ttl), MaxUses: maxUses}
	_, err := s.db.ExecContext(ctx, `INSERT INTO tokens(id,hash,note,created_at,expires_at,max_uses) VALUES(?,?,?,?,?,?)`,
		t.ID, util.SHA256Hex(plain), note, ms(now), ms(t.ExpiresAt), maxUses)
	return plain, t, err
}

// ConsumeToken atomically validates and uses one enrollment token.
func (s *Store) ConsumeToken(ctx context.Context, plain string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE tokens SET uses=uses+1 WHERE hash=? AND revoked=0 AND uses<max_uses AND expires_at>?`,
		util.SHA256Hex(plain), ms(time.Now()))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) ListTokens(ctx context.Context) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,note,created_at,expires_at,max_uses,uses FROM tokens ORDER BY created_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		var c, e int64
		if err := rows.Scan(&t.ID, &t.Note, &c, &e, &t.MaxUses, &t.Uses); err != nil {
			return nil, err
		}
		t.CreatedAt, t.ExpiresAt = fromMS(c), fromMS(e)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ---------- agents ----------

type Agent struct {
	ID            string    `json:"id"`
	Hostname      string    `json:"hostname"`
	OS            string    `json:"os"`
	OSVersion     string    `json:"os_version"`
	Arch          string    `json:"arch"`
	AgentVersion  string    `json:"agent_version"`
	EnrolledAt    time.Time `json:"enrolled_at"`
	LastSeen      time.Time `json:"last_seen"`
	LastIP        string    `json:"last_ip"`
	Status        string    `json:"status"`
	RulesVersion  int64     `json:"rules_version"`
	PolicyVersion int64     `json:"policy_version"`
	QueueDepth    int64     `json:"queue_depth"`
	CPUPct        float64   `json:"cpu_pct"`
	RSSBytes      int64     `json:"rss_bytes"`
	UptimeS       int64     `json:"uptime_s"`
	Isolated      bool      `json:"isolated"`
	KeyHash       string    `json:"-"`
	CertSerial    string    `json:"cert_serial,omitempty"`
}

const agentCols = `id,hostname,os,os_version,arch,agent_version,enrolled_at,last_seen,last_ip,status,key_hash,cert_serial,rules_version,policy_version,queue_depth,cpu_pct,rss_bytes,uptime_s,isolated`

func scanAgent(r interface{ Scan(...any) error }) (*Agent, error) {
	var a Agent
	var enr, seen int64
	var iso int
	var keyHash, serial, ip sql.NullString
	err := r.Scan(&a.ID, &a.Hostname, &a.OS, &a.OSVersion, &a.Arch, &a.AgentVersion, &enr, &seen, &ip, &a.Status, &keyHash, &serial,
		&a.RulesVersion, &a.PolicyVersion, &a.QueueDepth, &a.CPUPct, &a.RSSBytes, &a.UptimeS, &iso)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.EnrolledAt, a.LastSeen, a.Isolated = fromMS(enr), fromMS(seen), iso == 1
	a.KeyHash, a.CertSerial, a.LastIP = keyHash.String, serial.String, ip.String
	return &a, nil
}

func (s *Store) CreateAgent(ctx context.Context, a *Agent) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO agents(id,hostname,os,os_version,arch,agent_version,enrolled_at,last_seen,last_ip,status,key_hash,cert_serial)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, a.ID, a.Hostname, a.OS, a.OSVersion, a.Arch, a.AgentVersion, ms(a.EnrolledAt), ms(a.EnrolledAt), a.LastIP, "active", a.KeyHash, a.CertSerial)
	return err
}

func (s *Store) GetAgent(ctx context.Context, id string) (*Agent, error) {
	return scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id=?`, id))
}

func (s *Store) ListAgents(ctx context.Context, limit int) ([]*Agent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentCols+` FROM agents ORDER BY last_seen DESC LIMIT ?`, clamp(limit, 1, 1000, 200))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) TouchAgent(ctx context.Context, id, ip string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET last_seen=?, last_ip=? WHERE id=?`, ms(time.Now()), ip, id)
	return err
}

type Heartbeat struct {
	AgentVersion  string  `json:"agent_version"`
	RulesVersion  int64   `json:"rules_version"`
	UptimeS       int64   `json:"uptime_s"`
	QueueDepth    int64   `json:"queue_depth"`
	CPUPct        float64 `json:"cpu_pct"`
	RSSBytes      int64   `json:"rss_bytes"`
	PolicyVersion int64   `json:"policy_version"`
}

func (s *Store) RecordHeartbeat(ctx context.Context, id, ip string, h Heartbeat) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET last_seen=?, last_ip=?, agent_version=COALESCE(NULLIF(?,''),agent_version),
		rules_version=?, uptime_s=?, queue_depth=?, cpu_pct=?, rss_bytes=?, policy_version=? WHERE id=?`,
		ms(time.Now()), ip, h.AgentVersion, h.RulesVersion, h.UptimeS, h.QueueDepth, h.CPUPct, h.RSSBytes, h.PolicyVersion, id)
	return err
}

func (s *Store) SetAgentStatus(ctx context.Context, id, status string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET status=? WHERE id=?`, status, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetAgentIsolated(ctx context.Context, id string, v bool) error {
	n := 0
	if v {
		n = 1
	}
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET isolated=? WHERE id=?`, n, id)
	return err
}

// ---------- commands ----------

type Command struct {
	ID          string          `json:"id"`
	AgentID     string          `json:"agent_id,omitempty"`
	Type        string          `json:"type"`
	Args        json.RawMessage `json:"args"`
	Status      string          `json:"status,omitempty"`
	IssuedAt    time.Time       `json:"issued_at"`
	ExpiresAt   time.Time       `json:"expires_at"`
	DeliveredAt *time.Time      `json:"delivered_at,omitempty"`
	CompletedAt *time.Time      `json:"completed_at,omitempty"`
	Output      string          `json:"output,omitempty"`
	IssuedBy    string          `json:"issued_by,omitempty"`
}

func (s *Store) CreateCommand(ctx context.Context, c *Command) error {
	if len(c.Args) == 0 {
		c.Args = json.RawMessage(`{}`)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO commands(id,agent_id,type,args,status,issued_at,expires_at,issued_by) VALUES(?,?,?,?,?,?,?,?)`,
		c.ID, c.AgentID, c.Type, string(c.Args), "pending", ms(c.IssuedAt), ms(c.ExpiresAt), c.IssuedBy)
	c.Status = "pending"
	return err
}

func scanCommand(r interface{ Scan(...any) error }) (*Command, error) {
	var c Command
	var args string
	var iss, exp, del, comp int64
	err := r.Scan(&c.ID, &c.AgentID, &c.Type, &args, &c.Status, &iss, &exp, &del, &comp, &c.Output, &c.IssuedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.Args = json.RawMessage(args)
	c.IssuedAt, c.ExpiresAt = fromMS(iss), fromMS(exp)
	if del != 0 {
		t := fromMS(del)
		c.DeliveredAt = &t
	}
	if comp != 0 {
		t := fromMS(comp)
		c.CompletedAt = &t
	}
	return &c, nil
}

const cmdCols = `id,agent_id,type,args,status,issued_at,expires_at,COALESCE(delivered_at,0),COALESCE(completed_at,0),COALESCE(output,''),COALESCE(issued_by,'')`

func (s *Store) GetCommand(ctx context.Context, id string) (*Command, error) {
	return scanCommand(s.db.QueryRowContext(ctx, `SELECT `+cmdCols+` FROM commands WHERE id=?`, id))
}

func (s *Store) ListCommands(ctx context.Context, agentID string, limit int) ([]*Command, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cmdCols+` FROM commands WHERE agent_id=? ORDER BY issued_at DESC LIMIT ?`, agentID, clamp(limit, 1, 500, 50))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Command
	for rows.Next() {
		c, err := scanCommand(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ClaimCommands returns pending, unexpired commands for the agent and marks
// them delivered. Expired pending commands are marked expired.
func (s *Store) ClaimCommands(ctx context.Context, agentID string, max int) ([]*Command, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := ms(time.Now())
	if _, err := tx.ExecContext(ctx, `UPDATE commands SET status='expired' WHERE agent_id=? AND status IN ('pending','delivered') AND expires_at<=?`, agentID, now); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+cmdCols+` FROM commands WHERE agent_id=? AND status='pending' ORDER BY issued_at LIMIT ?`, agentID, max)
	if err != nil {
		return nil, err
	}
	var out []*Command
	for rows.Next() {
		c, err := scanCommand(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, c)
	}
	rows.Close()
	for _, c := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE commands SET status='delivered', delivered_at=? WHERE id=?`, now, c.ID); err != nil {
			return nil, err
		}
		c.Status = "delivered"
	}
	return out, tx.Commit()
}

// CompleteCommand records an agent result; only the owning agent may do so.
func (s *Store) CompleteCommand(ctx context.Context, id, agentID, status, output string) (*Command, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE commands SET status=?, output=?, completed_at=? WHERE id=? AND agent_id=? AND status IN ('delivered','pending')`,
		status, output, ms(time.Now()), id, agentID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return s.GetCommand(ctx, id)
}

// ---------- alerts ----------

type Alert struct {
	ID         string          `json:"id"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
	AgentID    string          `json:"agent_id"`
	Hostname   string          `json:"hostname"`
	RuleID     string          `json:"rule_id"`
	Title      string          `json:"title"`
	Severity   int             `json:"severity"`
	Status     string          `json:"status"`
	Source     string          `json:"source"` // agent | server | correlation
	Mitre      []string        `json:"mitre"`
	EventIDs   []string        `json:"event_ids"`
	EventJSON  json.RawMessage `json:"event,omitempty"`
	ProcessUID string          `json:"process_uid,omitempty"`
	SHA256     string          `json:"sha256,omitempty"`
	Summary    string          `json:"summary,omitempty"`
	AITriage   json.RawMessage `json:"ai_triage,omitempty"`
	AIAt       *time.Time      `json:"ai_at,omitempty"`
}

func (s *Store) InsertAlert(ctx context.Context, a *Alert) error {
	if a.ID == "" {
		a.ID = util.NewUUIDv7()
	}
	now := time.Now().UTC()
	a.CreatedAt, a.UpdatedAt, a.Status = now, now, "open"
	mitre, _ := json.Marshal(nz(a.Mitre))
	ids, _ := json.Marshal(nz(a.EventIDs))
	_, err := s.db.ExecContext(ctx, `INSERT INTO alerts(id,created_at,updated_at,agent_id,hostname,rule_id,title,severity,status,source,mitre,event_ids,event_json,process_uid,sha256,summary)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, a.ID, ms(now), ms(now), a.AgentID, a.Hostname, a.RuleID, a.Title, a.Severity, a.Status, a.Source,
		string(mitre), string(ids), string(a.EventJSON), a.ProcessUID, a.SHA256, a.Summary)
	return err
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

const alertCols = `id,created_at,updated_at,agent_id,hostname,rule_id,title,severity,status,source,mitre,event_ids,event_json,process_uid,sha256,summary,ai_triage,ai_at`

func scanAlert(r interface{ Scan(...any) error }) (*Alert, error) {
	var a Alert
	var c, u, aiAt int64
	var mitre, ids, ev, triage string
	err := r.Scan(&a.ID, &c, &u, &a.AgentID, &a.Hostname, &a.RuleID, &a.Title, &a.Severity, &a.Status, &a.Source, &mitre, &ids, &ev, &a.ProcessUID, &a.SHA256, &a.Summary, &triage, &aiAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.CreatedAt, a.UpdatedAt = fromMS(c), fromMS(u)
	_ = json.Unmarshal([]byte(mitre), &a.Mitre)
	_ = json.Unmarshal([]byte(ids), &a.EventIDs)
	if ev != "" {
		a.EventJSON = json.RawMessage(ev)
	}
	if triage != "" {
		a.AITriage = json.RawMessage(triage)
	}
	if aiAt != 0 {
		t := fromMS(aiAt)
		a.AIAt = &t
	}
	return &a, nil
}

func (s *Store) GetAlert(ctx context.Context, id string) (*Alert, error) {
	return scanAlert(s.db.QueryRowContext(ctx, `SELECT `+alertCols+` FROM alerts WHERE id=?`, id))
}

type AlertFilter struct {
	Status      string
	MinSeverity int
	AgentID     string
	Limit       int
}

func (s *Store) ListAlerts(ctx context.Context, f AlertFilter) ([]*Alert, error) {
	var where []string
	var args []any
	if f.Status != "" {
		where = append(where, "status=?")
		args = append(args, f.Status)
	}
	if f.MinSeverity > 0 {
		where = append(where, "severity>=?")
		args = append(args, f.MinSeverity)
	}
	if f.AgentID != "" {
		where = append(where, "agent_id=?")
		args = append(args, f.AgentID)
	}
	q := `SELECT ` + alertCols + ` FROM alerts`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, clamp(f.Limit, 1, 1000, 100))
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SetAlertStatus(ctx context.Context, id, status, by string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE alerts SET status=?, updated_at=?, updated_by=? WHERE id=?`, status, ms(time.Now()), by, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetAlertTriage(ctx context.Context, id string, triage json.RawMessage) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET ai_triage=?, ai_at=?, updated_at=? WHERE id=?`, string(triage), ms(time.Now()), ms(time.Now()), id)
	return err
}

// ---------- rule versions ----------

type RuleVersion struct {
	Version    int64     `json:"version"`
	SignedAt   string    `json:"signed_at"`
	CreatedAt  time.Time `json:"created_at"`
	SHA256     string    `json:"sha256"`
	SigmaCount int       `json:"sigma_count"`
	YaraCount  int       `json:"yara_count"`
	UploadedBy string    `json:"uploaded_by"`
}

func (s *Store) InsertRuleVersion(ctx context.Context, rv RuleVersion, bundle []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO rules_versions(version,signed_at,created_at,sha256,sigma_count,yara_count,uploaded_by,bundle) VALUES(?,?,?,?,?,?,?,?)`,
		rv.Version, rv.SignedAt, ms(time.Now()), util.SHA256Hex(string(bundle)), rv.SigmaCount, rv.YaraCount, rv.UploadedBy, string(bundle))
	return err
}

// ActiveRules returns the highest-version bundle (raw signed JSON).
func (s *Store) ActiveRules(ctx context.Context) (int64, []byte, error) {
	var v int64
	var b string
	err := s.db.QueryRowContext(ctx, `SELECT version,bundle FROM rules_versions ORDER BY version DESC LIMIT 1`).Scan(&v, &b)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, ErrNotFound
	}
	return v, []byte(b), err
}

func (s *Store) ListRuleVersions(ctx context.Context) ([]RuleVersion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version,signed_at,created_at,sha256,sigma_count,yara_count,uploaded_by FROM rules_versions ORDER BY version DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleVersion
	for rows.Next() {
		var r RuleVersion
		var c int64
		if err := rows.Scan(&r.Version, &r.SignedAt, &c, &r.SHA256, &r.SigmaCount, &r.YaraCount, &r.UploadedBy); err != nil {
			return nil, err
		}
		r.CreatedAt = fromMS(c)
		out = append(out, r)
	}
	return out, rows.Err()
}

func clamp(v, lo, hi, def int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

var _ = fmt.Sprintf
