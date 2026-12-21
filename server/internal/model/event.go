// Package model defines the event schema from docs/CONTRACTS.md section 2.
package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type Script struct {
	Interpreter    string `json:"interpreter,omitempty"`
	Path           string `json:"path,omitempty"`
	ContentSHA256  string `json:"content_sha256,omitempty"`
	ContentExcerpt string `json:"content_excerpt,omitempty"`
}

type Process struct {
	PID       int64    `json:"pid,omitempty"`
	PPID      int64    `json:"ppid,omitempty"`
	UID       string   `json:"uid,omitempty"`
	ParentUID string   `json:"parent_uid,omitempty"`
	Name      string   `json:"name,omitempty"`
	Path      string   `json:"path,omitempty"`
	CmdLine   string   `json:"cmd_line,omitempty"`
	Cwd       string   `json:"cwd,omitempty"`
	User      string   `json:"user,omitempty"`
	SHA256    string   `json:"sha256,omitempty"`
	Signer    string   `json:"signer,omitempty"`
	StartTime string   `json:"start_time,omitempty"`
	Lineage   []string `json:"lineage,omitempty"`
	Script    *Script  `json:"script,omitempty"`
	Integrity string   `json:"integrity,omitempty"`
}

type Actor struct {
	Process *Process `json:"process,omitempty"`
	User    string   `json:"user,omitempty"`
}

type File struct {
	Path       string `json:"path,omitempty"`
	TargetPath string `json:"target_path,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Size       int64  `json:"size,omitempty"`
}

type Network struct {
	Direction string `json:"direction,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	SrcIP     string `json:"src_ip,omitempty"`
	SrcPort   int    `json:"src_port,omitempty"`
	DstIP     string `json:"dst_ip,omitempty"`
	DstPort   int    `json:"dst_port,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
}

type DNS struct {
	Query   string   `json:"query,omitempty"`
	RType   string   `json:"rtype,omitempty"`
	Answers []string `json:"answers,omitempty"`
}

type Registry struct {
	Key       string `json:"key,omitempty"`
	ValueName string `json:"value_name,omitempty"`
	Data      string `json:"data,omitempty"`
}

type Module struct {
	Path   string `json:"path,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Signer string `json:"signer,omitempty"`
}

type Browser struct {
	Browser       string   `json:"browser,omitempty"`
	URL           string   `json:"url,omitempty"`
	Domain        string   `json:"domain,omitempty"`
	TabID         int64    `json:"tab_id,omitempty"`
	ExtensionID   string   `json:"extension_id,omitempty"`
	ExtensionName string   `json:"extension_name,omitempty"`
	Permissions   []string `json:"permissions,omitempty"`
}

type Finding struct {
	RuleID          string   `json:"rule_id,omitempty"`
	RuleTitle       string   `json:"rule_title,omitempty"`
	RuleSource      string   `json:"rule_source,omitempty"`
	Mitre           []string `json:"mitre,omitempty"`
	Confidence      int      `json:"confidence,omitempty"`
	RelatedEventIDs []string `json:"related_event_ids,omitempty"`
}

type Response struct {
	Action string `json:"action,omitempty"`
	Target string `json:"target,omitempty"`
	Status string `json:"status,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Event is one telemetry record. Raw keeps the original JSON bytes as sent
// by the agent so sinks and exporters never lose unknown fields.
type Event struct {
	ID       string    `json:"id"`
	Time     string    `json:"time"`
	AgentID  string    `json:"agent_id"`
	Hostname string    `json:"hostname"`
	OS       string    `json:"os"`
	Class    string    `json:"class"`
	Activity string    `json:"activity"`
	Severity int       `json:"severity"`
	Process  *Process  `json:"process,omitempty"`
	Actor    *Actor    `json:"actor,omitempty"`
	File     *File     `json:"file,omitempty"`
	Network  *Network  `json:"network,omitempty"`
	DNS      *DNS      `json:"dns,omitempty"`
	Registry *Registry `json:"registry,omitempty"`
	Module   *Module   `json:"module,omitempty"`
	Browser  *Browser  `json:"browser,omitempty"`
	Finding  *Finding  `json:"finding,omitempty"`
	Response *Response `json:"response,omitempty"`

	ParsedTime time.Time `json:"-"`
	Raw        []byte    `json:"-"`
}

var Classes = map[string]bool{
	"process_activity": true, "file_activity": true, "network_activity": true, "dns_activity": true,
	"module_activity": true, "registry_activity": true, "script_activity": true, "authentication": true,
	"browser_activity": true, "detection_finding": true, "response_action": true,
}

var Activities = map[string]bool{
	"launch": true, "terminate": true, "create": true, "modify": true, "delete": true, "rename": true,
	"read": true, "open": true, "connect": true, "accept": true, "query": true, "load": true, "set": true,
	"execute": true, "logon": true, "navigate": true, "download": true, "extension_install": true,
	"block": true, "kill": true, "quarantine": true, "isolate": true,
}

var OSes = map[string]bool{"linux": true, "windows": true, "macos": true}

// Field size caps (bytes).
const (
	MaxLineBytes  = 256 << 10
	maxShort      = 512
	maxPath       = 4096
	maxCmd        = 32 << 10
	maxExcerpt    = 8 << 10
	maxData       = 8 << 10
	maxListItems  = 64
	maxLineage    = 16
	maxClockSkewF = 24 * time.Hour
)

// Decode parses and validates one NDJSON line. agentID is the authenticated
// agent; events claiming another agent are rejected.
func Decode(line []byte, agentID string, now time.Time) (*Event, error) {
	if len(line) > MaxLineBytes {
		return nil, errors.New("event too large")
	}
	var ev Event
	if err := json.Unmarshal(line, &ev); err != nil {
		return nil, fmt.Errorf("invalid json: %v", err)
	}
	if err := ev.Validate(agentID, now); err != nil {
		return nil, err
	}
	ev.Raw = append([]byte(nil), line...)
	return &ev, nil
}

func chk(name, v string, max int) error {
	if len(v) > max {
		return fmt.Errorf("field %s exceeds %d bytes", name, max)
	}
	return nil
}

func chkList(name string, v []string, maxItems, maxLen int) error {
	if len(v) > maxItems {
		return fmt.Errorf("field %s has more than %d items", name, maxItems)
	}
	for _, s := range v {
		if len(s) > maxLen {
			return fmt.Errorf("field %s item exceeds %d bytes", name, maxLen)
		}
	}
	return nil
}

// Validate enforces structure and size caps.
func (e *Event) Validate(agentID string, now time.Time) error {
	if e.ID == "" || len(e.ID) > 64 {
		return errors.New("missing or oversized id")
	}
	t, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		return errors.New("invalid time")
	}
	if t.After(now.Add(maxClockSkewF)) {
		return errors.New("time too far in the future")
	}
	e.ParsedTime = t.UTC()
	if e.AgentID != agentID {
		return errors.New("agent_id mismatch")
	}
	if !OSes[e.OS] {
		return fmt.Errorf("unknown os %q", util(e.OS))
	}
	if !Classes[e.Class] {
		return fmt.Errorf("unknown class %q", util(e.Class))
	}
	if !Activities[e.Activity] {
		return fmt.Errorf("unknown activity %q", util(e.Activity))
	}
	if e.Severity < 0 || e.Severity > 4 {
		return errors.New("severity out of range")
	}
	if err := chk("hostname", e.Hostname, 255); err != nil {
		return err
	}
	if e.Process != nil {
		if err := e.Process.validate("process"); err != nil {
			return err
		}
	}
	if e.Actor != nil {
		if err := chk("actor.user", e.Actor.User, maxShort); err != nil {
			return err
		}
		if e.Actor.Process != nil {
			if err := e.Actor.Process.validate("actor.process"); err != nil {
				return err
			}
		}
	}
	if f := e.File; f != nil {
		if err := firstErr(chk("file.path", f.Path, maxPath), chk("file.target_path", f.TargetPath, maxPath), chk("file.sha256", f.SHA256, 128)); err != nil {
			return err
		}
	}
	if n := e.Network; n != nil {
		if err := firstErr(chk("network.direction", n.Direction, 32), chk("network.protocol", n.Protocol, 32),
			chk("network.src_ip", n.SrcIP, 64), chk("network.dst_ip", n.DstIP, 64), chk("network.hostname", n.Hostname, 1024)); err != nil {
			return err
		}
	}
	if d := e.DNS; d != nil {
		if err := firstErr(chk("dns.query", d.Query, 1024), chk("dns.rtype", d.RType, 32), chkList("dns.answers", d.Answers, maxListItems, 1024)); err != nil {
			return err
		}
	}
	if r := e.Registry; r != nil {
		if err := firstErr(chk("registry.key", r.Key, maxPath), chk("registry.value_name", r.ValueName, maxShort), chk("registry.data", r.Data, maxData)); err != nil {
			return err
		}
	}
	if m := e.Module; m != nil {
		if err := firstErr(chk("module.path", m.Path, maxPath), chk("module.sha256", m.SHA256, 128), chk("module.signer", m.Signer, maxShort)); err != nil {
			return err
		}
	}
	if b := e.Browser; b != nil {
		if err := firstErr(chk("browser.browser", b.Browser, 64), chk("browser.url", b.URL, maxPath), chk("browser.domain", b.Domain, 1024),
			chk("browser.extension_id", b.ExtensionID, 128), chk("browser.extension_name", b.ExtensionName, maxShort),
			chkList("browser.permissions", b.Permissions, maxListItems, 256)); err != nil {
			return err
		}
	}
	if f := e.Finding; f != nil {
		if err := firstErr(chk("finding.rule_id", f.RuleID, 256), chk("finding.rule_title", f.RuleTitle, 1024),
			chk("finding.rule_source", f.RuleSource, 16), chkList("finding.mitre", f.Mitre, 32, 32),
			chkList("finding.related_event_ids", f.RelatedEventIDs, maxListItems, 64)); err != nil {
			return err
		}
		if f.Confidence < 0 || f.Confidence > 100 {
			return errors.New("finding.confidence out of range")
		}
	}
	if r := e.Response; r != nil {
		if err := firstErr(chk("response.action", r.Action, 64), chk("response.target", r.Target, maxPath),
			chk("response.status", r.Status, 32), chk("response.reason", r.Reason, 1024)); err != nil {
			return err
		}
	}
	if e.Class == "detection_finding" && e.Finding == nil {
		return errors.New("detection_finding requires finding object")
	}
	return nil
}

func util(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func (p *Process) validate(prefix string) error {
	if err := firstErr(
		chk(prefix+".uid", p.UID, 128), chk(prefix+".parent_uid", p.ParentUID, 128), chk(prefix+".name", p.Name, maxShort),
		chk(prefix+".path", p.Path, maxPath), chk(prefix+".cmd_line", p.CmdLine, maxCmd), chk(prefix+".cwd", p.Cwd, maxPath),
		chk(prefix+".user", p.User, maxShort), chk(prefix+".sha256", p.SHA256, 128), chk(prefix+".signer", p.Signer, maxShort),
		chk(prefix+".start_time", p.StartTime, 64), chk(prefix+".integrity", p.Integrity, 16),
		chkList(prefix+".lineage", p.Lineage, maxLineage, 128)); err != nil {
		return err
	}
	if s := p.Script; s != nil {
		return firstErr(chk(prefix+".script.interpreter", s.Interpreter, 32), chk(prefix+".script.path", s.Path, maxPath),
			chk(prefix+".script.content_sha256", s.ContentSHA256, 128), chk(prefix+".script.content_excerpt", s.ContentExcerpt, maxExcerpt))
	}
	return nil
}

// Map returns the generic JSON form of the event (used by the Sigma engine).
func (e *Event) Map() map[string]any {
	var m map[string]any
	if len(e.Raw) > 0 {
		_ = json.Unmarshal(e.Raw, &m)
	}
	return m
}

// SHA256 returns the most relevant hash on the event, if any.
func (e *Event) SHA256() string {
	switch {
	case e.File != nil && e.File.SHA256 != "":
		return e.File.SHA256
	case e.Process != nil && e.Process.SHA256 != "":
		return e.Process.SHA256
	case e.Module != nil && e.Module.SHA256 != "":
		return e.Module.SHA256
	}
	return ""
}

// ProcessUID returns the acting process uid.
func (e *Event) ProcessUID() string {
	if e.Process != nil {
		return e.Process.UID
	}
	return ""
}
