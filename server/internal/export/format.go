package export

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/andyredo/ai-edr/server/internal/model"
)

// payload renders an event in the requested JSON format ("raw" or "ocsf").
func payload(ev *model.Event, format string) json.RawMessage {
	if format == "ocsf" {
		b, _ := json.Marshal(ToOCSF(ev))
		return b
	}
	return json.RawMessage(ev.Raw)
}

// withTimestamp prepends an "@timestamp" key to a JSON object.
func withTimestamp(raw []byte, ts string) []byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '{' {
		return raw
	}
	out := make([]byte, 0, len(raw)+40)
	out = append(out, `{"@timestamp":`...)
	tb, _ := json.Marshal(ts)
	out = append(out, tb...)
	if len(bytes.TrimSpace(raw[1:])) > 1 { // non-empty object
		out = append(out, ',')
	}
	return append(out, raw[1:]...)
}

type ocsfClass struct {
	uid      int
	cat      int
	name     string
	activity map[string]int
}

var ocsfClasses = map[string]ocsfClass{
	"process_activity":  {1007, 1, "Process Activity", map[string]int{"launch": 1, "terminate": 2}},
	"file_activity":     {1001, 1, "File System Activity", map[string]int{"create": 1, "read": 2, "modify": 3, "delete": 4, "rename": 5, "open": 14}},
	"module_activity":   {1005, 1, "Module Activity", map[string]int{"load": 1}},
	"network_activity":  {4001, 4, "Network Activity", map[string]int{"connect": 1, "accept": 6}},
	"dns_activity":      {4003, 4, "DNS Activity", map[string]int{"query": 1}},
	"authentication":    {3002, 3, "Authentication", map[string]int{"logon": 1}},
	"registry_activity": {201002, 2, "Registry Value Activity", map[string]int{"create": 1, "modify": 3, "set": 3, "delete": 4}},
	"detection_finding": {2004, 2, "Detection Finding", map[string]int{"create": 1}},
}

var ocsfSeverity = [...]int{1, 2, 3, 4, 5} // informational..critical

func proc(p *model.Process) map[string]any {
	if p == nil {
		return nil
	}
	m := map[string]any{"pid": p.PID, "uid": p.UID, "name": p.Name, "cmd_line": p.CmdLine, "cwd": p.Cwd}
	f := map[string]any{"path": p.Path, "name": p.Name}
	if p.SHA256 != "" {
		f["hashes"] = []map[string]any{{"algorithm_id": 3, "algorithm": "SHA-256", "value": p.SHA256}}
	}
	m["file"] = f
	if p.User != "" {
		m["user"] = map[string]any{"name": p.User}
	}
	if p.StartTime != "" {
		m["created_time_dt"] = p.StartTime
	}
	return m
}

// ToOCSF maps an event onto an OCSF 1.1 style object. Classes without a
// native OCSF equivalent (script, browser, response) are emitted as Base
// Event (class_uid 0) with the original event preserved in "unmapped".
func ToOCSF(ev *model.Event) map[string]any {
	c, known := ocsfClasses[ev.Class]
	if !known {
		c = ocsfClass{0, 0, "Base Event", nil}
	}
	act := 99
	if a, ok := c.activity[ev.Activity]; ok {
		act = a
	}
	sev := 1
	if ev.Severity >= 0 && ev.Severity < len(ocsfSeverity) {
		sev = ocsfSeverity[ev.Severity]
	}
	m := map[string]any{
		"class_uid": c.uid, "class_name": c.name, "category_uid": c.cat,
		"activity_id": act, "activity_name": ev.Activity, "type_uid": c.uid*100 + act,
		"severity_id": sev, "time": ev.ParsedTime.UnixMilli(),
		"metadata": map[string]any{"version": "1.1.0", "uid": ev.ID, "product": map[string]any{"name": "ai-edr", "vendor_name": "ai-edr"}},
		"device":   map[string]any{"hostname": ev.Hostname, "uid": ev.AgentID, "os": map[string]any{"name": ev.OS}},
	}
	if p := proc(ev.Process); p != nil {
		m["process"] = p
	}
	actor := map[string]any{}
	if ev.Actor != nil {
		if p := proc(ev.Actor.Process); p != nil {
			actor["process"] = p
		}
		if ev.Actor.User != "" {
			actor["user"] = map[string]any{"name": ev.Actor.User}
		}
	}
	if len(actor) > 0 {
		m["actor"] = actor
	}
	if f := ev.File; f != nil {
		fm := map[string]any{"path": f.Path, "size": f.Size}
		if f.SHA256 != "" {
			fm["hashes"] = []map[string]any{{"algorithm_id": 3, "algorithm": "SHA-256", "value": f.SHA256}}
		}
		m["file"] = fm
	}
	if n := ev.Network; n != nil {
		m["src_endpoint"] = map[string]any{"ip": n.SrcIP, "port": n.SrcPort}
		m["dst_endpoint"] = map[string]any{"ip": n.DstIP, "port": n.DstPort, "hostname": n.Hostname}
		m["connection_info"] = map[string]any{"protocol_name": n.Protocol, "direction": n.Direction}
	}
	if d := ev.DNS; d != nil {
		m["query"] = map[string]any{"hostname": d.Query, "type": d.RType}
		if len(d.Answers) > 0 {
			ans := make([]map[string]any, len(d.Answers))
			for i, a := range d.Answers {
				ans[i] = map[string]any{"rdata": a}
			}
			m["answers"] = ans
		}
	}
	if r := ev.Registry; r != nil {
		m["reg_value"] = map[string]any{"name": r.ValueName, "path": r.Key, "data": r.Data}
	}
	if f := ev.Finding; f != nil {
		m["finding_info"] = map[string]any{"uid": f.RuleID, "title": f.RuleTitle, "analytic": map[string]any{"name": f.RuleID, "type": f.RuleSource},
			"attacks": mitreAttacks(f.Mitre), "related_events": f.RelatedEventIDs}
		m["confidence_score"] = f.Confidence
	}
	if !known || ev.Class == "script_activity" || ev.Class == "browser_activity" {
		m["unmapped"] = json.RawMessage(ev.Raw)
	}
	return m
}

func mitreAttacks(ids []string) []map[string]any {
	out := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		out = append(out, map[string]any{"technique": map[string]any{"uid": id}})
	}
	return out
}

// ---------- CEF ----------

var cefSeverity = [...]int{0, 3, 5, 8, 10}

func cefHeader(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `|`, `\|`).Replace(s)
	return stripCtl(s)
}

func cefExt(s string) string {
	return strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\n", `\n`, "\r", `\r`).Replace(stripCtlKeepNL(s))
}

func stripCtl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func stripCtlKeepNL(s string) string {
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n' && r != '\r') || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// ToCEF renders ArcSight CEF:0.
func ToCEF(ev *model.Event) string {
	sigID, name := ev.Class+":"+ev.Activity, ev.Class+" "+ev.Activity
	if ev.Finding != nil {
		sigID = ev.Finding.RuleID
		name = ev.Finding.RuleTitle
		if name == "" {
			name = ev.Finding.RuleID
		}
	}
	sev := cefSeverity[0]
	if ev.Severity >= 0 && ev.Severity < len(cefSeverity) {
		sev = cefSeverity[ev.Severity]
	}
	var ext []string
	add := func(k, v string) {
		if v != "" {
			ext = append(ext, k+"="+cefExt(v))
		}
	}
	add("rt", strconv.FormatInt(ev.ParsedTime.UnixMilli(), 10))
	add("dvchost", ev.Hostname)
	add("deviceExternalId", ev.AgentID)
	add("cat", ev.Class)
	add("act", ev.Activity)
	add("externalId", ev.ID)
	if p := ev.Process; p != nil {
		add("suser", p.User)
		add("sproc", p.Name)
		add("cs1Label", "cmdLine")
		add("cs1", p.CmdLine)
		add("fileHash", p.SHA256)
		add("filePath", p.Path)
	}
	if f := ev.File; f != nil {
		add("fname", f.Path)
		add("fileHash", f.SHA256)
	}
	if n := ev.Network; n != nil {
		add("src", n.SrcIP)
		add("dst", n.DstIP)
		if n.DstPort > 0 {
			add("dpt", strconv.Itoa(n.DstPort))
		}
		add("dhost", n.Hostname)
		add("proto", n.Protocol)
	}
	if d := ev.DNS; d != nil {
		add("dhost", d.Query)
	}
	if f := ev.Finding; f != nil {
		add("cs2Label", "mitre")
		add("cs2", strings.Join(f.Mitre, ","))
		add("cn1Label", "confidence")
		add("cn1", strconv.Itoa(f.Confidence))
	}
	return fmt.Sprintf("CEF:0|ai-edr|sentinel|1.0|%s|%s|%d|%s", cefHeader(sigID), cefHeader(name), sev, strings.Join(ext, " "))
}

// ---------- RFC 5424 ----------

var syslogSeverity = [...]int{6, 5, 4, 3, 2} // info, notice, warning, err, crit

func sdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(stripCtl(s))
}

func printableASCII(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 33 && r <= 126 {
			b.WriteRune(r)
		}
		if b.Len() >= max {
			break
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// SyslogLine builds an RFC 5424 message (without framing). format is "cef"
// or anything else for a JSON body.
func SyslogLine(ev *model.Event, format string, facility int) string {
	sev := 6
	if ev.Severity >= 0 && ev.Severity < len(syslogSeverity) {
		sev = syslogSeverity[ev.Severity]
	}
	if facility <= 0 || facility > 23 {
		facility = 1
	}
	var msg string
	if format == "cef" {
		msg = ToCEF(ev)
	} else {
		var buf bytes.Buffer
		if err := json.Compact(&buf, ev.Raw); err != nil {
			buf.Reset()
			buf.Write(ev.Raw)
		}
		msg = buf.String()
	}
	msg = strings.NewReplacer("\r", " ", "\n", " ").Replace(msg)
	ts := ev.ParsedTime.UTC().Format(time.RFC3339Nano)
	sd := fmt.Sprintf(`[edr@32473 agent_id="%s" class="%s" severity="%d"]`, sdEscape(ev.AgentID), sdEscape(ev.Class), ev.Severity)
	return fmt.Sprintf("<%d>1 %s %s ai-edr - %s %s %s", facility*8+sev, ts, printableASCII(ev.Hostname, 255), printableASCII(ev.Class, 32), sd, msg)
}
