package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/andyredo/ai-edr/server/internal/model"
)

// ErrBackpressure is returned by sinks whose queue is full; the API turns it
// into 503 so agents retry from their disk queue.
var ErrBackpressure = errors.New("telemetry sink queue full")

// Sink persists telemetry.
type Sink interface {
	Write(ctx context.Context, evs []*model.Event) error
	Close() error
}

// Searcher runs analyst queries.
type Searcher interface {
	Search(ctx context.Context, q Query) ([]json.RawMessage, error)
}

// FieldSpec describes a searchable field: its ClickHouse column and its
// dotted JSON path (used by the file sink and the Sigma-style lookups).
type FieldSpec struct {
	Column  string
	Path    string
	Numeric bool
}

// SearchFields is the whitelist of fields usable in filters. Everything the
// AI hunt feature can produce must pass through this list.
var SearchFields = map[string]FieldSpec{
	"id":                 {"id", "id", false},
	"agent_id":           {"agent_id", "agent_id", false},
	"hostname":           {"hostname", "hostname", false},
	"os":                 {"os", "os", false},
	"class":              {"class", "class", false},
	"activity":           {"activity", "activity", false},
	"severity":           {"severity", "severity", true},
	"process.uid":        {"process_uid", "process.uid", false},
	"process.parent_uid": {"process_parent_uid", "process.parent_uid", false},
	"process.name":       {"process_name", "process.name", false},
	"process.path":       {"process_path", "process.path", false},
	"process.cmd_line":   {"process_cmd_line", "process.cmd_line", false},
	"process.user":       {"process_user", "process.user", false},
	"process.sha256":     {"process_sha256", "process.sha256", false},
	"file.path":          {"file_path", "file.path", false},
	"file.sha256":        {"file_sha256", "file.sha256", false},
	"network.dst_ip":     {"net_dst_ip", "network.dst_ip", false},
	"network.dst_port":   {"net_dst_port", "network.dst_port", true},
	"network.hostname":   {"net_hostname", "network.hostname", false},
	"dns.query":          {"dns_query", "dns.query", false},
	"registry.key":       {"registry_key", "registry.key", false},
	"browser.domain":     {"browser_domain", "browser.domain", false},
	"finding.rule_id":    {"rule_id", "finding.rule_id", false},
}

var searchOps = map[string]bool{"eq": true, "ne": true, "contains": true, "startswith": true, "endswith": true, "in": true, "gte": true, "lte": true}

// QueryFilter is one condition; this is also the JSON the AI hunt returns.
type QueryFilter struct {
	Field  string   `json:"field"`
	Op     string   `json:"op"`
	Value  string   `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
}

// Query is the console search request.
type Query struct {
	From    time.Time     `json:"from"`
	To      time.Time     `json:"to"`
	Text    string        `json:"text,omitempty"`
	Filters []QueryFilter `json:"filters,omitempty"`
	Limit   int           `json:"limit,omitempty"`
}

const (
	MaxQueryRange   = 31 * 24 * time.Hour
	MaxQueryFilters = 20
	MaxQueryLimit   = 1000
)

// Normalize validates the query and fills defaults.
func (q *Query) Normalize(now time.Time) error {
	if q.To.IsZero() {
		q.To = now
	}
	if q.From.IsZero() {
		q.From = q.To.Add(-24 * time.Hour)
	}
	if q.From.After(q.To) {
		return errors.New("from is after to")
	}
	if q.To.Sub(q.From) > MaxQueryRange {
		return fmt.Errorf("time range exceeds %d days", int(MaxQueryRange.Hours()/24))
	}
	if q.Limit <= 0 {
		q.Limit = 100
	}
	if q.Limit > MaxQueryLimit {
		q.Limit = MaxQueryLimit
	}
	if len(q.Text) > 256 {
		return errors.New("text too long")
	}
	if len(q.Filters) > MaxQueryFilters {
		return errors.New("too many filters")
	}
	for i := range q.Filters {
		f := &q.Filters[i]
		spec, ok := SearchFields[f.Field]
		if !ok {
			return fmt.Errorf("unknown filter field %q", f.Field)
		}
		f.Op = strings.ToLower(f.Op)
		if f.Op == "" {
			f.Op = "eq"
		}
		if !searchOps[f.Op] {
			return fmt.Errorf("unknown filter op %q", f.Op)
		}
		if len(f.Value) > 512 || len(f.Values) > 100 {
			return errors.New("filter value too large")
		}
		for _, v := range f.Values {
			if len(v) > 512 {
				return errors.New("filter value too large")
			}
		}
		if f.Op == "in" && len(f.Values) == 0 {
			return errors.New("op in requires values")
		}
		if spec.Numeric || f.Op == "gte" || f.Op == "lte" {
			if !spec.Numeric {
				return fmt.Errorf("op %s only valid on numeric fields", f.Op)
			}
			for _, v := range append([]string{f.Value}, f.Values...) {
				if v == "" {
					continue
				}
				if _, err := strconv.ParseInt(v, 10, 64); err != nil {
					return fmt.Errorf("field %s needs numeric value", f.Field)
				}
			}
		}
	}
	return nil
}

// matchEvent evaluates the filters on a decoded event map (file sink).
func (q *Query) matchEvent(m map[string]any, raw []byte) bool {
	if q.Text != "" && raw != nil && !strings.Contains(strings.ToLower(string(raw)), strings.ToLower(q.Text)) {
		return false
	}
	for _, f := range q.Filters {
		spec := SearchFields[f.Field]
		v := dig(m, spec.Path)
		if !matchFilter(f, spec, v) {
			return false
		}
	}
	return true
}

func dig(m map[string]any, path string) string {
	var cur any = m
	for _, seg := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[seg]
	}
	switch t := cur.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case nil:
		return ""
	}
	return ""
}

func matchFilter(f QueryFilter, spec FieldSpec, v string) bool {
	lv := strings.ToLower(v)
	lw := strings.ToLower(f.Value)
	switch f.Op {
	case "eq":
		return lv == lw
	case "ne":
		return lv != lw
	case "contains":
		return strings.Contains(lv, lw)
	case "startswith":
		return strings.HasPrefix(lv, lw)
	case "endswith":
		return strings.HasSuffix(lv, lw)
	case "in":
		for _, x := range f.Values {
			if lv == strings.ToLower(x) {
				return true
			}
		}
		return false
	case "gte", "lte":
		a, err1 := strconv.ParseInt(v, 10, 64)
		b, err2 := strconv.ParseInt(f.Value, 10, 64)
		if err1 != nil || err2 != nil {
			return false
		}
		if f.Op == "gte" {
			return a >= b
		}
		return a <= b
	}
	return false
}
