// Package sigma implements the Sigma subset in docs/CONTRACTS.md section 4.
package sigma

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Response is the optional (non-standard) response extension.
type Response struct {
	Action  string `yaml:"action"`
	MinMode string `yaml:"min_mode"`
}

type logsource struct {
	Category string `yaml:"category"`
	Product  string `yaml:"product"`
}

type ruleYAML struct {
	Title       string         `yaml:"title"`
	ID          string         `yaml:"id"`
	Status      string         `yaml:"status"`
	Description string         `yaml:"description"`
	Level       string         `yaml:"level"`
	Tags        []string       `yaml:"tags"`
	Logsource   logsource      `yaml:"logsource"`
	Detection   map[string]any `yaml:"detection"`
	Response    *Response      `yaml:"response"`
	ServerSide  bool           `yaml:"server_side"`
}

// Rule is a compiled Sigma rule.
type Rule struct {
	ID          string
	Title       string
	Status      string
	Description string
	Level       string
	Severity    int
	Tags        []string
	Mitre       []string
	Category    string
	Product     string
	ServerSide  bool
	Response    *Response

	sels map[string]*selection
	cond node
}

var levelSeverity = map[string]int{"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// categoryClass maps logsource.category to event class (and activity filter).
var categoryClass = map[string]struct{ class, activity string }{
	"process_creation":   {"process_activity", "launch"},
	"file_event":         {"file_activity", ""},
	"network_connection": {"network_activity", ""},
	"dns_query":          {"dns_activity", ""},
	"registry_set":       {"registry_activity", ""},
	"script":             {"script_activity", ""},
	"browser":            {"browser_activity", ""},
}

var mitreTag = regexp.MustCompile(`^attack\.(t\d{4}(?:\.\d{3})?)$`)

// Parse compiles a rule from YAML.
func Parse(data []byte) (*Rule, error) {
	var y ruleYAML
	if err := yaml.Unmarshal(data, &y); err != nil {
		return nil, fmt.Errorf("yaml: %w", err)
	}
	if y.Title == "" {
		return nil, fmt.Errorf("rule has no title")
	}
	lvl := strings.ToLower(y.Level)
	if lvl == "" {
		lvl = "medium"
	}
	sev, ok := levelSeverity[lvl]
	if !ok {
		return nil, fmt.Errorf("unknown level %q", y.Level)
	}
	r := &Rule{
		ID: y.ID, Title: y.Title, Status: y.Status, Description: y.Description, Level: lvl, Severity: sev,
		Tags: y.Tags, Category: strings.ToLower(y.Logsource.Category), Product: strings.ToLower(y.Logsource.Product),
		ServerSide: y.ServerSide, Response: y.Response,
	}
	if r.ID == "" {
		r.ID = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(y.Title), " ", "_"))
	}
	if r.Category != "" {
		if _, ok := categoryClass[r.Category]; !ok {
			return nil, fmt.Errorf("unsupported logsource category %q", r.Category)
		}
	}
	if r.Response != nil {
		switch r.Response.Action {
		case "kill_process", "quarantine_file", "block_network":
		default:
			return nil, fmt.Errorf("unsupported response action %q", r.Response.Action)
		}
	}
	for _, t := range y.Tags {
		if m := mitreTag.FindStringSubmatch(strings.ToLower(t)); m != nil {
			r.Mitre = append(r.Mitre, strings.ToUpper(m[1]))
		}
	}
	if y.Detection == nil {
		return nil, fmt.Errorf("rule has no detection")
	}
	condRaw, ok := y.Detection["condition"]
	if !ok {
		return nil, fmt.Errorf("detection has no condition")
	}
	condStr, ok := condRaw.(string)
	if !ok {
		// Sigma allows a list of conditions (OR). Join them.
		if l, isList := condRaw.([]any); isList {
			parts := make([]string, 0, len(l))
			for _, c := range l {
				parts = append(parts, fmt.Sprintf("(%v)", c))
			}
			condStr = strings.Join(parts, " or ")
		} else {
			return nil, fmt.Errorf("condition must be a string")
		}
	}
	r.sels = map[string]*selection{}
	for k, v := range y.Detection {
		if k == "condition" || k == "timeframe" {
			continue
		}
		s, err := compileSelection(k, v)
		if err != nil {
			return nil, fmt.Errorf("selection %s: %w", k, err)
		}
		r.sels[k] = s
	}
	n, err := parseCondition(condStr, r.sels)
	if err != nil {
		return nil, fmt.Errorf("condition: %w", err)
	}
	r.cond = n
	return r, nil
}

// AppliesTo reports whether the logsource matches the event envelope.
func (r *Rule) AppliesTo(class, activity, os string) bool {
	if r.Category != "" {
		c := categoryClass[r.Category]
		if c.class != class {
			return false
		}
		if c.activity != "" && c.activity != activity {
			return false
		}
	}
	if r.Product != "" && r.Product != os {
		return false
	}
	return true
}

// Matches evaluates the rule against a decoded event (generic JSON map).
// The caller is expected to have checked AppliesTo.
func (r *Rule) Matches(ev map[string]any) bool {
	cache := make(map[string]bool, len(r.sels))
	return r.cond.eval(&evalCtx{ev: ev, sels: r.sels, cache: cache})
}
