package ai

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/andyredo/ai-edr/server/internal/store"
)

var ErrInvalidOutput = errors.New("model output failed schema validation")

// Triage is the validated alert triage result.
type Triage struct {
	Verdict            string   `json:"verdict"`
	Confidence         int      `json:"confidence"`
	Summary            string   `json:"summary"`
	Mitre              []string `json:"mitre"`
	RecommendedActions []string `json:"recommended_actions"`

	// Filled by the server, never by the model.
	Source    string     `json:"source"` // llm | heuristic
	Model     string     `json:"model,omitempty"`
	Heuristic *Heuristic `json:"heuristic,omitempty"`
	Advisory  string     `json:"advisory"`
}

const advisoryText = "AI output is advisory. No response action is executed automatically."

var (
	mitreRe    = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	verdictSet = map[string]bool{"malicious": true, "suspicious": true, "benign": true, "unknown": true}
	catSet     = map[string]bool{"downloader": true, "execution": true, "persistence": true, "credential_access": true,
		"defense_evasion": true, "discovery": true, "lateral_movement": true, "c2": true, "exfiltration": true,
		"ransomware": true, "reverse_shell": true, "obfuscation": true, "benign_admin": true, "other": true}
)

// extractJSON returns the outermost {...} of the model reply; models
// sometimes add prose or code fences despite instructions.
func extractJSON(s string) ([]byte, error) {
	i, j := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if i < 0 || j <= i {
		return nil, fmt.Errorf("%w: no JSON object", ErrInvalidOutput)
	}
	return []byte(s[i : j+1]), nil
}

func strictDecode(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidOutput, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data", ErrInvalidOutput)
	}
	return nil
}

func cleanList(name string, in []string, maxItems, maxLen int) ([]string, error) {
	if len(in) > maxItems {
		return nil, fmt.Errorf("%w: %s has too many items", ErrInvalidOutput, name)
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(Clean(s, 0))
		if s == "" {
			continue
		}
		if len(s) > maxLen {
			return nil, fmt.Errorf("%w: %s item too long", ErrInvalidOutput, name)
		}
		out = append(out, s)
	}
	return out, nil
}

// ParseTriage validates the model reply against the triage schema.
func ParseTriage(reply string) (*Triage, error) {
	raw, err := extractJSON(reply)
	if err != nil {
		return nil, err
	}
	var t struct {
		Verdict            *string  `json:"verdict"`
		Confidence         *int     `json:"confidence"`
		Summary            *string  `json:"summary"`
		Mitre              []string `json:"mitre"`
		RecommendedActions []string `json:"recommended_actions"`
	}
	if err := strictDecode(raw, &t); err != nil {
		return nil, err
	}
	if t.Verdict == nil || t.Confidence == nil || t.Summary == nil {
		return nil, fmt.Errorf("%w: missing required field", ErrInvalidOutput)
	}
	if !verdictSet[*t.Verdict] {
		return nil, fmt.Errorf("%w: bad verdict", ErrInvalidOutput)
	}
	if *t.Confidence < 0 || *t.Confidence > 100 {
		return nil, fmt.Errorf("%w: confidence out of range", ErrInvalidOutput)
	}
	sum := strings.TrimSpace(Clean(*t.Summary, 0))
	if sum == "" || len(sum) > 2000 {
		return nil, fmt.Errorf("%w: bad summary", ErrInvalidOutput)
	}
	mitre, err := cleanList("mitre", t.Mitre, 20, 16)
	if err != nil {
		return nil, err
	}
	for _, m := range mitre {
		if !mitreRe.MatchString(m) {
			return nil, fmt.Errorf("%w: bad mitre id", ErrInvalidOutput)
		}
	}
	acts, err := cleanList("recommended_actions", t.RecommendedActions, 10, 300)
	if err != nil {
		return nil, err
	}
	return &Triage{Verdict: *t.Verdict, Confidence: *t.Confidence, Summary: sum, Mitre: mitre, RecommendedActions: acts,
		Source: "llm", Advisory: advisoryText}, nil
}

// ScriptAnalysis is the validated script intent result.
type ScriptAnalysis struct {
	Verdict            string   `json:"verdict"`
	Score              int      `json:"score"` // 0-100 malicious intent
	Categories         []string `json:"categories"`
	Reasons            []string `json:"reasons"`
	DeobfuscationNotes string   `json:"deobfuscation_notes"`

	Source    string     `json:"source"`
	Model     string     `json:"model,omitempty"`
	Heuristic *Heuristic `json:"heuristic"`
	Advisory  string     `json:"advisory"`
}

func ParseScript(reply string) (*ScriptAnalysis, error) {
	raw, err := extractJSON(reply)
	if err != nil {
		return nil, err
	}
	var t struct {
		Verdict            *string  `json:"verdict"`
		Score              *int     `json:"score"`
		Categories         []string `json:"categories"`
		Reasons            []string `json:"reasons"`
		DeobfuscationNotes *string  `json:"deobfuscation_notes"`
	}
	if err := strictDecode(raw, &t); err != nil {
		return nil, err
	}
	if t.Verdict == nil || t.Score == nil || t.DeobfuscationNotes == nil {
		return nil, fmt.Errorf("%w: missing required field", ErrInvalidOutput)
	}
	if !verdictSet[*t.Verdict] || *t.Score < 0 || *t.Score > 100 {
		return nil, fmt.Errorf("%w: bad verdict or score", ErrInvalidOutput)
	}
	cats, err := cleanList("categories", t.Categories, 8, 32)
	if err != nil {
		return nil, err
	}
	for _, c := range cats {
		if !catSet[c] {
			return nil, fmt.Errorf("%w: unknown category", ErrInvalidOutput)
		}
	}
	reasons, err := cleanList("reasons", t.Reasons, 12, 300)
	if err != nil {
		return nil, err
	}
	notes := strings.TrimSpace(Clean(*t.DeobfuscationNotes, 0))
	if len(notes) > 3000 {
		return nil, fmt.Errorf("%w: notes too long", ErrInvalidOutput)
	}
	return &ScriptAnalysis{Verdict: *t.Verdict, Score: *t.Score, Categories: cats, Reasons: reasons, DeobfuscationNotes: notes,
		Source: "llm", Advisory: advisoryText}, nil
}

// HuntQuery is the validated natural-language hunt result: only the console
// search filter JSON, never SQL.
type HuntQuery struct {
	Filters     []store.QueryFilter `json:"filters"`
	Text        string              `json:"text,omitempty"`
	LookbackH   int                 `json:"lookback_hours"`
	Explanation string              `json:"explanation"`
}

func ParseHunt(reply string) (*HuntQuery, error) {
	raw, err := extractJSON(reply)
	if err != nil {
		return nil, err
	}
	var t struct {
		Filters     []store.QueryFilter `json:"filters"`
		Text        string              `json:"text"`
		LookbackH   *int                `json:"lookback_hours"`
		Explanation string              `json:"explanation"`
	}
	if err := strictDecode(raw, &t); err != nil {
		return nil, err
	}
	if t.LookbackH == nil || *t.LookbackH < 1 || *t.LookbackH > 24*31 {
		return nil, fmt.Errorf("%w: bad lookback_hours", ErrInvalidOutput)
	}
	h := &HuntQuery{Filters: t.Filters, Text: Clean(t.Text, 256), LookbackH: *t.LookbackH, Explanation: strings.TrimSpace(Clean(t.Explanation, 600))}
	// The same validator the console search uses: whitelisted fields/ops only.
	q := store.Query{Text: h.Text, Filters: h.Filters}
	if err := q.Normalize(timeNowForValidation()); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidOutput, err)
	}
	h.Filters = q.Filters
	if len(h.Filters) == 0 && h.Text == "" {
		return nil, fmt.Errorf("%w: empty query", ErrInvalidOutput)
	}
	return h, nil
}
