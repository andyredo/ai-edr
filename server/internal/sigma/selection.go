package sigma

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// fieldAliases maps Sigma field names to event paths (contract section 4).
var fieldAliases = map[string]string{
	"image": "process.path", "commandline": "process.cmd_line", "parentimage": "actor.process.path",
	"parentcommandline": "actor.process.cmd_line", "user": "process.user", "targetfilename": "file.path",
	"destinationip": "network.dst_ip", "destinationport": "network.dst_port", "destinationhostname": "network.hostname",
	"queryname": "dns.query", "scriptblocktext": "process.script.content_excerpt", "targetobject": "registry.key",
	"hashes": "process.sha256", "sha256": "process.sha256",
}

type selection struct {
	alts [][]*fieldMatcher // OR of AND-groups
}

type matchKind int

const (
	kEquals matchKind = iota
	kContains
	kStartsWith
	kEndsWith
	kRegex
	kGT
	kGTE
	kLT
	kLTE
	kExists
)

type fieldMatcher struct {
	path   string
	kind   matchKind
	all    bool
	cased  bool
	pats   []string // lower-cased unless cased
	res    []*regexp.Regexp
	nums   []float64
	exists bool
	null   bool // matches empty/missing
}

func compileSelection(name string, v any) (*selection, error) {
	s := &selection{}
	switch t := v.(type) {
	case map[string]any:
		g, err := compileGroup(t)
		if err != nil {
			return nil, err
		}
		s.alts = append(s.alts, g)
	case map[any]any:
		m := map[string]any{}
		for k, vv := range t {
			m[fmt.Sprint(k)] = vv
		}
		g, err := compileGroup(m)
		if err != nil {
			return nil, err
		}
		s.alts = append(s.alts, g)
	case []any:
		for _, item := range t {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("keyword selections are not supported")
			}
			g, err := compileGroup(m)
			if err != nil {
				return nil, err
			}
			s.alts = append(s.alts, g)
		}
	default:
		return nil, fmt.Errorf("unsupported selection type %T", v)
	}
	if len(s.alts) == 0 {
		return nil, fmt.Errorf("empty selection")
	}
	return s, nil
}

func compileGroup(m map[string]any) ([]*fieldMatcher, error) {
	var out []*fieldMatcher
	for k, v := range m {
		fm, err := compileField(k, v)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", k, err)
		}
		out = append(out, fm)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty selection map")
	}
	return out, nil
}

func resolvePath(f string) string {
	if p, ok := fieldAliases[strings.ToLower(f)]; ok {
		return p
	}
	return f
}

func scalarString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

func compileField(key string, val any) (*fieldMatcher, error) {
	parts := strings.Split(key, "|")
	fm := &fieldMatcher{path: resolvePath(parts[0]), kind: kEquals}
	for _, mod := range parts[1:] {
		switch strings.ToLower(mod) {
		case "contains":
			fm.kind = kContains
		case "startswith":
			fm.kind = kStartsWith
		case "endswith":
			fm.kind = kEndsWith
		case "re":
			fm.kind = kRegex
		case "all":
			fm.all = true
		case "cased":
			fm.cased = true
		case "exists":
			fm.kind = kExists
		case "gt":
			fm.kind = kGT
		case "gte":
			fm.kind = kGTE
		case "lt":
			fm.kind = kLT
		case "lte":
			fm.kind = kLTE
		default:
			return nil, fmt.Errorf("unsupported modifier %q", mod)
		}
	}
	var vals []any
	if l, ok := val.([]any); ok {
		vals = l
	} else {
		vals = []any{val}
	}
	if fm.kind == kExists {
		if len(vals) != 1 {
			return nil, fmt.Errorf("exists takes one boolean")
		}
		b, ok := vals[0].(bool)
		if !ok {
			return nil, fmt.Errorf("exists takes a boolean")
		}
		fm.exists = b
		return fm, nil
	}
	for _, v := range vals {
		if v == nil {
			if fm.kind != kEquals {
				return nil, fmt.Errorf("null only valid for equality")
			}
			fm.null = true
			continue
		}
		s := scalarString(v)
		switch fm.kind {
		case kRegex:
			expr := s
			if !fm.cased {
				expr = "(?i)" + expr
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, err
			}
			fm.res = append(fm.res, re)
		case kGT, kGTE, kLT, kLTE:
			f, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return nil, fmt.Errorf("numeric modifier needs number, got %q", s)
			}
			fm.nums = append(fm.nums, f)
		default:
			if !fm.cased {
				s = strings.ToLower(s)
			}
			fm.pats = append(fm.pats, s)
		}
	}
	return fm, nil
}

// lookup resolves a dotted path, flattening arrays.
func lookup(ev map[string]any, path string) ([]any, bool) {
	cur := []any{ev}
	for _, seg := range strings.Split(path, ".") {
		var next []any
		for _, c := range cur {
			switch t := c.(type) {
			case map[string]any:
				if v, ok := t[seg]; ok {
					next = append(next, v)
				}
			case []any:
				for _, e := range t {
					if m, ok := e.(map[string]any); ok {
						if v, ok := m[seg]; ok {
							next = append(next, v)
						}
					}
				}
			}
		}
		if len(next) == 0 {
			return nil, false
		}
		cur = next
	}
	var flat []any
	for _, c := range cur {
		if l, ok := c.([]any); ok {
			flat = append(flat, l...)
		} else {
			flat = append(flat, c)
		}
	}
	return flat, true
}

func (fm *fieldMatcher) match(ev map[string]any) bool {
	vals, found := lookup(ev, fm.path)
	if fm.kind == kExists {
		return found == fm.exists
	}
	if !found {
		return fm.null
	}
	if fm.null {
		for _, v := range vals {
			if v == nil || scalarString(v) == "" {
				return true
			}
		}
	}
	switch fm.kind {
	case kGT, kGTE, kLT, kLTE:
		for _, v := range vals {
			f, ok := toFloat(v)
			if !ok {
				continue
			}
			for _, n := range fm.nums {
				if cmpNum(fm.kind, f, n) {
					return true
				}
			}
		}
		return false
	case kRegex:
		return fm.matchAll(len(fm.res), func(i int) bool {
			for _, v := range vals {
				if v != nil && fm.res[i].MatchString(scalarString(v)) {
					return true
				}
			}
			return false
		})
	default:
		strs := make([]string, 0, len(vals))
		for _, v := range vals {
			if v == nil {
				continue
			}
			s := scalarString(v)
			if !fm.cased {
				s = strings.ToLower(s)
			}
			strs = append(strs, s)
		}
		return fm.matchAll(len(fm.pats), func(i int) bool {
			p := fm.pats[i]
			for _, s := range strs {
				switch fm.kind {
				case kEquals:
					if wildEq(p, s) {
						return true
					}
				case kContains:
					if strings.Contains(s, p) {
						return true
					}
				case kStartsWith:
					if strings.HasPrefix(s, p) {
						return true
					}
				case kEndsWith:
					if strings.HasSuffix(s, p) {
						return true
					}
				}
			}
			return false
		})
	}
}

// matchAll applies OR (default) or AND (all modifier) across n patterns.
func (fm *fieldMatcher) matchAll(n int, f func(i int) bool) bool {
	if n == 0 {
		return false
	}
	if fm.all {
		for i := 0; i < n; i++ {
			if !f(i) {
				return false
			}
		}
		return true
	}
	for i := 0; i < n; i++ {
		if f(i) {
			return true
		}
	}
	return false
}

func toFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case string:
		f, err := strconv.ParseFloat(t, 64)
		if err != nil || math.IsNaN(f) {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

func cmpNum(k matchKind, a, b float64) bool {
	switch k {
	case kGT:
		return a > b
	case kGTE:
		return a >= b
	case kLT:
		return a < b
	case kLTE:
		return a <= b
	}
	return false
}

// wildEq compares with Sigma wildcards: * any run, ? single char, \ escapes.
func wildEq(pat, s string) bool {
	if !strings.ContainsAny(pat, "*?") {
		return pat == s
	}
	return wild([]rune(pat), []rune(s))
}

func wild(p, s []rune) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for len(p) > 0 && p[0] == '*' {
				p = p[1:]
			}
			if len(p) == 0 {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if wild(p, s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if len(s) == 0 {
				return false
			}
			p, s = p[1:], s[1:]
		case '\\':
			if len(p) > 1 && (p[1] == '*' || p[1] == '?' || p[1] == '\\') {
				p = p[1:]
			}
			fallthrough
		default:
			if len(s) == 0 || p[0] != s[0] {
				return false
			}
			p, s = p[1:], s[1:]
		}
	}
	return len(s) == 0
}

func (s *selection) eval(ev map[string]any) bool {
	for _, group := range s.alts {
		ok := true
		for _, fm := range group {
			if !fm.match(ev) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
