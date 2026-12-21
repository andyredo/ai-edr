package sigma

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

type evalCtx struct {
	ev    map[string]any
	sels  map[string]*selection
	cache map[string]bool
}

func (c *evalCtx) sel(name string) bool {
	if v, ok := c.cache[name]; ok {
		return v
	}
	s := c.sels[name]
	v := s != nil && s.eval(c.ev)
	c.cache[name] = v
	return v
}

type node interface{ eval(*evalCtx) bool }

type (
	andNode struct{ l, r node }
	orNode  struct{ l, r node }
	notNode struct{ n node }
	refNode struct{ name string }
	ofNode  struct {
		all   bool
		names []string
	}
)

func (n andNode) eval(c *evalCtx) bool { return n.l.eval(c) && n.r.eval(c) }
func (n orNode) eval(c *evalCtx) bool  { return n.l.eval(c) || n.r.eval(c) }
func (n notNode) eval(c *evalCtx) bool { return !n.n.eval(c) }
func (n refNode) eval(c *evalCtx) bool { return c.sel(n.name) }
func (n ofNode) eval(c *evalCtx) bool {
	if len(n.names) == 0 {
		return false
	}
	for _, nm := range n.names {
		v := c.sel(nm)
		if n.all && !v {
			return false
		}
		if !n.all && v {
			return true
		}
	}
	return n.all
}

func tokenize(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case r == '(' || r == ')':
			flush()
			toks = append(toks, string(r))
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

type parser struct {
	toks []string
	pos  int
	sels map[string]*selection
}

func parseCondition(s string, sels map[string]*selection) (node, error) {
	p := &parser{toks: tokenize(s), sels: sels}
	if len(p.toks) == 0 {
		return nil, fmt.Errorf("empty condition")
	}
	n, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected token %q", p.toks[p.pos])
	}
	return n, nil
}

func (p *parser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *parser) or() (node, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.pos++
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		l = orNode{l, r}
	}
	return l, nil
}

func (p *parser) and() (node, error) {
	l, err := p.not()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.pos++
		r, err := p.not()
		if err != nil {
			return nil, err
		}
		l = andNode{l, r}
	}
	return l, nil
}

func (p *parser) not() (node, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.pos++
		n, err := p.not()
		if err != nil {
			return nil, err
		}
		return notNode{n}, nil
	}
	return p.atom()
}

func (p *parser) atom() (node, error) {
	t := p.peek()
	if t == "" {
		return nil, fmt.Errorf("unexpected end of condition")
	}
	if t == "(" {
		p.pos++
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing )")
		}
		p.pos++
		return n, nil
	}
	if t == "1" || strings.EqualFold(t, "all") {
		if p.pos+2 < len(p.toks) && strings.EqualFold(p.toks[p.pos+1], "of") {
			all := strings.EqualFold(t, "all")
			pat := p.toks[p.pos+2]
			p.pos += 3
			names := p.expand(pat)
			if len(names) == 0 {
				return nil, fmt.Errorf("pattern %q matches no selection", pat)
			}
			return ofNode{all: all, names: names}, nil
		}
		return nil, fmt.Errorf("malformed quantifier")
	}
	switch strings.ToLower(t) {
	case "and", "or", ")", "of":
		return nil, fmt.Errorf("unexpected %q", t)
	}
	if _, ok := p.sels[t]; !ok {
		return nil, fmt.Errorf("unknown selection %q", t)
	}
	p.pos++
	return refNode{t}, nil
}

func (p *parser) expand(pat string) []string {
	var names []string
	for n := range p.sels {
		if strings.EqualFold(pat, "them") {
			names = append(names, n)
			continue
		}
		if ok, _ := path.Match(pat, n); ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}
