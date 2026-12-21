//! Sigma condition parser. Grammar (precedence `not` > `and` > `or`):
//!
//! ```text
//! expr    := and ("or" and)*
//! and     := unary ("and" unary)*
//! unary   := "not" unary | primary
//! primary := "(" expr ")" | QUANT "of" TARGET | IDENT
//! QUANT   := "1" | "any" | "all" | N
//! TARGET  := "them" | pattern with "*" wildcards
//! ```

use super::SigmaError;

#[derive(Debug, Clone, PartialEq)]
pub enum Cond {
    Sel(usize),
    Not(Box<Cond>),
    And(Vec<Cond>),
    Or(Vec<Cond>),
    /// At least `n` of the listed selections match.
    AtLeast(usize, Vec<usize>),
    All(Vec<usize>),
}

impl Cond {
    pub fn eval(&self, sel: &mut dyn FnMut(usize) -> bool) -> bool {
        match self {
            Cond::Sel(i) => sel(*i),
            Cond::Not(c) => !c.eval(sel),
            Cond::And(cs) => cs.iter().all(|c| c.eval(sel)),
            Cond::Or(cs) => cs.iter().any(|c| c.eval(sel)),
            Cond::AtLeast(n, ids) => {
                let mut hits = 0;
                for i in ids {
                    if sel(*i) {
                        hits += 1;
                        if hits >= *n {
                            return true;
                        }
                    }
                }
                false
            }
            Cond::All(ids) => ids.iter().all(|i| sel(*i)),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Of,
    Word(String),
}

fn tokenize(s: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<Tok>| {
        if cur.is_empty() {
            return;
        }
        let w = std::mem::take(cur);
        out.push(match w.to_ascii_lowercase().as_str() {
            "and" => Tok::And,
            "or" => Tok::Or,
            "not" => Tok::Not,
            "of" => Tok::Of,
            _ => Tok::Word(w),
        });
    };
    for c in s.chars() {
        match c {
            '(' | ')' => {
                flush(&mut cur, &mut out);
                out.push(if c == '(' { Tok::LParen } else { Tok::RParen });
            }
            c if c.is_whitespace() => flush(&mut cur, &mut out),
            c => cur.push(c),
        }
    }
    flush(&mut cur, &mut out);
    out
}

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    names: &'a [String],
}

/// Maximum nesting so hostile rules cannot overflow the stack.
const MAX_DEPTH: usize = 64;

pub fn parse(cond: &str, names: &[String]) -> Result<Cond, SigmaError> {
    if cond.contains('|') {
        return Err(SigmaError::new("aggregation conditions ('|') are not supported"));
    }
    let mut p = Parser { toks: tokenize(cond), pos: 0, names };
    if p.toks.is_empty() {
        return Err(SigmaError::new("empty condition"));
    }
    let c = p.expr(0)?;
    if p.pos != p.toks.len() {
        return Err(SigmaError::new(format!("unexpected token {:?} in condition", p.toks[p.pos])));
    }
    Ok(c)
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn expr(&mut self, depth: usize) -> Result<Cond, SigmaError> {
        if depth > MAX_DEPTH {
            return Err(SigmaError::new("condition nested too deeply"));
        }
        let mut terms = vec![self.and(depth)?];
        while self.peek() == Some(&Tok::Or) {
            self.pos += 1;
            terms.push(self.and(depth)?);
        }
        Ok(if terms.len() == 1 { terms.remove(0) } else { Cond::Or(terms) })
    }

    fn and(&mut self, depth: usize) -> Result<Cond, SigmaError> {
        let mut terms = vec![self.unary(depth)?];
        while self.peek() == Some(&Tok::And) {
            self.pos += 1;
            terms.push(self.unary(depth)?);
        }
        Ok(if terms.len() == 1 { terms.remove(0) } else { Cond::And(terms) })
    }

    fn unary(&mut self, depth: usize) -> Result<Cond, SigmaError> {
        if self.peek() == Some(&Tok::Not) {
            self.pos += 1;
            if depth > MAX_DEPTH {
                return Err(SigmaError::new("condition nested too deeply"));
            }
            return Ok(Cond::Not(Box::new(self.unary(depth + 1)?)));
        }
        self.primary(depth)
    }

    fn primary(&mut self, depth: usize) -> Result<Cond, SigmaError> {
        match self.next() {
            Some(Tok::LParen) => {
                let c = self.expr(depth + 1)?;
                match self.next() {
                    Some(Tok::RParen) => Ok(c),
                    _ => Err(SigmaError::new("missing ')' in condition")),
                }
            }
            Some(Tok::Word(w)) => {
                if self.peek() == Some(&Tok::Of) {
                    self.pos += 1;
                    let target = match self.next() {
                        Some(Tok::Word(t)) => t,
                        _ => return Err(SigmaError::new(format!("'{w} of' needs a target"))),
                    };
                    let ids = self.expand(&target)?;
                    let wl = w.to_ascii_lowercase();
                    if wl == "all" {
                        Ok(Cond::All(ids))
                    } else if wl == "any" {
                        Ok(Cond::AtLeast(1, ids))
                    } else {
                        let n: usize = w
                            .parse()
                            .map_err(|_| SigmaError::new(format!("bad quantifier '{w}' in condition")))?;
                        if n == 0 {
                            return Err(SigmaError::new("quantifier must be >= 1"));
                        }
                        Ok(Cond::AtLeast(n, ids))
                    }
                } else {
                    self.names
                        .iter()
                        .position(|n| *n == w)
                        .map(Cond::Sel)
                        .ok_or_else(|| SigmaError::new(format!("condition references unknown selection '{w}'")))
                }
            }
            other => Err(SigmaError::new(format!("unexpected {other:?} in condition"))),
        }
    }

    /// `them` = all selections except those starting with `_`; otherwise a
    /// wildcard pattern over selection names.
    fn expand(&self, target: &str) -> Result<Vec<usize>, SigmaError> {
        let ids: Vec<usize> = if target == "them" {
            (0..self.names.len()).filter(|i| !self.names[*i].starts_with('_')).collect()
        } else {
            (0..self.names.len()).filter(|i| name_glob(target, &self.names[*i])).collect()
        };
        if ids.is_empty() {
            return Err(SigmaError::new(format!("'{target}' matches no selection")));
        }
        Ok(ids)
    }
}

fn name_glob(pat: &str, name: &str) -> bool {
    match pat.split_once('*') {
        None => pat == name,
        Some((pre, rest)) => {
            if !name.starts_with(pre) {
                return false;
            }
            let tail = &name[pre.len()..];
            if rest.is_empty() {
                return true;
            }
            // Try every split point for the remaining pattern.
            (0..=tail.len()).filter(|i| tail.is_char_boundary(*i)).any(|i| name_glob(rest, &tail[i..]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn precedence_not_and_or() {
        let n = names(&["a", "b", "c"]);
        // a or b and not c  ==  a or (b and (not c))
        let c = parse("a or b and not c", &n).unwrap();
        assert_eq!(
            c,
            Cond::Or(vec![Cond::Sel(0), Cond::And(vec![Cond::Sel(1), Cond::Not(Box::new(Cond::Sel(2)))])])
        );
        let c = parse("(a or b) and not c", &n).unwrap();
        assert_eq!(
            c,
            Cond::And(vec![Cond::Or(vec![Cond::Sel(0), Cond::Sel(1)]), Cond::Not(Box::new(Cond::Sel(2)))])
        );
    }

    #[test]
    fn quantifiers() {
        let n = names(&["sel_a", "sel_b", "filter", "_hidden"]);
        assert_eq!(parse("1 of sel*", &n).unwrap(), Cond::AtLeast(1, vec![0, 1]));
        assert_eq!(parse("all of sel_*", &n).unwrap(), Cond::All(vec![0, 1]));
        assert_eq!(parse("all of them", &n).unwrap(), Cond::All(vec![0, 1, 2]));
        assert_eq!(parse("any of them", &n).unwrap(), Cond::AtLeast(1, vec![0, 1, 2]));
        assert!(parse("1 of nomatch*", &n).is_err());
        assert!(parse("1 of", &n).is_err());
        assert!(parse("sel_a and", &n).is_err());
        assert!(parse("(sel_a", &n).is_err());
        assert!(parse("unknown", &n).is_err());
        assert!(parse("sel_a | count() > 5", &n).is_err());
    }

    #[test]
    fn deep_nesting_is_rejected_not_crashing() {
        let n = names(&["a"]);
        let s = format!("{}a{}", "(".repeat(500), ")".repeat(500));
        assert!(parse(&s, &n).is_err());
        let s = format!("{}a", "not ".repeat(500));
        assert!(parse(&s, &n).is_err());
    }

    #[test]
    fn eval_counts() {
        let c = Cond::AtLeast(2, vec![0, 1, 2]);
        assert!(c.eval(&mut |i| i != 1));
        assert!(!c.eval(&mut |i| i == 1));
        assert!(name_glob("s*l*", "sel_x"));
        assert!(!name_glob("x*", "sel"));
    }
}
