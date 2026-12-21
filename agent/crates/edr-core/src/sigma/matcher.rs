//! Field matchers: modifiers, wildcards, case handling.

use regex::Regex;

use crate::event::{Event, FieldId, FieldValue};

use super::SigmaError;

/// Maps Sigma field aliases (contract section 4) to dotted event paths.
pub fn resolve_alias(field: &str) -> &str {
    match field {
        "Image" => "process.path",
        "CommandLine" => "process.cmd_line",
        "ParentImage" => "actor.process.path",
        "ParentCommandLine" => "actor.process.cmd_line",
        "User" => "process.user",
        "TargetFilename" => "file.path",
        "DestinationIp" => "network.dst_ip",
        "DestinationPort" => "network.dst_port",
        "DestinationHostname" => "network.hostname",
        "QueryName" => "dns.query",
        "ScriptBlockText" => "process.script.content_excerpt",
        "TargetObject" => "registry.key",
        "Hashes" | "sha256" => "process.sha256",
        other => other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
}

#[derive(Debug)]
enum StrMatcher {
    /// Needle is pre-lowercased when the matcher is case-insensitive.
    Plain(Op, String),
    Regex(Regex),
}

impl StrMatcher {
    fn is_match(&self, hay: &str) -> bool {
        match self {
            StrMatcher::Plain(Op::Equals, n) => hay == n,
            StrMatcher::Plain(Op::Contains, n) => hay.contains(n.as_str()),
            StrMatcher::Plain(Op::StartsWith, n) => hay.starts_with(n.as_str()),
            StrMatcher::Plain(Op::EndsWith, n) => hay.ends_with(n.as_str()),
            StrMatcher::Regex(r) => r.is_match(hay),
        }
    }
}

#[derive(Debug)]
enum Kind {
    /// `field|exists: true/false`
    Exists(bool),
    /// `field: null` - field absent or empty.
    IsNull,
    Strings { matchers: Vec<StrMatcher>, cased: bool, all: bool },
    Gt(f64),
    Lt(f64),
}

/// One `field|mods: values` entry of a selection.
#[derive(Debug)]
pub struct FieldMatcher {
    pub field_name: String,
    field: FieldId,
    kind: Kind,
}

/// A YAML scalar converted to the string form used for matching.
#[derive(Debug, Clone)]
pub enum Scalar {
    Null,
    Str(String),
}

pub fn scalar_from_yaml(v: &serde_norway::Value) -> Result<Scalar, SigmaError> {
    use serde_norway::Value as Y;
    Ok(match v {
        Y::Null => Scalar::Null,
        Y::Bool(b) => Scalar::Str(b.to_string()),
        Y::Number(n) => Scalar::Str(n.to_string()),
        Y::String(s) => Scalar::Str(s.clone()),
        Y::Tagged(t) => return scalar_from_yaml(&t.value),
        other => return Err(SigmaError::new(format!("unsupported value in selection: {other:?}"))),
    })
}

impl FieldMatcher {
    pub fn compile(spec: &str, values: &[Scalar]) -> Result<Self, SigmaError> {
        let mut parts = spec.split('|');
        let raw_field = parts.next().unwrap_or_default().trim();
        if raw_field.is_empty() {
            return Err(SigmaError::new(format!("empty field name in '{spec}'")));
        }
        let path = resolve_alias(raw_field);
        let field = FieldId::parse(path)
            .ok_or_else(|| SigmaError::new(format!("unknown field '{raw_field}' (path '{path}')")))?;

        let mut op = Op::Equals;
        let (mut re, mut all, mut cased, mut exists, mut gt, mut lt) = (false, false, false, false, false, false);
        for m in parts {
            match m.trim() {
                "contains" => op = Op::Contains,
                "startswith" => op = Op::StartsWith,
                "endswith" => op = Op::EndsWith,
                "re" => re = true,
                "all" => all = true,
                "cased" => cased = true,
                "exists" => exists = true,
                "gt" => gt = true,
                "lt" => lt = true,
                other => return Err(SigmaError::new(format!("unsupported modifier '{other}' on '{raw_field}'"))),
            }
        }
        if values.is_empty() {
            return Err(SigmaError::new(format!("no values for '{spec}'")));
        }

        let kind = if exists {
            match &values[0] {
                Scalar::Str(s) if s.eq_ignore_ascii_case("true") => Kind::Exists(true),
                Scalar::Str(s) if s.eq_ignore_ascii_case("false") => Kind::Exists(false),
                _ => return Err(SigmaError::new(format!("'{spec}' needs true or false"))),
            }
        } else if gt || lt {
            let n = match &values[0] {
                Scalar::Str(s) => s.trim().parse::<f64>().map_err(|_| SigmaError::new(format!("'{spec}' needs a number")))?,
                Scalar::Null => return Err(SigmaError::new(format!("'{spec}' needs a number"))),
            };
            if gt {
                Kind::Gt(n)
            } else {
                Kind::Lt(n)
            }
        } else if values.len() == 1 && matches!(values[0], Scalar::Null) {
            Kind::IsNull
        } else {
            let mut matchers = Vec::with_capacity(values.len());
            for v in values {
                let s = match v {
                    Scalar::Str(s) => s,
                    Scalar::Null => return Err(SigmaError::new(format!("null mixed with values in '{spec}'"))),
                };
                matchers.push(if re { compile_regex(s, cased)? } else { compile_plain(op, s, cased)? });
            }
            Kind::Strings { matchers, cased, all }
        };
        Ok(FieldMatcher { field_name: raw_field.to_string(), field, kind })
    }

    pub fn matches(&self, ev: &Event) -> bool {
        let v = self.field.get(ev);
        match &self.kind {
            Kind::Exists(want) => !v.is_missing() == *want,
            Kind::IsNull => v.is_missing(),
            Kind::Gt(n) => num_of(&v).is_some_and(|x| x > *n),
            Kind::Lt(n) => num_of(&v).is_some_and(|x| x < *n),
            Kind::Strings { matchers, cased, all } => match v {
                FieldValue::Missing => false,
                FieldValue::Str(s) => match_one(s, matchers, *cased, *all),
                FieldValue::Owned(s) => match_one(&s, matchers, *cased, *all),
                FieldValue::Int(i) => match_one(&i.to_string(), matchers, *cased, *all),
                // Array field: with `all`, every value must match some
                // element; otherwise any value matching any element.
                FieldValue::List(items) => {
                    if *all {
                        matchers.iter().all(|m| items.iter().any(|it| match_value(it, m, *cased)))
                    } else {
                        items.iter().any(|it| matchers.iter().any(|m| match_value(it, m, *cased)))
                    }
                }
            },
        }
    }
}

fn num_of(v: &FieldValue<'_>) -> Option<f64> {
    match v {
        FieldValue::Int(i) => Some(*i as f64),
        FieldValue::Str(s) => s.trim().parse().ok(),
        FieldValue::Owned(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn match_value(hay: &str, m: &StrMatcher, cased: bool) -> bool {
    if cased || matches!(m, StrMatcher::Regex(_)) {
        m.is_match(hay)
    } else {
        m.is_match(&hay.to_lowercase())
    }
}

fn match_one(hay: &str, matchers: &[StrMatcher], cased: bool, all: bool) -> bool {
    // Lowercase once for all plain matchers; regexes carry their own (?i).
    let lowered;
    let plain_hay: &str = if cased {
        hay
    } else {
        lowered = hay.to_lowercase();
        &lowered
    };
    let test = |m: &StrMatcher| match m {
        StrMatcher::Regex(r) => r.is_match(hay),
        StrMatcher::Plain(..) => m.is_match(plain_hay),
    };
    if all {
        matchers.iter().all(test)
    } else {
        matchers.iter().any(test)
    }
}

fn compile_regex(pattern: &str, cased: bool) -> Result<StrMatcher, SigmaError> {
    // Contract: matching is case-insensitive unless `cased`, including `re`.
    let full = if cased { pattern.to_string() } else { format!("(?i){pattern}") };
    regex::RegexBuilder::new(&full)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map(StrMatcher::Regex)
        .map_err(|e| SigmaError::new(format!("bad regex '{pattern}': {e}")))
}

#[derive(Debug, PartialEq)]
enum Piece {
    Lit(char),
    Star,
    Question,
}

/// Sigma value escaping: `\*`, `\?` and `\\` are literals; a backslash before
/// anything else is itself literal. Unescaped `*`/`?` are wildcards.
fn parse_wildcards(s: &str) -> Vec<Piece> {
    let mut out = Vec::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.peek() {
                Some('*') | Some('?') | Some('\\') => {
                    if let Some(n) = it.next() {
                        out.push(Piece::Lit(n));
                    }
                }
                _ => out.push(Piece::Lit('\\')),
            },
            '*' => out.push(Piece::Star),
            '?' => out.push(Piece::Question),
            c => out.push(Piece::Lit(c)),
        }
    }
    out
}

fn compile_plain(op: Op, value: &str, cased: bool) -> Result<StrMatcher, SigmaError> {
    let pieces = parse_wildcards(value);
    let has_wild = pieces.iter().any(|p| !matches!(p, Piece::Lit(_)));
    if !has_wild {
        let lit: String = pieces
            .iter()
            .map(|p| match p {
                Piece::Lit(c) => *c,
                _ => unreachable!("checked above"),
            })
            .collect();
        let lit = if cased { lit } else { lit.to_lowercase() };
        return Ok(StrMatcher::Plain(op, lit));
    }
    let mut re = String::with_capacity(value.len() + 16);
    re.push_str(if cased { "(?s)^" } else { "(?si)^" });
    if matches!(op, Op::Contains | Op::EndsWith) {
        re.push_str(".*");
    }
    let mut buf = [0u8; 4];
    for p in &pieces {
        match p {
            Piece::Star => re.push_str(".*"),
            Piece::Question => re.push('.'),
            Piece::Lit(c) => re.push_str(&regex::escape(c.encode_utf8(&mut buf))),
        }
    }
    if matches!(op, Op::Contains | Op::StartsWith) {
        re.push_str(".*");
    }
    re.push('$');
    regex::RegexBuilder::new(&re)
        .size_limit(1 << 20)
        .build()
        .map(StrMatcher::Regex)
        .map_err(|e| SigmaError::new(format!("bad wildcard '{value}': {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_escapes() {
        assert_eq!(parse_wildcards(r"a\*b"), vec![Piece::Lit('a'), Piece::Lit('*'), Piece::Lit('b')]);
        assert_eq!(parse_wildcards(r"\\\\"), vec![Piece::Lit('\\'), Piece::Lit('\\')]);
        assert_eq!(parse_wildcards(r"\x"), vec![Piece::Lit('\\'), Piece::Lit('x')]);
        assert_eq!(parse_wildcards("a?*"), vec![Piece::Lit('a'), Piece::Question, Piece::Star]);
    }
}
