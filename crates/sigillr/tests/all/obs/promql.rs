//! PromQL extraction (FTR-007 T1): the metric names, `__name__` regexes and label names a query
//! reads. A tokenizer with a bracket stack and a small precedence walk over the bracket tree, not
//! a full PromQL parser: it only needs to know which metric each label is read from.
//!
//! Label attribution follows the Design's rules: matcher labels go to the selector's metric;
//! `by (…)` and `without (…)` labels go to every metric whose labels reach the aggregation's
//! argument; `on (…)` labels go to both sides of the binary operator. Where a binary operator
//! narrows where labels come from, the walk follows it: `and` and `unless` keep the left side's
//! labels, and `group_left (G)` takes the labels `G` from the right side (the left side for
//! `group_right`), which must carry them. This is what lets a `target_info` join read
//! `service_version` from `target_info` rather than from the joined metric (decision Q-3).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// What a query reads.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PromRefs {
    /// Metric names, from selectors and `__name__="…"` matchers.
    pub metrics: BTreeSet<String>,
    /// `__name__=~"…"` regexes.
    pub name_regexes: Vec<String>,
    /// For each metric, the label names it is read with.
    pub labels: BTreeMap<String, BTreeSet<String>>,
}

/// A query the extractor cannot read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractError {
    /// The byte offset in the query.
    pub at: usize,
    /// Why.
    pub reason: &'static str,
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at byte {}: {}", self.at, self.reason)
    }
}

/// The words that are never metric names.
const KEYWORDS: &[&str] = &[
    "by",
    "without",
    "on",
    "ignoring",
    "group_left",
    "group_right",
    "bool",
    "offset",
    "and",
    "or",
    "unless",
    "atan2",
];

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Num,
    Str(String),
    Op(&'static str),
    Comma,
    At,
}

#[derive(Debug, Clone)]
enum Node {
    Tok(Tok, usize),
    /// `(…)` or `{…}`, with the byte offset of the opening bracket.
    Group(char, Vec<Node>, usize),
}

const OPS: &[&str] = &[
    "==", "!=", "<=", ">=", "=~", "!~", "+", "-", "*", "/", "%", "^", "<", ">", "=",
];

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b':'
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b':'
}

/// Splits `expr` into a bracket tree; strings are kept as tokens, `[…]` ranges dropped.
fn tree(expr: &str) -> Result<Vec<Node>, ExtractError> {
    let b = expr.as_bytes();
    let mut stack: Vec<(char, Vec<Node>, usize)> = vec![(' ', Vec::new(), 0)];
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let push = |stack: &mut Vec<(char, Vec<Node>, usize)>, t: Tok, at: usize| {
            if let Some(top) = stack.last_mut() {
                top.1.push(Node::Tok(t, at));
            }
        };
        match c {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' | b'\'' | b'`' => {
                let start = i;
                let mut s = Vec::new();
                i += 1;
                loop {
                    let Some(&d) = b.get(i) else {
                        return Err(ExtractError {
                            at: start,
                            reason: "unterminated string",
                        });
                    };
                    if d == c {
                        i += 1;
                        break;
                    }
                    if d == b'\\' && c != b'`' {
                        let Some(&e) = b.get(i + 1) else {
                            return Err(ExtractError {
                                at: start,
                                reason: "unterminated string",
                            });
                        };
                        s.push(e);
                        i += 2;
                        continue;
                    }
                    s.push(d);
                    i += 1;
                }
                push(
                    &mut stack,
                    Tok::Str(String::from_utf8_lossy(&s).into_owned()),
                    start,
                );
            }
            b'[' => {
                let start = i;
                while i < b.len() && b[i] != b']' {
                    if b[i] == b'[' && i != start {
                        return Err(ExtractError {
                            at: i,
                            reason: "unbalanced bracket",
                        });
                    }
                    i += 1;
                }
                if i == b.len() {
                    return Err(ExtractError {
                        at: start,
                        reason: "unbalanced bracket",
                    });
                }
                i += 1;
            }
            b']' => {
                return Err(ExtractError {
                    at: i,
                    reason: "unbalanced bracket",
                });
            }
            b'(' | b'{' => {
                stack.push((c as char, Vec::new(), i));
                i += 1;
            }
            b')' | b'}' => {
                let want = if c == b')' { '(' } else { '{' };
                if stack.len() < 2 || stack.last().map(|t| t.0) != Some(want) {
                    return Err(ExtractError {
                        at: i,
                        reason: "unbalanced bracket",
                    });
                }
                let (open, items, at) = stack.pop().expect("checked");
                if let Some(top) = stack.last_mut() {
                    top.1.push(Node::Group(open, items, at));
                }
                i += 1;
            }
            b',' => {
                push(&mut stack, Tok::Comma, i);
                i += 1;
            }
            b'@' => {
                push(&mut stack, Tok::At, i);
                i += 1;
            }
            _ if c.is_ascii_digit()
                || (c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit)) =>
            {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || b[i] == b'_')
                {
                    i += 1;
                }
                push(&mut stack, Tok::Num, start);
            }
            _ if is_ident_start(c) => {
                let start = i;
                while i < b.len() && is_ident_char(b[i]) {
                    i += 1;
                }
                let word = &expr[start..i];
                let t = if word.eq_ignore_ascii_case("inf") || word.eq_ignore_ascii_case("nan") {
                    Tok::Num
                } else {
                    Tok::Ident(word.to_owned())
                };
                push(&mut stack, t, start);
            }
            _ => {
                let rest = &expr[i..];
                let Some(op) = OPS.iter().find(|o| rest.starts_with(**o)) else {
                    return Err(ExtractError {
                        at: i,
                        reason: "unexpected character",
                    });
                };
                push(&mut stack, Tok::Op(op), i);
                i += op.len();
            }
        }
    }
    if stack.len() != 1 {
        let at = stack.last().map_or(0, |t| t.2);
        return Err(ExtractError {
            at,
            reason: "unbalanced bracket",
        });
    }
    Ok(stack.pop().map(|t| t.1).unwrap_or_default())
}

/// Which metrics a value's labels come from: `default` for any label, `over` for the labels a
/// `group_left`/`group_right` join takes from the other side.
#[derive(Debug, Default, Clone)]
struct Src {
    default: BTreeSet<String>,
    over: BTreeMap<String, BTreeSet<String>>,
}

impl Src {
    fn metric(name: &str) -> Src {
        Src {
            default: BTreeSet::from([name.to_owned()]),
            over: BTreeMap::new(),
        }
    }

    fn is_scalar(&self) -> bool {
        self.default.is_empty() && self.over.is_empty()
    }

    fn of(&self, label: &str) -> BTreeSet<String> {
        self.over
            .get(label)
            .cloned()
            .unwrap_or_else(|| self.default.clone())
    }

    fn union(a: Src, b: Src) -> Src {
        let keys: BTreeSet<String> = a.over.keys().chain(b.over.keys()).cloned().collect();
        let over = keys
            .into_iter()
            .map(|k| {
                let mut v = a.of(&k);
                v.extend(b.of(&k));
                (k, v)
            })
            .collect();
        let mut default = a.default;
        default.extend(b.default);
        Src { default, over }
    }
}

struct Walk {
    refs: PromRefs,
}

impl Walk {
    fn require(&mut self, src: &Src, labels: &[String]) {
        for l in labels {
            for m in src.of(l) {
                self.refs.labels.entry(m).or_default().insert(l.clone());
            }
        }
    }

    /// The label names of a `by (…)`-style list.
    fn label_list(items: &[Node]) -> Result<Vec<String>, ExtractError> {
        let mut out = Vec::new();
        for n in items {
            match n {
                Node::Tok(Tok::Ident(s), _) => out.push(s.clone()),
                Node::Tok(Tok::Str(s), _) => out.push(s.clone()),
                Node::Tok(Tok::Comma, _) => {}
                Node::Tok(_, at) | Node::Group(_, _, at) => {
                    return Err(ExtractError {
                        at: *at,
                        reason: "unexpected token in a label list",
                    });
                }
            }
        }
        Ok(out)
    }

    /// The matchers of a `{…}` selector, for `owner` (or the `__name__` matcher's metric).
    fn selector(&mut self, owner: Option<&str>, items: &[Node]) -> Result<Src, ExtractError> {
        let mut labels = Vec::new();
        let mut name = owner.map(str::to_owned);
        let mut k = 0;
        while k < items.len() {
            match &items[k] {
                Node::Tok(Tok::Comma, _) => k += 1,
                Node::Tok(Tok::Ident(l), at) | Node::Tok(Tok::Str(l), at) => {
                    let (Some(Node::Tok(Tok::Op(op), _)), Some(Node::Tok(Tok::Str(v), _))) =
                        (items.get(k + 1), items.get(k + 2))
                    else {
                        return Err(ExtractError {
                            at: *at,
                            reason: "a matcher is not `label op \"value\"`",
                        });
                    };
                    if !matches!(*op, "=" | "!=" | "=~" | "!~") {
                        return Err(ExtractError {
                            at: *at,
                            reason: "a matcher is not `label op \"value\"`",
                        });
                    }
                    if l == "__name__" {
                        match *op {
                            "=" => {
                                self.refs.metrics.insert(v.clone());
                                name = Some(v.clone());
                            }
                            "=~" => self.refs.name_regexes.push(v.clone()),
                            _ => {}
                        }
                    } else {
                        labels.push(l.clone());
                    }
                    k += 3;
                }
                Node::Tok(_, at) | Node::Group(_, _, at) => {
                    return Err(ExtractError {
                        at: *at,
                        reason: "unexpected token in a selector",
                    });
                }
            }
        }
        let src = name.as_deref().map(Src::metric).unwrap_or_default();
        self.require(&src, &labels);
        Ok(src)
    }
}

/// A parser over one level of the bracket tree.
struct Level<'a> {
    nodes: &'a [Node],
    pos: usize,
}

fn binary_prec(n: &Node) -> Option<(u8, &'static str)> {
    match n {
        Node::Tok(Tok::Op(op), _) => match *op {
            "^" => Some((6, *op)),
            "*" | "/" | "%" => Some((5, *op)),
            "+" | "-" => Some((4, *op)),
            "==" | "!=" | "<=" | ">=" | "<" | ">" => Some((3, *op)),
            _ => None,
        },
        Node::Tok(Tok::Ident(w), _) => match w.as_str() {
            "atan2" => Some((5, "atan2")),
            "and" => Some((2, "and")),
            "unless" => Some((2, "unless")),
            "or" => Some((1, "or")),
            _ => None,
        },
        _ => None,
    }
}

fn at_of(n: Option<&Node>, fallback: usize) -> usize {
    match n {
        Some(Node::Tok(_, at) | Node::Group(_, _, at)) => *at,
        None => fallback,
    }
}

impl<'a> Level<'a> {
    fn peek(&self) -> Option<&'a Node> {
        self.nodes.get(self.pos)
    }

    fn peek_at(&self, k: usize) -> Option<&'a Node> {
        self.nodes.get(self.pos + k)
    }

    fn end_at(&self) -> usize {
        at_of(self.nodes.last(), 0)
    }

    fn ident(&self, k: usize) -> Option<&'a str> {
        match self.peek_at(k) {
            Some(Node::Tok(Tok::Ident(w), _)) => Some(w.as_str()),
            _ => None,
        }
    }

    fn paren(&self, k: usize) -> Option<&'a [Node]> {
        match self.peek_at(k) {
            Some(Node::Group('(', items, _)) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn expr(&mut self, w: &mut Walk, min: u8) -> Result<Src, ExtractError> {
        let mut lhs = self.unary(w)?;
        while let Some(n) = self.peek() {
            let Some((prec, op)) = binary_prec(n) else {
                break;
            };
            if prec < min {
                break;
            }
            self.pos += 1;
            if self.ident(0) == Some("bool") {
                self.pos += 1;
            }
            let mut on: Option<Vec<String>> = None;
            if let Some(m @ ("on" | "ignoring")) = self.ident(0) {
                let items = self.paren(1).ok_or(ExtractError {
                    at: at_of(self.peek(), self.end_at()),
                    reason: "`on` or `ignoring` without a label list",
                })?;
                let labels = Walk::label_list(items)?;
                if m == "on" {
                    on = Some(labels);
                }
                self.pos += 2;
            }
            let mut group: Option<(bool, Vec<String>)> = None;
            if let Some(g @ ("group_left" | "group_right")) = self.ident(0) {
                self.pos += 1;
                let labels = match self.paren(0) {
                    Some(items) => {
                        self.pos += 1;
                        Walk::label_list(items)?
                    }
                    None => Vec::new(),
                };
                group = Some((g == "group_left", labels));
            }
            let next = if op == "^" { prec } else { prec + 1 };
            let rhs = self.expr(w, next)?;
            if let Some(on) = &on {
                w.require(&lhs, on);
                w.require(&rhs, on);
            }
            lhs = match (op, group) {
                ("and" | "unless", _) => lhs,
                ("or", _) => Src::union(lhs, rhs),
                (_, Some((left, labels))) => {
                    let (many, one) = if left { (lhs, rhs) } else { (rhs, lhs) };
                    w.require(&one, &labels);
                    let mut out = many;
                    for l in labels {
                        out.over.insert(l.clone(), one.of(&l));
                    }
                    out
                }
                _ if lhs.is_scalar() => rhs,
                _ if rhs.is_scalar() => lhs,
                _ => Src::union(lhs, rhs),
            };
        }
        Ok(lhs)
    }

    fn unary(&mut self, w: &mut Walk) -> Result<Src, ExtractError> {
        if let Some(Node::Tok(Tok::Op("+" | "-"), _)) = self.peek() {
            self.pos += 1;
            return self.unary(w);
        }
        let src = self.primary(w)?;
        // Postfix modifiers: `offset <duration>` and `@ <time>`.
        loop {
            match self.peek() {
                Some(Node::Tok(Tok::Ident(o), _)) if o == "offset" => {
                    self.pos += 1;
                    if let Some(Node::Tok(Tok::Op("-"), _)) = self.peek() {
                        self.pos += 1;
                    }
                    self.pos += 1;
                }
                Some(Node::Tok(Tok::At, _)) => {
                    self.pos += 1;
                    if self.ident(0).is_some() && self.paren(1).is_some() {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                _ => return Ok(src),
            }
        }
    }

    fn primary(&mut self, w: &mut Walk) -> Result<Src, ExtractError> {
        let fallback = self.end_at();
        let Some(n) = self.peek() else {
            return Err(ExtractError {
                at: fallback,
                reason: "an operand is missing",
            });
        };
        self.pos += 1;
        match n {
            Node::Tok(Tok::Num | Tok::Str(_), _) => Ok(Src::default()),
            Node::Group('(', items, _) => sub(w, items),
            Node::Group(_, items, _) => w.selector(None, items),
            Node::Tok(Tok::Ident(word), at) => {
                if KEYWORDS.contains(&word.as_str()) {
                    return Err(ExtractError {
                        at: *at,
                        reason: "a keyword where an operand belongs",
                    });
                }
                // `agg by (…) (…)`
                let clause_first = matches!(self.ident(0), Some("by" | "without"))
                    && self.paren(1).is_some()
                    && self.paren(2).is_some();
                if clause_first {
                    let labels = Walk::label_list(self.paren(1).expect("checked"))?;
                    let args = self.paren(2).expect("checked");
                    self.pos += 3;
                    let src = call(w, args)?;
                    w.require(&src, &labels);
                    return Ok(src);
                }
                if let Some(args) = self.paren(0) {
                    self.pos += 1;
                    let src = call(w, args)?;
                    // `agg (…) by (…)`
                    if matches!(self.ident(0), Some("by" | "without")) {
                        let Some(items) = self.paren(1) else {
                            return Err(ExtractError {
                                at: at_of(self.peek(), fallback),
                                reason: "`by` or `without` without a label list",
                            });
                        };
                        let labels = Walk::label_list(items)?;
                        self.pos += 2;
                        w.require(&src, &labels);
                    }
                    return Ok(src);
                }
                w.refs.metrics.insert(word.clone());
                if let Some(Node::Group('{', items, _)) = self.peek() {
                    self.pos += 1;
                    return w.selector(Some(word), items);
                }
                Ok(Src::metric(word))
            }
            Node::Tok(_, at) => Err(ExtractError {
                at: *at,
                reason: "unexpected token",
            }),
        }
    }
}

/// A whole parenthesised sub-expression.
fn sub(w: &mut Walk, nodes: &[Node]) -> Result<Src, ExtractError> {
    let mut l = Level { nodes, pos: 0 };
    let src = l.expr(w, 0)?;
    if let Some(n) = l.peek() {
        return Err(ExtractError {
            at: at_of(Some(n), 0),
            reason: "unexpected token",
        });
    }
    Ok(src)
}

/// A function's or aggregation's arguments, split at the top-level commas.
fn call(w: &mut Walk, args: &[Node]) -> Result<Src, ExtractError> {
    let mut out = Src::default();
    for arg in args.split(|n| matches!(n, Node::Tok(Tok::Comma, _))) {
        if arg.is_empty() {
            continue;
        }
        out = Src::union(out, sub(w, arg)?);
    }
    Ok(out)
}

/// The metric names, `__name__` regexes and per-metric label names `expr` reads.
pub fn promql_refs(expr: &str) -> Result<PromRefs, ExtractError> {
    let nodes = tree(expr)?;
    let mut w = Walk {
        refs: PromRefs::default(),
    };
    if !nodes.is_empty() {
        sub(&mut w, &nodes)?;
    }
    Ok(w.refs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn exprs(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    match (k.as_str(), v) {
                        ("expr", serde_json::Value::String(s)) => out.push(s.clone()),
                        _ => exprs(v, out),
                    }
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| exprs(v, out)),
            _ => {}
        }
    }

    /// Every `expr` of the two shipped dashboards and the rules file.
    fn shipped() -> Vec<String> {
        let mut out = Vec::new();
        for f in ["service-health", "release-view"] {
            let p = root().join(format!("deploy/dashboards/{f}.json"));
            let v: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            exprs(&v, &mut out);
        }
        let rules = std::fs::read_to_string(root().join("deploy/alerts/sigillr.rules.yaml"))
            .expect("rules file");
        for l in rules.lines() {
            if let Some(e) = l.trim().strip_prefix("expr:") {
                out.push(e.trim().to_owned());
            }
        }
        out
    }

    type Expect = (
        &'static str,
        &'static [&'static str],
        &'static [(&'static str, &'static [&'static str])],
    );

    const LOOKUPS: &str = "sigillr_lookups_total";
    const REGS: &str = "sigillr_registrations_total";
    const REVS: &str = "sigillr_revocations_total";
    const DURATION: &str = "sigillr_index_rebuild_duration_seconds";
    const COMMIT_BUCKET: &str = "sigillr_registry_commit_duration_seconds_bucket";
    const COMMIT_SUM: &str = "sigillr_registry_commit_duration_seconds_sum";
    const HTTP_BUCKET: &str = "sigillr_http_server_duration_seconds_bucket";
    const HTTP_COUNT: &str = "sigillr_http_server_duration_seconds_count";
    const POOL_WAITING: &str = "sigillr_db_pool_waiting";
    const HASH_IN_USE: &str = "sigillr_slow_hash_in_use";

    /// The expected names for every shipped expression.
    const CORPUS: &[Expect] = &[
        (
            "sum by (outcome) (rate(sigillr_registrations_total[5m])) * 60",
            &[REGS],
            &[(REGS, &["outcome"])],
        ),
        (
            "sum by (by) (rate(sigillr_revocations_total[5m])) * 60",
            &[REVS],
            &[(REVS, &["by"])],
        ),
        (
            "sum by (key, result) (rate(sigillr_lookups_total[5m])) * 60",
            &[LOOKUPS],
            &[(LOOKUPS, &["key", "result"])],
        ),
        (
            "sum(rate(sigillr_lookups_total{result=\"not_found\"}[5m])) / sum(rate(sigillr_lookups_total[5m]))",
            &[LOOKUPS],
            &[(LOOKUPS, &["result"])],
        ),
        (
            "max(sigillr_index_rebuild_duration_seconds)",
            &[DURATION],
            &[],
        ),
        (
            "time() - max(sigillr_index_rebuild_last_success_seconds)",
            &["sigillr_index_rebuild_last_success_seconds"],
            &[],
        ),
        (
            "count(count by (service_instance_id) (sigillr_lookups_total))",
            &[LOOKUPS],
            &[(LOOKUPS, &["service_instance_id"])],
        ),
        (
            "count(count by (service_version) (sigillr_lookups_total))",
            &[LOOKUPS],
            &[(LOOKUPS, &["service_version"])],
        ),
        (
            "count by (service_version) (count by (service_version, service_instance_id) (sigillr_lookups_total))",
            &[LOOKUPS],
            &[(LOOKUPS, &["service_instance_id", "service_version"])],
        ),
        (
            "sum by (service_version, outcome) (rate(sigillr_registrations_total[5m])) * 60",
            &[REGS],
            &[(REGS, &["outcome", "service_version"])],
        ),
        (
            "sum by (service_version, by) (rate(sigillr_revocations_total[5m])) * 60",
            &[REVS],
            &[(REVS, &["by", "service_version"])],
        ),
        (
            "sum by (service_version, result) (rate(sigillr_lookups_total[5m])) * 60",
            &[LOOKUPS],
            &[(LOOKUPS, &["result", "service_version"])],
        ),
        (
            "max by (service_version) (sigillr_index_rebuild_duration_seconds)",
            &[DURATION],
            &[(DURATION, &["service_version"])],
        ),
        (
            "rate(sigillr_kms_errors_total[10m]) > 0",
            &["sigillr_kms_errors_total"],
            &[],
        ),
        (
            "sigillr_ca_status_unknown_keys > 0",
            &["sigillr_ca_status_unknown_keys"],
            &[],
        ),
        (
            "sigillr_audit_oldest_unuploaded_age_seconds > 900",
            &["sigillr_audit_oldest_unuploaded_age_seconds"],
            &[],
        ),
        ("max(sigillr_ca_held_keys)", &["sigillr_ca_held_keys"], &[]),
        (
            "increase(sigillr_ca_hold_events_total{event=\"held\"}[1h]) > 20",
            &["sigillr_ca_hold_events_total"],
            &[("sigillr_ca_hold_events_total", &["event"])],
        ),
        (
            "min(sigillr_registry_verified)",
            &["sigillr_registry_verified"],
            &[],
        ),
        (
            "min(sigillr_registry_verified) == 0",
            &["sigillr_registry_verified"],
            &[],
        ),
        (
            "time() - sigillr_registry_rehash_last_success_timestamp_seconds > 2 * 86400",
            &["sigillr_registry_rehash_last_success_timestamp_seconds"],
            &[],
        ),
        // DEF-026: registry storage panels and RegistryPackStale.
        (
            "time() - sigillr_registry_pack_last_success_timestamp_seconds > 2 * 3600",
            &["sigillr_registry_pack_last_success_timestamp_seconds"],
            &[],
        ),
        (
            "histogram_quantile(0.5, sum by (le) (rate(sigillr_registry_commit_duration_seconds_bucket[5m])))",
            &[COMMIT_BUCKET],
            &[(COMMIT_BUCKET, &["le"])],
        ),
        (
            "histogram_quantile(0.95, sum by (le) (rate(sigillr_registry_commit_duration_seconds_bucket[5m])))",
            &[COMMIT_BUCKET],
            &[(COMMIT_BUCKET, &["le"])],
        ),
        (
            "max(sigillr_registry_loose_objects)",
            &["sigillr_registry_loose_objects"],
            &[],
        ),
        (
            "max(sigillr_registry_packs)",
            &["sigillr_registry_packs"],
            &[],
        ),
        (
            "max(sigillr_registry_disk_bytes)",
            &["sigillr_registry_disk_bytes"],
            &[],
        ),
        // MNT-008: the capacity row and the sigillr-capacity rules.
        (
            "histogram_quantile(0.95, sum by (le, route) (rate(sigillr_http_server_duration_seconds_bucket[5m])))",
            &[HTTP_BUCKET],
            &[(HTTP_BUCKET, &["le", "route"])],
        ),
        (
            "sum by (route, status) (rate(sigillr_http_server_duration_seconds_count[5m]))",
            &[HTTP_COUNT],
            &[(HTTP_COUNT, &["route", "status"])],
        ),
        (
            "sum(rate(sigillr_registry_commit_duration_seconds_sum[5m]))",
            &[COMMIT_SUM],
            &[],
        ),
        (
            "sum by (database, state) (sigillr_db_pool_connections)",
            &["sigillr_db_pool_connections"],
            &[("sigillr_db_pool_connections", &["database", "state"])],
        ),
        (
            "max by (database) (sigillr_db_pool_waiting)",
            &[POOL_WAITING],
            &[(POOL_WAITING, &["database"])],
        ),
        (
            "max by (database) (sigillr_db_pool_max)",
            &["sigillr_db_pool_max"],
            &[("sigillr_db_pool_max", &["database"])],
        ),
        ("max(sigillr_slow_hash_in_use)", &[HASH_IN_USE], &[]),
        (
            "max(sigillr_slow_hash_limit)",
            &["sigillr_slow_hash_limit"],
            &[],
        ),
        (
            "histogram_quantile(0.95, sum by (le) (rate(sigillr_http_server_duration_seconds_bucket{route=~\"lookup_key|lookup_identity\"}[10m]))) > 0.1",
            &[HTTP_BUCKET],
            &[(HTTP_BUCKET, &["le", "route"])],
        ),
        (
            "histogram_quantile(0.95, sum by (le) (rate(sigillr_http_server_duration_seconds_bucket{route=\"oidc_token\"}[10m]))) > 0.25",
            &[HTTP_BUCKET],
            &[(HTTP_BUCKET, &["le", "route"])],
        ),
        (
            "sum(rate(sigillr_http_server_duration_seconds_count[10m])) > 0.1 and sum(rate(sigillr_http_server_duration_seconds_count{status=\"5xx\"}[10m])) / sum(rate(sigillr_http_server_duration_seconds_count[10m])) > 0.01",
            &[HTTP_COUNT],
            &[(HTTP_COUNT, &["status"])],
        ),
        (
            "histogram_quantile(0.95, sum by (le) (rate(sigillr_registry_commit_duration_seconds_bucket[10m]))) > 0.25",
            &[COMMIT_BUCKET],
            &[(COMMIT_BUCKET, &["le"])],
        ),
        (
            "sum(rate(sigillr_registry_commit_duration_seconds_sum[5m])) > 0.5",
            &[COMMIT_SUM],
            &[],
        ),
        (
            "max by (database) (avg_over_time(sigillr_db_pool_waiting[10m])) > 0.5",
            &[POOL_WAITING],
            &[(POOL_WAITING, &["database"])],
        ),
        (
            "avg_over_time(sigillr_slow_hash_in_use[10m]) / sigillr_slow_hash_limit > 0.9",
            &[HASH_IN_USE, "sigillr_slow_hash_limit"],
            &[],
        ),
        (
            "max(sigillr_index_build_identities_done)",
            &["sigillr_index_build_identities_done"],
            &[],
        ),
        (
            "max(sigillr_index_build_identities_total)",
            &["sigillr_index_build_identities_total"],
            &[],
        ),
        (
            "sigillr_disable_overdue_seconds > 900",
            &["sigillr_disable_overdue_seconds"],
            &[],
        ),
        (
            "sigillr_provisional_reserved_names / 1000000 > 0.8",
            &["sigillr_provisional_reserved_names"],
            &[],
        ),
        // FTR-029
        ("max(sigillr_reports_open)", &["sigillr_reports_open"], &[]),
        (
            "max(sigillr_reports_oldest_open_age_seconds)",
            &["sigillr_reports_oldest_open_age_seconds"],
            &[],
        ),
        (
            "sigillr_reports_oldest_open_age_seconds > 259200",
            &["sigillr_reports_oldest_open_age_seconds"],
            &[],
        ),
    ];

    #[test]
    fn promql_refs_shipped_corpus() {
        let shipped = shipped();
        let mut want: Vec<&str> = CORPUS.iter().map(|c| c.0).collect();
        let mut got: Vec<&str> = shipped.iter().map(String::as_str).collect();
        want.sort_unstable();
        got.sort_unstable();
        assert_eq!(got, want, "the corpus is every shipped expression");
        for (expr, metrics, labels) in CORPUS {
            let r = promql_refs(expr).unwrap_or_else(|e| panic!("{expr}: {e}"));
            assert_eq!(r.metrics, set(metrics), "metrics of {expr}");
            assert!(r.name_regexes.is_empty(), "{expr}");
            let want: BTreeMap<String, BTreeSet<String>> = labels
                .iter()
                .map(|(m, l)| ((*m).to_owned(), set(l)))
                .collect();
            assert_eq!(r.labels, want, "labels of {expr}");
        }
    }

    #[test]
    fn promql_refs_by_labels_attach_to_metric() {
        let r = promql_refs(
            "sum by (a, b) (rate(m1{c=\"x\"}[5m])) / ignoring (z) sum without (d) (m2)",
        )
        .unwrap();
        assert_eq!(r.metrics, set(&["m1", "m2"]));
        assert_eq!(r.labels["m1"], set(&["a", "b", "c"]));
        assert_eq!(r.labels["m2"], set(&["d"]));
        // after the argument, and `on` to both sides
        let r = promql_refs("sum(m1) by (a) * on (j) m2").unwrap();
        assert_eq!(r.labels["m1"], set(&["a", "j"]));
        assert_eq!(r.labels["m2"], set(&["j"]));
        // a group_left join takes its labels from the right side
        let r = promql_refs(
            "sum by (v, o) (rate(m[5m]) * on (job, instance) group_left (v) target_info) * 60",
        )
        .unwrap();
        assert_eq!(r.labels["m"], set(&["instance", "job", "o"]));
        assert_eq!(r.labels["target_info"], set(&["instance", "job", "v"]));
        // `and` keeps the left side's labels
        let r = promql_refs("count by (v) (target_info and on (job, instance) m)").unwrap();
        assert_eq!(r.labels["target_info"], set(&["instance", "job", "v"]));
        assert_eq!(r.labels["m"], set(&["instance", "job"]));
    }

    #[test]
    fn promql_refs_ignores_functions_keywords_and_strings() {
        let r = promql_refs(
            "histogram_quantile(0.9, sum by (le) (rate(h_bucket{a=\"rate(x)\", b='y'}[5m:30s] offset 1h))) > bool 1 and on() vector(1) or label_replace(up, \"dst\", \"$1\", \"src\", `(.*)`) unless absent(nothing) atan2 Inf",
        )
        .unwrap();
        assert_eq!(r.metrics, set(&["h_bucket", "up", "nothing"]));
        assert_eq!(r.labels["h_bucket"], set(&["a", "b", "le"]));
    }

    #[test]
    fn promql_refs_name_matcher() {
        let r = promql_refs("{__name__=\"m1\", job=\"x\"} + {__name__=~\"sigillr_.*\"}").unwrap();
        assert_eq!(r.metrics, set(&["m1"]));
        assert_eq!(r.name_regexes, vec!["sigillr_.*".to_owned()]);
        assert_eq!(r.labels["m1"], set(&["job"]));
    }

    #[test]
    fn promql_refs_unbalanced_is_error() {
        for (q, reason) in [
            ("sum(rate(m[5m])", "unbalanced bracket"),
            ("m{a=\"x\"", "unbalanced bracket"),
            ("rate(m[5m)", "unbalanced bracket"),
            ("m)", "unbalanced bracket"),
            ("m{a=\"x}", "unterminated string"),
        ] {
            let e = promql_refs(q).expect_err(q);
            assert_eq!(e.reason, reason, "{q}");
            assert!(e.to_string().starts_with("at byte "), "{e}");
        }
    }
}
