//! LogQL and TraceQL extraction (FTR-007 T1): the stream selectors a Loki query reads and the
//! attributes a Tempo query reads.

use std::collections::BTreeSet;

use super::promql::ExtractError;

/// Calls `f(i, in_braces_depth)` for every byte outside a string, after checking the quotes and
/// braces balance. Strings are `"…"` (with `\` escapes) and `` `…` ``.
fn scan(expr: &str, mut f: impl FnMut(usize, usize)) -> Result<(), ExtractError> {
    let b = expr.as_bytes();
    let mut depth = 0usize;
    let mut opened = 0usize;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b'"' | b'`' => {
                let start = i;
                i += 1;
                loop {
                    let Some(&d) = b.get(i) else {
                        return Err(ExtractError {
                            at: start,
                            reason: "unterminated string",
                        });
                    };
                    i += 1;
                    if d == c {
                        break;
                    }
                    if d == b'\\' && c == b'"' {
                        i += 1;
                    }
                }
                continue;
            }
            b'{' => {
                if depth == 0 {
                    opened = i;
                }
                depth += 1;
            }
            b'}' => {
                if depth == 0 {
                    return Err(ExtractError {
                        at: i,
                        reason: "unbalanced bracket",
                    });
                }
                depth -= 1;
            }
            _ => {}
        }
        f(i, depth);
        i += 1;
    }
    if depth != 0 {
        return Err(ExtractError {
            at: opened,
            reason: "unbalanced bracket",
        });
    }
    Ok(())
}

/// Every balanced `{…}` stream selector at depth 0, verbatim.
pub fn logql_selectors(expr: &str) -> Result<Vec<String>, ExtractError> {
    let mut out = Vec::new();
    let mut start = None;
    scan(expr, |i, depth| match expr.as_bytes()[i] {
        b'{' if depth == 1 => start = Some(i),
        b'}' if depth == 0 => {
            if let Some(s) = start.take() {
                out.push(expr[s..=i].to_owned());
            }
        }
        _ => {}
    })?;
    Ok(out)
}

fn attr_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'.'
}

/// The `resource.x`, `span.x`, `event.x`, `link.x` and `.x` attribute names inside `{…}`.
pub fn traceql_attributes(query: &str) -> Result<BTreeSet<String>, ExtractError> {
    let b = query.as_bytes();
    // Positions inside braces and outside strings.
    let mut inside = vec![false; b.len()];
    scan(query, |i, depth| {
        inside[i] = depth > 0 && b[i] != b'{';
    })?;
    let mut out = BTreeSet::new();
    let mut i = 0;
    while i < b.len() {
        let boundary = i == 0 || !(attr_char(b[i - 1]) || b[i - 1] == b':');
        if inside[i] && boundary {
            let rest = &query[i..];
            let scoped = ["resource.", "span.", "event.", "link."]
                .iter()
                .find(|p| rest.starts_with(**p));
            let head = match scoped {
                Some(p) => p.len(),
                None if b[i] == b'.' => 1,
                None => 0,
            };
            if head > 0 {
                let mut j = i + head;
                while j < b.len() && inside[j] && attr_char(b[j]) {
                    j += 1;
                }
                if j > i + head && b[i + head] != b'.' {
                    out.insert(query[i..j].to_owned());
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_logql_balanced() {
        let s = logql_selectors(
            r#"sum by (level) (rate({service_name="sigillr", msg=~"a{2}"} |= "}" | json [5m])) / count_over_time({job="x"}[1m])"#,
        )
        .unwrap();
        assert_eq!(
            s,
            vec![
                r#"{service_name="sigillr", msg=~"a{2}"}"#.to_owned(),
                r#"{job="x"}"#.to_owned()
            ]
        );
        assert_eq!(
            logql_selectors(r#"{a="b}"#).unwrap_err().reason,
            "unterminated string"
        );
        assert_eq!(
            logql_selectors(r#"{a="b"} }"#).unwrap_err().reason,
            "unbalanced bracket"
        );
        assert_eq!(
            logql_selectors(r#"{a="b" |= "x""#).unwrap_err().reason,
            "unbalanced bracket"
        );
    }

    #[test]
    fn selectors_traceql_attributes() {
        let a = traceql_attributes(
            r#"{ resource.service.name = "sigillr" && span.http.status_code >= 500 && .user_kind = "x.y" && duration > 1.5s && name = "GET" } | count() > 2"#,
        )
        .unwrap();
        let want: BTreeSet<String> = [
            "resource.service.name",
            "span.http.status_code",
            ".user_kind",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(a, want);
        assert!(traceql_attributes("{ .a = 1").is_err());
    }
}
