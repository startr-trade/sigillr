//! The GitHub issue forms for a sign-in problem and a bug (DOC-009 R-3): each asks for the system
//! and the browser, and carries a required checkbox confirming no secret is in the report. The
//! forms are read line by line: the archtest crate has no YAML parser and gains none.

use sigillr_archtest::read;

/// The lines of one `- type: <kind>` block of a form's body, from its first line to the next block.
fn blocks(text: &str) -> Vec<Vec<&str>> {
    let mut out: Vec<Vec<&str>> = Vec::new();
    for line in text.lines() {
        if line.starts_with("  - type: ") {
            out.push(Vec::new());
        }
        if let Some(b) = out.last_mut() {
            b.push(line);
        }
    }
    out
}

#[test]
fn issue_forms_ask_for_context_and_warn_about_secrets() {
    let mut forms = 0;
    for f in ["sign-in-problem", "bug"] {
        let path = format!(".github/ISSUE_TEMPLATE/{f}.yml");
        let text = read(&path);
        forms += 1;
        assert!(text.starts_with("name: "), "{path} has a name");
        assert!(text.contains("\nbody:\n"), "{path} has a body");
        assert!(!text.contains('\t'), "{path} indents with spaces only");
        let all = blocks(&text);
        assert!(all.len() >= 5, "{path} has its blocks");
        let find = |id: &str| {
            all.iter()
                .find(|b| b.iter().any(|l| l.trim() == format!("id: {id}")))
                .unwrap_or_else(|| panic!("{path} asks `{id}`"))
        };
        for id in ["system", "browser"] {
            assert!(
                find(id).iter().any(|l| l.trim() == "required: true"),
                "{path}: `{id}` is required"
            );
        }
        let secret = find("no-secret");
        assert!(
            secret[0].ends_with("checkboxes"),
            "{path}: a checkbox block"
        );
        assert!(
            secret.iter().any(|l| l.trim() == "required: true"),
            "{path}: the no-secret checkbox is required"
        );
        let warning = &all[0];
        assert!(
            warning[0].ends_with("markdown"),
            "{path}: opens with a warning"
        );
        assert!(
            warning
                .iter()
                .any(|l| l.contains("private key") && l.contains("recovery code")),
            "{path}: the warning names the secrets"
        );
        assert!(!text.contains("mailto:"), "{path} names no email address");
    }
    assert_eq!(forms, 2);
    let config = read(".github/ISSUE_TEMPLATE/config.yml");
    assert!(config.contains("/discussions"), "config links Discussions");
    assert!(
        config.contains("security/advisories/new"),
        "config links the private report"
    );
}
