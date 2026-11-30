//! FEAT-048 R-3: the report and appeal screens render from fixtures: the receipt shows the token
//! once, every screen says that nothing personal is kept, and no screen carries an inline script.

use askama::Template;
use sigillr_web::pages::moderation::{
    AppealForm, AppealReceipt, AppealStatus, NO_PERSONAL_DATA, ReportForm,
};

const TOKEN: &str = "3f1c0e8a9b7d6c5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e";
const APPEAL_ID: &str = "0b6f2d4e-9a51-4c2e-8f0a-7d3b1c5e9a20";

fn inline_script(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    lower.match_indices("<script").any(|(i, _)| {
        let end = lower[i..].find('>').map_or(lower.len(), |e| i + e);
        !lower[i..end].contains(" src=")
    }) || lower.contains(" onclick=")
}

#[test]
fn web_abuse_pages_render() {
    let report = ReportForm {
        target: "alice-1".into(),
        note: String::new(),
        error: None,
        done: false,
        private_line: NO_PERSONAL_DATA,
    }
    .render()
    .unwrap();
    assert!(report.contains("action=\"/report\""), "{report}");
    assert!(
        report.contains("value=\"alice-1\""),
        "the target is filled: {report}"
    );

    let report_done = ReportForm {
        target: "alice-1".into(),
        note: String::new(),
        error: None,
        done: true,
        private_line: NO_PERSONAL_DATA,
    }
    .render()
    .unwrap();
    assert!(report_done.contains("is recorded"), "{report_done}");
    assert!(!report_done.contains("<form"), "{report_done}");

    let appeal = AppealForm {
        kind: "pseudonym".into(),
        value: String::new(),
        note: String::new(),
        error: Some("This value is not refused".into()),
        private_line: NO_PERSONAL_DATA,
    }
    .render()
    .unwrap();
    assert!(appeal.contains("action=\"/appeal\""), "{appeal}");
    assert!(appeal.contains("value=\"pseudonym\" selected"), "{appeal}");
    assert!(appeal.contains("role=\"alert\""), "{appeal}");

    let receipt = AppealReceipt {
        appeal_id: APPEAL_ID.into(),
        token: TOKEN.into(),
        private_line: NO_PERSONAL_DATA,
    }
    .render()
    .unwrap();
    assert_eq!(
        receipt.matches(TOKEN).count(),
        1,
        "the token appears once: {receipt}"
    );
    assert!(receipt.contains(APPEAL_ID), "{receipt}");
    assert!(receipt.contains("shown only now"), "{receipt}");
    assert!(
        receipt.contains("data-copy-from=\"appeal-token\""),
        "{receipt}"
    );
    assert!(receipt.contains("<script src=\"/assets/copy.js\" defer></script>"));

    let status_form = AppealStatus {
        appeal_id: String::new(),
        status: None,
        decision_note: None,
        error: None,
        private_line: NO_PERSONAL_DATA,
    }
    .render()
    .unwrap();
    assert!(
        status_form.contains("action=\"/appeal/status\""),
        "{status_form}"
    );
    assert!(status_form.contains("name=\"token\""), "{status_form}");

    let decided = AppealStatus {
        appeal_id: APPEAL_ID.into(),
        status: Some("upheld".into()),
        decision_note: Some("a real handle".into()),
        error: None,
        private_line: NO_PERSONAL_DATA,
    }
    .render()
    .unwrap();
    assert!(
        decided.contains("<strong data-status>upheld</strong>"),
        "{decided}"
    );
    assert!(decided.contains("a real handle"), "{decided}");

    for (name, html) in [
        ("report", &report),
        ("report_done", &report_done),
        ("appeal", &appeal),
        ("receipt", &receipt),
        ("status_form", &status_form),
        ("decided", &decided),
    ] {
        assert!(
            html.contains(NO_PERSONAL_DATA),
            "{name} lacks the no-personal-data line"
        );
        assert!(!inline_script(html), "{name} has an inline script");
        assert!(
            !html.contains(TOKEN) || name == "receipt",
            "{name} shows the token"
        );
    }
}
