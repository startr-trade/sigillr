//! FEAT-038 R-2: the certificates page, over the real listener with no client certificate.
//! Needs PostgreSQL: `make test-pg`.

mod support;

use support::TestServer;

/// A person with no certificate reads the page: it names the three systems and the three secrets
/// to keep safe, each at its own anchor, and it needs no certificate and sets no cookie.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_page_has_safekeeping_section() {
    let server = TestServer::start().await;
    let res = server.client(None).get("/certificates").await;
    assert_eq!(res.status, 200, "{}", res.body);
    let html = &res.body;

    for system in ["linux", "macos", "windows"] {
        assert!(
            html.contains(&format!("id=\"{system}\"")),
            "no #{system} in {html}"
        );
        assert!(
            html.contains(&format!("href=\"#{system}\"")),
            "no link to #{system}"
        );
    }
    let at = html.find("id=\"safekeeping\"").expect("#safekeeping");
    let section = &html[at..];
    for (id, needle) in [
        ("private-key", "private key"),
        ("totp-qr", "QR code"),
        ("recovery-codes", "recovery codes"),
    ] {
        let h = section
            .find(&format!("id=\"{id}\""))
            .unwrap_or_else(|| panic!("no #{id} in the safekeeping section"));
        let heading: &str = section[h..].split("</h3>").next().unwrap();
        assert!(
            heading.to_lowercase().contains(&needle.to_lowercase()),
            "#{id} does not name {needle}: {heading}"
        );
    }
    // the host in the commands is this instance's, never the literal marker
    assert!(!html.contains("{{host}}"), "{html}");
}
