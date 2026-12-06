//! FEAT-025 R-1, DEF-046 R-7: cosign signs a blob through a local Fulcio, Rekor v2 and TSA that
//! trust a local Sigillr as OIDC issuer, signing in through its own browser flow (scope `openid
//! email`, no DPoP proof), and the certificate it is issued names Sigillr's `iss` and the user's
//! `sub`. Needs the stack of `scripts/sigstore/up.sh`: run `make sigstore-test`.

mod support;

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::path::Path;
use std::process::Output;

use der::Decode as _;
use der::asn1::{ObjectIdentifier, Utf8StringRef};
use reqwest::header::{ACCEPT, CONTENT_TYPE, LOCATION};
use serde_json::{Value, json};
use support::sigstore::{
    CERT_HOST, DECISION, Identity, SIGNUP, Stack, cosign, log_tail, pod_logs, redact,
    sigillr_client,
};
use url::Url;
use x509_cert::Certificate;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

/// Fulcio's otherName SAN type (`<username>!<subject domain>`).
const OID_OTHER_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.7");
/// Fulcio's issuer extension (V2, a DER UTF8String).
const OID_ISSUER_V2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.8");
/// Fulcio's deprecated issuer extension (raw bytes).
const OID_ISSUER_V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.1");
/// The SAN extension.
const OID_SAN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
/// How long cosign may take to open the browser (DEF-046).
const BROWSER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// The stack's public client for cosign, `dpop_exempt` (scripts/sigstore/up.sh, DEF-046).
const OIDC_CLIENT_ID: &str = "sigstore";

/// The subject domain Fulcio's issuer entry for Sigillr names (configure-fulcio.sh).
const SUBJECT_DOMAIN: &str = "sigillr.localhost";

/// On a failed step: the step, the logs that tell why (redacted), then the panic. The cluster is
/// left running so the failure can be inspected (`make sigstore-down` removes it).
fn failed(stack: &Stack, step: &str, detail: &str, log: Option<&str>) -> ! {
    eprintln!("== FEAT-025 step failed: {step}\n{}", redact(detail));
    if let Some(file) = log {
        eprintln!(
            "== .sigstore/{file} (last 40 lines)\n{}",
            log_tail(stack, file, 40)
        );
    }
    eprintln!(
        "== fulcio pod\n{}",
        pod_logs(
            stack,
            "fulcio-system",
            "serving.knative.dev/service=fulcio",
            Some("fulcio"),
            60
        )
    );
    eprintln!(
        "== sigillr pod\n{}",
        pod_logs(
            stack,
            "sigillr",
            "app.kubernetes.io/component=server",
            None,
            60
        )
    );
    panic!("step failed: {step}");
}

/// `check` or a failure report for `step`.
fn ensure(stack: &Stack, check: bool, step: &str, detail: &str, log: Option<&str>) {
    if !check {
        failed(stack, step, detail, log);
    }
}

fn random_hex(n: usize) -> String {
    sigillr_pki::crypto::random_bytes::<16>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()[..n]
        .to_owned()
}

fn output_text(o: &Output) -> String {
    format!(
        "exit {:?}\n{}{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// The query parameters of a redirect `location`.
fn params(location: &str) -> std::collections::HashMap<String, String> {
    Url::parse(location)
        .expect("redirect URL")
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// The value of the hidden field `name` in `html`.
fn hidden(html: &str, name: &str) -> Option<String> {
    let marker = format!("name=\"{name}\" value=\"");
    let at = html.find(&marker)? + marker.len();
    html[at..].split('"').next().map(str::to_owned)
}

/// The signing certificate in a Sigstore bundle (protobuf-specs `VerificationMaterial`).
fn bundle_certificate(bundle: &Value) -> Vec<u8> {
    use base64::Engine as _;
    let vm = &bundle["verificationMaterial"];
    let raw = vm["certificate"]["rawBytes"]
        .as_str()
        .or_else(|| vm["x509CertificateChain"]["certificates"][0]["rawBytes"].as_str())
        .expect("a certificate in the bundle");
    base64::engine::general_purpose::STANDARD
        .decode(raw)
        .expect("base64 certificate")
}

/// The otherName SANs of type [`OID_OTHER_NAME`] and the Fulcio issuer of `der`.
fn fulcio_identity(der: &[u8]) -> (Vec<String>, Option<String>) {
    let cert = Certificate::from_der(der).expect("the signing certificate");
    let mut names = Vec::new();
    let mut v2 = None;
    let mut v1 = None;
    for ext in cert.tbs_certificate.extensions.iter().flatten() {
        let value = ext.extn_value.as_bytes();
        if ext.extn_id == OID_SAN {
            let san = SubjectAltName::from_der(value).expect("SAN");
            for name in san.0 {
                if let GeneralName::OtherName(other) = name
                    && other.type_id == OID_OTHER_NAME
                {
                    let s: Utf8StringRef<'_> = other.value.decode_as().expect("UTF8String");
                    names.push(s.as_str().to_owned());
                }
            }
        } else if ext.extn_id == OID_ISSUER_V2 {
            let s = Utf8StringRef::from_der(value).expect("issuer V2");
            v2 = Some(s.as_str().to_owned());
        } else if ext.extn_id == OID_ISSUER_V1 {
            v1 = Some(String::from_utf8_lossy(value).into_owned());
        }
    }
    (names, v2.or(v1))
}

/// `der` as one PEM block of `label`, lines of 64 characters.
fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// FEAT-043 T0: with `SIGILLR_SIGSTORE_CAPTURE` set, writes the signing certificate
/// (`leaf.pem`) and the local Fulcio's chain from its trust bundle (`chain.pem`, intermediates
/// then root) to `.sigstore/captured/`. They become the fixtures of
/// `fixture_matches_real_fulcio_certificate` under `crates/sigillr/tests/all/fixtures/sigstore/real/`.
async fn capture(stack: &Stack, leaf_der: &[u8]) {
    let out = stack.state.join("captured");
    std::fs::create_dir_all(&out).expect("create .sigstore/captured");
    std::fs::write(out.join("leaf.pem"), pem("CERTIFICATE", leaf_der)).expect("write leaf.pem");
    let url = format!("{}/api/v2/trustBundle", stack.fulcio.trim_end_matches('/'));
    let res = reqwest::get(&url).await;
    let text = match res {
        Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(),
        Ok(r) => failed(
            stack,
            "capture the chain",
            &format!("{url}: {}", r.status()),
            None,
        ),
        Err(e) => failed(stack, "capture the chain", &format!("{url}: {e:?}"), None),
    };
    let bundle: Value = serde_json::from_str(&text).expect("trust bundle JSON");
    let mut chain = String::new();
    for cert in bundle["chains"][0]["certificates"]
        .as_array()
        .expect("a chain in the trust bundle")
    {
        let pem = cert.as_str().expect("a PEM certificate");
        chain.push_str(pem.trim_end());
        chain.push('\n');
    }
    ensure(
        stack,
        !chain.is_empty(),
        "capture the chain",
        "empty trust bundle",
        None,
    );
    std::fs::write(out.join("chain.pem"), chain).expect("write chain.pem");
}

/// `cosign verify-blob` of `artifact` against `bundle` for `identity` and `issuer`.
fn verify(stack: &Stack, dir: &Path, artifact: &str, identity: &str, issuer: &str) -> Output {
    run_tool(
        cosign(stack)
            .current_dir(dir)
            .args([
                "verify-blob",
                "--bundle",
                "artifact.sigstore.json",
                "--use-signed-timestamps",
            ])
            .args([
                "--certificate-identity",
                identity,
                "--certificate-oidc-issuer",
                issuer,
            ])
            .arg(artifact),
        TOOL_TIMEOUT,
    )
    .expect("run cosign verify-blob")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs kind: sigstore"]
async fn cosign_signs_and_verifies_with_local_sigillr_issuer() {
    let stack = Stack::load();
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();

    // 1. A throwaway self-signed P-256 identity; its common name is random and not a user_id.
    let mut person = Identity::generate(dir, &format!("throwaway {}", random_hex(12)));

    // 2. Register it over mTLS; the user_id is random and not email-like.
    let browser = sigillr_client(&stack, Some(&person));
    let user_id = format!("sgst-{}", random_hex(10));
    let body = {
        use sigillr_account::notice::{CURRENT, sha256_hex};
        json!({
            "user_id": user_id,
            "notice_version": CURRENT.version,
            "notice_sha256": sha256_hex(&CURRENT),
        })
    };
    let res = browser
        .post(stack.url(CERT_HOST, SIGNUP))
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .body(body.to_string())
        .send()
        .await;
    let (status, text) = match res {
        Ok(r) => (r.status().as_u16(), r.text().await.unwrap_or_default()),
        Err(e) => (0, format!("{e:?}")),
    };
    ensure(
        &stack,
        status == 201,
        "2 register the identity",
        &format!("{status} {text}"),
        None,
    );
    person.user_id = user_id.clone();

    // 3. cosign's own sign-in, as a person runs it: the signing config names Sigillr as the OIDC
    // provider (up.sh), the client is the stack's `sigstore` (dpop_exempt, DEF-046), and the
    // "browser" is a script that writes the authorisation URL to a file.
    let artifact: Vec<u8> = (0..64)
        .flat_map(|_| sigillr_pki::crypto::random_bytes::<16>())
        .collect();
    std::fs::write(dir.join("artifact"), &artifact).expect("artifact");
    let opened = dir.join("browser-url");
    let browser_script = dir.join("browser.sh");
    std::fs::write(
        &browser_script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$1\" >>'{}'\n",
            opened.display()
        ),
    )
    .expect("browser script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&browser_script, std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("addr")
        .port();
    let redirect = format!("http://127.0.0.1:{port}/auth/callback");
    let mut sign = cosign(&stack);
    sign.current_dir(dir)
        .env("SSL_CERT_FILE", &stack.ca_pem)
        .env("BROWSER", &browser_script)
        .args(["sign-blob", "--yes", "--signing-config"])
        .arg(&stack.signing_config)
        // The browser flow a person at a terminal gets; without a terminal cosign would pick
        // the device flow.
        .args(["--fulcio-auth-flow", "normal"])
        .args(["--oidc-client-id", OIDC_CLIENT_ID, "--oidc-redirect-url"])
        .arg(&redirect)
        .args(["--bundle", "artifact.sigstore.json", "artifact"]);
    let signing = tokio::task::spawn_blocking(move || run_tool(&mut sign, TOOL_TIMEOUT));

    // 4. cosign opens the authorisation URL: it asks for the email scope and sends no DPoP key.
    let deadline = std::time::Instant::now() + BROWSER_TIMEOUT;
    let url = loop {
        if let Some(line) = std::fs::read_to_string(&opened)
            .ok()
            .and_then(|t| t.lines().next().map(str::to_owned))
        {
            break line;
        }
        if signing.is_finished() || std::time::Instant::now() > deadline {
            let out = signing.await.expect("cosign task");
            let detail = match &out {
                Ok(o) => output_text(o),
                Err(e) => e.to_string(),
            };
            failed(&stack, "4 cosign opens the browser", &detail, None);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    let authorize = Url::parse(&url).expect("4 the browser gets a URL");
    let q: std::collections::HashMap<String, String> =
        authorize.query_pairs().into_owned().collect();
    assert!(
        q.get("scope")
            .is_some_and(|s| s.split(' ').any(|v| v == "email")),
        "4 cosign asks for the email scope: {q:?}"
    );
    assert!(
        !q.keys().any(|k| k.starts_with("dpop")),
        "4 cosign sends no DPoP parameter: {q:?}"
    );
    assert_eq!(q.get("client_id").map(String::as_str), Some(OIDC_CLIENT_ID));
    let state = q.get("state").expect("4 a state").clone();

    // 5. The person signs in with their certificate and approves; the redirect goes to cosign.
    let res = browser
        .get(authorize.as_str())
        .send()
        .await
        .expect("authorize");
    let res = if res.status() == 200 {
        let html = res.text().await.expect("consent page");
        let (Some(txn), Some(csrf)) = (hidden(&html, "txn"), hidden(&html, "csrf")) else {
            failed(&stack, "5 consent page", &html, None);
        };
        browser
            .post(stack.url(CERT_HOST, DECISION))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body(format!("txn={txn}&csrf={csrf}&decision=approve"))
            .send()
            .await
            .expect("decision")
    } else {
        res
    };
    let status = res.status().as_u16();
    let location = res
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    ensure(
        &stack,
        status == 303 && location.starts_with(&redirect),
        "5 authorise",
        &format!("{status} Location: {location}"),
        None,
    );
    let back = params(&location);
    assert_eq!(back.get("state"), Some(&state), "5 state comes back");
    assert!(back.contains_key("code"), "5 a code");
    let res = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("loopback client")
        .get(&location)
        .send()
        .await;
    if let Err(e) = &res {
        failed(&stack, "5 return to cosign", &format!("{e:?}"), None);
    }

    // 6. cosign exchanges the code without a DPoP proof, gets its certificate and signs.
    let out = signing
        .await
        .expect("cosign task")
        .expect("run cosign sign-blob");
    ensure(
        &stack,
        out.status.success(),
        "6 cosign sign-blob",
        &output_text(&out),
        None,
    );

    // 7. The certificate names Sigillr's iss and the sub; verify with that identity.
    let bundle: Value =
        serde_json::from_slice(&std::fs::read(dir.join("artifact.sigstore.json")).expect("bundle"))
            .expect("bundle JSON");
    let (sans, cert_issuer) = fulcio_identity(&bundle_certificate(&bundle));
    if std::env::var_os("SIGILLR_SIGSTORE_CAPTURE").is_some() {
        capture(&stack, &bundle_certificate(&bundle)).await;
    }
    let expected = format!("{user_id}!{SUBJECT_DOMAIN}");
    assert!(
        sans.contains(&expected),
        "7 the certificate's SAN names the user_id ({expected}): {sans:?}"
    );
    assert_eq!(
        cert_issuer.as_deref(),
        Some(stack.issuer.as_str()),
        "7 the certificate's Fulcio issuer extension is the Sigillr issuer"
    );
    let out = verify(&stack, dir, "artifact", &expected, &stack.issuer);
    ensure(
        &stack,
        out.status.success(),
        "7 cosign verify-blob",
        &output_text(&out),
        None,
    );

    // 8. The verification is real: another issuer fails, and so does a changed artifact.
    let out = verify(&stack, dir, "artifact", &expected, "https://other.invalid");
    assert!(
        !out.status.success(),
        "8 another issuer must not verify: {}",
        output_text(&out)
    );
    let mut flipped = artifact.clone();
    flipped[0] ^= 0x01;
    std::fs::write(dir.join("flipped"), &flipped).expect("flipped artifact");
    let out = verify(&stack, dir, "flipped", &expected, &stack.issuer);
    assert!(
        !out.status.success(),
        "8 a changed artifact must not verify: {}",
        output_text(&out)
    );

    drop(person);
}
