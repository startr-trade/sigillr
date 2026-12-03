//! FEAT-025 R-1: cosign signs a blob through a local Fulcio, Rekor v2 and TSA that trust a local
//! Sigillr as OIDC issuer, and the certificate it is issued names Sigillr's `iss` and the user's
//! `sub`. Needs the stack of `scripts/sigstore/up.sh`: run `make sigstore-test`.

mod support;

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::path::Path;
use std::process::Output;

use der::Decode as _;
use der::asn1::{ObjectIdentifier, Utf8StringRef};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, LOCATION};
use serde_json::{Value, json};
use sigillr_oidc::{Alg, JwkSet, verify_compact};
use sigillr_pki::PrivateKey;
use support::sigstore::{
    CERT_HOST, DECISION, DISCOVERY, Identity, PUBLIC_HOST, REGISTER, SIGNUP, Stack, cosign,
    dpop_proof, log_tail, pod_logs, redact, sigillr_client,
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
/// configure-fulcio.sh waits up to 3 minutes for Fulcio's new revision.
const CONFIGURE_FULCIO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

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

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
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

    // 3. A public OIDC client with a loopback redirect, by Dynamic Client Registration.
    let public = sigillr_client(&stack, None);
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("addr")
        .port();
    let redirect = format!("http://127.0.0.1:{port}/callback");
    let res = public
        .post(stack.url(PUBLIC_HOST, REGISTER))
        .header(AUTHORIZATION, format!("Bearer {}", stack.dcr_token))
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .body(
            json!({
                "client_name": "FEAT-025 local Sigstore test",
                "token_endpoint_auth_method": "none",
                "redirect_uris": [redirect],
            })
            .to_string(),
        )
        .send()
        .await
        .expect("register request");
    let status = res.status().as_u16();
    let text = res.text().await.unwrap_or_default();
    ensure(
        &stack,
        status == 201,
        "3 register the OIDC client",
        &format!("{status} {text}"),
        None,
    );
    let client_id = serde_json::from_str::<Value>(&text).expect("JSON")["client_id"]
        .as_str()
        .expect("client_id")
        .to_owned();

    // 4. Fulcio trusts Sigillr for that client id.
    let out = run_tool(
        std::process::Command::new(stack.root.join("scripts/sigstore/configure-fulcio.sh"))
            .arg(&client_id),
        CONFIGURE_FULCIO_TIMEOUT,
    )
    .expect("run configure-fulcio.sh");
    ensure(
        &stack,
        out.status.success(),
        "4 configure Fulcio",
        &output_text(&out),
        Some("fulcio-config.log"),
    );

    // 5. The authorisation code flow with PKCE S256, a nonce and the client certificate.
    let discovery: Value = public
        .get(stack.url(PUBLIC_HOST, DISCOVERY))
        .send()
        .await
        .expect("discovery")
        .text()
        .await
        .map(|t| serde_json::from_str(&t).expect("discovery JSON"))
        .expect("discovery body");
    assert_eq!(
        discovery["issuer"],
        stack.issuer.as_str(),
        "5 discovery names the issuer"
    );
    let verifier = format!("v{}{}", random_hex(32), random_hex(16));
    let nonce = random_hex(16);
    let state = random_hex(8);
    let challenge = sigillr_oidc::pkce::challenge_of(&verifier);
    let mut authorize = Url::parse(
        discovery["authorization_endpoint"]
            .as_str()
            .expect("authorize"),
    )
    .expect("url");
    authorize
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", &redirect)
        .append_pair("scope", "openid")
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", challenge.as_str())
        .append_pair("code_challenge_method", "S256");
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
    let q = params(&location);
    assert_eq!(q.get("state"), Some(&state), "5 state comes back");
    let code = q.get("code").expect("5 a code").clone();
    let token_endpoint = discovery["token_endpoint"]
        .as_str()
        .expect("token endpoint");
    let dpop_key = PrivateKey::generate_p256().expect("DPoP key");
    let form = Url::parse_with_params(
        "https://x.invalid/",
        [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("client_id", client_id.as_str()),
        ],
    )
    .expect("form")
    .query()
    .expect("query")
    .to_owned();
    let res = public
        .post(token_endpoint)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("DPoP", dpop_proof(&dpop_key, "POST", token_endpoint, now()))
        .body(form)
        .send()
        .await
        .expect("token request");
    let status = res.status().as_u16();
    let text = res.text().await.unwrap_or_default();
    ensure(
        &stack,
        status == 200,
        "5 exchange the code",
        &format!("{status} {text}"),
        None,
    );
    let tokens: Value = serde_json::from_str(&text).expect("token JSON");
    let id_token = tokens["id_token"]
        .as_str()
        .expect("5 an ID token")
        .to_owned();
    let jwks: JwkSet = public
        .get(discovery["jwks_uri"].as_str().expect("jwks_uri"))
        .send()
        .await
        .expect("jwks")
        .text()
        .await
        .map(|t| serde_json::from_str(&t).expect("jwks JSON"))
        .expect("jwks body");
    let (_, claims) = verify_compact(&id_token, &jwks, &[Alg::ES256, Alg::RS256], Some("JWT"))
        .expect("5 the ID token's signature verifies against the JWKS");
    assert_eq!(
        claims["iss"],
        stack.issuer.as_str(),
        "5 iss is the issuer URL"
    );
    assert_eq!(claims["sub"], user_id.as_str(), "5 sub is the user_id");
    assert_eq!(claims["aud"], client_id.as_str(), "5 aud is the client id");
    assert_eq!(claims["nonce"], nonce.as_str(), "5 the nonce comes back");
    for claim in [
        "email",
        "email_verified",
        "name",
        "given_name",
        "family_name",
        "preferred_username",
        "nickname",
        "picture",
        "phone_number",
        "address",
    ] {
        assert!(
            claims.get(claim).is_none(),
            "5 no identity claim {claim} in the ID token"
        );
    }

    // 6. Sign a 1 KiB random artifact; the token reaches cosign only through a 0600 file.
    let artifact: Vec<u8> = (0..64)
        .flat_map(|_| sigillr_pki::crypto::random_bytes::<16>())
        .collect();
    std::fs::write(dir.join("artifact"), &artifact).expect("artifact");
    let token_file = dir.join("id-token");
    std::fs::write(&token_file, &id_token).expect("token file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
    }
    let out = run_tool(
        cosign(&stack)
            .current_dir(dir)
            .args(["sign-blob", "--yes", "--signing-config"])
            .arg(&stack.signing_config)
            .args(["--bundle", "artifact.sigstore.json", "--identity-token"])
            .arg(&token_file)
            .arg("artifact"),
        TOOL_TIMEOUT,
    )
    .expect("run cosign sign-blob");
    std::fs::remove_file(&token_file).expect("remove the token file");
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
