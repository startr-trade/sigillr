//! The local Sigstore stack of FEAT-025 as the test sees it: [`Stack`] (read from `.sigstore/env`,
//! which `scripts/sigstore/up.sh` writes), a client of the kind Sigillr ([`sigillr_client`]),
//! a throwaway [`Identity`], DPoP proofs, and cosign with its own home ([`cosign`]).
//! The routes the test uses are the constants below: the one place to adjust if FEAT-016, FEAT-018
//! or FEAT-019 change them.

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use data_encoding::BASE64URL_NOPAD as URL_SAFE_NO_PAD;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use sigillr_oidc::{Alg, Jwk};
use sigillr_pki::PrivateKey;

/// The public host of the kind env (FEAT-023), the issuer's host.
pub const PUBLIC_HOST: &str = "sigillr.localhost";
/// The certificate (login) host of the kind env.
pub const CERT_HOST: &str = "login.sigillr.localhost";
/// Registration by certificate (FEAT-016), on the certificate host.
pub const SIGNUP: &str = "/signup";
/// Dynamic Client Registration (FEAT-018), on the public host.
pub const REGISTER: &str = "/oauth2/register";
/// The discovery document (FEAT-018), on the public host.
pub const DISCOVERY: &str = "/.well-known/openid-configuration";
/// The consent decision (FEAT-019), on the certificate host.
pub const DECISION: &str = "/oauth2/authorize/decision";

/// The running stack, from `.sigstore/env`.
#[derive(Debug, Clone)]
pub struct Stack {
    /// The repository root.
    pub root: PathBuf,
    /// The issuer URL (`iss`).
    pub issuer: String,
    /// Where the host reaches Sigillr (the kind port mapping).
    pub host_addr: SocketAddr,
    /// The port-forwarded Fulcio.
    pub fulcio: String,
    /// The port-forwarded Rekor v2.
    pub rekor: String,
    /// The port-forwarded TSA's timestamp endpoint.
    pub tsa: String,
    /// The pinned cosign.
    pub cosign: PathBuf,
    /// cosign's own home (its TUF cache).
    pub cosign_home: PathBuf,
    /// cosign's signing config.
    pub signing_config: PathBuf,
    /// The kind env's CA (PEM path).
    pub ca_pem: PathBuf,
    /// The initial access token for client registration.
    pub dcr_token: String,
    /// The test cluster's kubeconfig.
    pub kubeconfig: PathBuf,
    /// The `.sigstore` directory (logs).
    pub state: PathBuf,
}

impl Stack {
    /// The stack `make sigstore-up` started; panics with that instruction if there is none.
    pub fn load() -> Stack {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let root = root.canonicalize().expect("repository root");
        let state = root.join(".sigstore");
        let text = std::fs::read_to_string(state.join("env"))
            .unwrap_or_else(|_| panic!("no .sigstore/env: run `make sigstore-up` first"));
        let env: HashMap<&str, &str> = text.lines().filter_map(|l| l.split_once('=')).collect();
        let get = |k: &str| -> String {
            env.get(k)
                .unwrap_or_else(|| panic!(".sigstore/env has no {k}: rerun `make sigstore-up`"))
                .to_string()
        };
        let dcr_token = std::fs::read_to_string(get("DCR_TOKEN_FILE"))
            .expect("the registration token")
            .trim()
            .to_owned();
        Stack {
            issuer: get("SIGILLR_ISSUER"),
            host_addr: get("SIGILLR_HOST_ADDR").parse().expect("SIGILLR_HOST_ADDR"),
            fulcio: get("LOCAL_FULCIO_URL"),
            rekor: get("LOCAL_REKOR_URL"),
            tsa: get("LOCAL_TSA_URL"),
            cosign: get("COSIGN_BIN").into(),
            cosign_home: get("COSIGN_HOME").into(),
            signing_config: get("SIGNING_CONFIG").into(),
            ca_pem: get("CA_PEM").into(),
            dcr_token,
            kubeconfig: get("KUBECONFIG_FILE").into(),
            state,
            root,
        }
    }

    /// `https://<host>:<port of the issuer><path>`.
    pub fn url(&self, host: &str, path: &str) -> String {
        format!("https://{host}:{}{path}", self.host_addr.port())
    }
}

/// A throwaway identity: a self-signed P-256 certificate and its key, and the user_id it
/// registered under.
pub struct Identity {
    /// The certificate (PEM).
    pub cert_pem: String,
    /// The private key (PKCS#8 PEM). Never printed.
    pub key_pem: String,
    /// The user_id it registered (empty until step 2).
    pub user_id: String,
}

impl Identity {
    /// A new self-signed P-256 certificate valid for a day, made by the `openssl` CLI in `dir`
    /// (key mode 0600), with the random common name `cn`.
    pub fn generate(dir: &Path, cn: &str) -> Identity {
        let key = dir.join("key.pem");
        let cert = dir.join("cert.pem");
        let out = run_tool(
            Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                ])
                .args(["-nodes", "-days", "1", "-subj", &format!("/CN={cn}")])
                .arg("-keyout")
                .arg(&key)
                .arg("-out")
                .arg(&cert),
            TOOL_TIMEOUT,
        )
        .expect("run openssl");
        assert!(
            out.status.success(),
            "openssl req: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        Identity {
            cert_pem: std::fs::read_to_string(&cert).expect("cert"),
            key_pem: std::fs::read_to_string(&key).expect("key"),
            user_id: String::new(),
        }
    }
}

/// An HTTPS client of the kind Sigillr: the cluster CA is its only root, both host names resolve
/// to the kind port mapping, `identity` is presented when given, and redirects are not followed.
pub fn sigillr_client(stack: &Stack, identity: Option<&Identity>) -> reqwest::Client {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(&stack.ca_pem).expect("the cluster CA"))
        .expect("root");
    let builder = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots);
    let tls = match identity {
        Some(id) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_slice(id.cert_pem.as_bytes()).expect("cert")],
                PrivateKeyDer::from_pem_slice(id.key_pem.as_bytes()).expect("key"),
            )
            .expect("client identity"),
        None => builder.with_no_client_auth(),
    };
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .resolve(PUBLIC_HOST, stack.host_addr)
        .resolve(CERT_HOST, stack.host_addr)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
}

/// A DPoP proof (RFC 9449) for `method` `htu`, made at `iat` with `key`.
pub fn dpop_proof(key: &PrivateKey, method: &str, htu: &str, iat: i64) -> String {
    let mut jwk = Jwk::from_public(&key.public_key().expect("public key"), Alg::ES256);
    jwk.kid = None;
    let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
    let jti = URL_SAFE_NO_PAD.encode(&sigillr_pki::crypto::random_bytes::<16>());
    let claims = serde_json::json!({"jti": jti, "htm": method, "htu": htu, "iat": iat});
    let b = |v: &serde_json::Value| URL_SAFE_NO_PAD.encode(&serde_json::to_vec(v).expect("json"));
    let input = format!("{}.{}", b(&header), b(&claims));
    let sig = URL_SAFE_NO_PAD.encode(&key.sign(input.as_bytes()).expect("sign"));
    format!("{input}.{sig}")
}

/// The pinned cosign, with nothing from the caller's environment but `PATH`, and `HOME` at its
/// own home (so it uses the local TUF root, never the developer's Sigstore cache). Run it through
/// `run_tool`.
pub fn cosign(stack: &Stack) -> Command {
    let mut c = Command::new(&stack.cosign);
    c.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &stack.cosign_home);
    c
}

/// `text` with every JWT-shaped token (`eyJ…`) replaced, for failure output.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("eyJ") {
        out.push_str(&rest[..at]);
        out.push_str("<redacted>");
        let tail = &rest[at..];
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
            .unwrap_or(tail.len());
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// The last `n` lines of `.sigstore/<file>`, redacted (empty if there is none).
pub fn log_tail(stack: &Stack, file: &str, n: usize) -> String {
    let text = std::fs::read_to_string(stack.state.join(file)).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    redact(&lines[lines.len().saturating_sub(n)..].join("\n"))
}

/// The last `n` log lines of the newest pod with label `selector` in `ns` (container `container`
/// if given), redacted.
pub fn pod_logs(
    stack: &Stack,
    ns: &str,
    selector: &str,
    container: Option<&str>,
    n: usize,
) -> String {
    let mut c = Command::new("kubectl");
    c.arg("--kubeconfig")
        .arg(&stack.kubeconfig)
        .args([
            "--context",
            "kind-sigillr",
            "-n",
            ns,
            "logs",
            "-l",
            selector,
        ])
        .arg(format!("--tail={n}"));
    if let Some(name) = container {
        c.args(["-c", name]);
    }
    match run_tool(&mut c, TOOL_TIMEOUT) {
        Ok(o) => redact(&format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )),
        Err(e) => format!("kubectl logs: {e}"),
    }
}
