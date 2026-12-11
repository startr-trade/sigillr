//! FEAT-038: the certificate instructions are eight Markdown files, one source for the
//! certificates page and the guide. The files exist and are well formed, the guide page includes
//! each of them, and the commands in them are the canonical ones. No network.

use sigillr_archtest::read;

#[path = "instance.rs"]
mod instance;

const DIR: &str = "crates/sigillr-web/content/signup";
const FILES: [&str; 8] = [
    "intro.md",
    "linux.md",
    "macos.md",
    "windows.md",
    "import.md",
    "check.md",
    "which-key.md",
    "safekeeping.md",
];
const GUIDE_PAGE: &str = "docs/guide/certificates.md";

/// The Linux and macOS commands, OpenSSL 3.
const OPENSSL_MAKE: &str = r#"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout sigillr-key.pem -out sigillr-cert.pem -days 365 \
  -subj "/CN=sigillr login" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=clientAuth"
chmod 600 sigillr-key.pem
"#;
const OPENSSL_EXPORT: &str = r#"openssl pkcs12 -export -inkey sigillr-key.pem -in sigillr-cert.pem -name "sigillr" -out sigillr.p12"#;
/// What macOS adds to the export command: Keychain refuses OpenSSL 3's default encryption.
const MACOS_FLAGS: &str = " -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1";

/// The Windows command, PowerShell.
const POWERSHELL: &str = r#"$cert = New-SelfSignedCertificate -Subject "CN=sigillr login" -KeyAlgorithm ECDSA_nistP256 `
  -CurveExport CurveName -KeyUsage DigitalSignature -Type Custom `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.2") `
  -CertStoreLocation "Cert:\CurrentUser\My" -NotAfter (Get-Date).AddDays(365) -KeyExportPolicy Exportable
Export-PfxCertificate -Cert $cert -FilePath sigillr.pfx -Password (Read-Host -AsSecureString "Passphrase")
"#;

/// The command-line checks.
const CURL: &str = r#"# which page does this certificate lead to? 303 to /signup: not registered yet; 303 to /me: registered
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' --cert sigillr-cert.pem --key sigillr-key.pem https://{{host}}/
# read the permanence notice, then register (it is published and permanent: read it first)
curl -sS -H 'Accept: application/json' https://{{host}}/notice/permanence
curl -sS --cert sigillr-cert.pem --key sigillr-key.pem -H 'Content-Type: application/json' \
  -d '{"user_id":"<your user_id>","notice_version":<version>,"notice_sha256":"<sha256>"}' https://{{host}}/signup
"#;

fn file(name: &str) -> String {
    read(&format!("{DIR}/{name}"))
}

/// What is wrong with one content file: its first line is a `##` heading with an explicit id, it
/// holds no raw HTML (but the short-text markers), no relative link and no fixed host.
fn file_problems(name: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let first = text.lines().next().unwrap_or("");
    if !(first.starts_with("## ") && first.trim_end().ends_with('}') && first.contains("{#")) {
        out.push(format!(
            "{name}: the first line is not a `##` heading with an id"
        ));
    }
    let mut fence = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fence = !fence;
            continue;
        }
        if fence {
            continue;
        }
        let t = line.trim();
        if (t.contains('<') && t.contains('>'))
            && !matches!(t, "<!-- short -->" | "<!-- /short -->")
            && !t.contains('`')
        {
            out.push(format!("{name}: raw HTML: {t}"));
        }
        let mut rest = line;
        while let Some(i) = rest.find("](") {
            let target = &rest[i + 2..];
            let end = target.find(')').unwrap_or(target.len());
            let t = &target[..end];
            if !(t.starts_with("https://") || t.starts_with('#')) {
                out.push(format!(
                    "{name}: a link that is neither a full URL nor an anchor: {t}"
                ));
            }
            rest = &target[end..];
        }
    }
    if text.contains(instance::registrable(&instance::public_instance().0))
        || text.contains("localhost")
    {
        out.push(format!("{name}: names a host; write {{{{host}}}}"));
    }
    out
}

/// What is wrong with the guide page: each file is included, and the summary lists the page.
fn include_problems(page: &str, summary: &str) -> Vec<String> {
    let mut out = Vec::new();
    for f in FILES {
        let inc = format!("{{{{#include ../../{DIR}/{f}}}}}");
        if !page.contains(&inc) {
            out.push(format!("{GUIDE_PAGE} does not include {f}"));
        }
    }
    if !summary.contains("(certificates.md)") {
        out.push("SUMMARY.md does not list certificates.md".to_owned());
    }
    out
}

/// FEAT-038 R-1: every file exists and is well formed, and the guide page includes each of them.
#[test]
fn signup_content_files_exist_and_are_included_in_guide() {
    // The faults, once: an include removed, a relative link, raw HTML and a fixed host.
    let page = read(GUIDE_PAGE);
    let summary = read("docs/guide/SUMMARY.md");
    let without = page.replace(
        "{{#include ../../crates/sigillr-web/content/signup/check.md}}",
        "",
    );
    assert!(
        include_problems(&without, &summary)
            .iter()
            .any(|p| p.contains("check.md")),
        "a missing include passes"
    );
    assert!(!file_problems("x.md", "## A {#a}\n\nSee [g](docs/guide/x.md).\n").is_empty());
    assert!(!file_problems("x.md", "## A {#a}\n\n<script>x</script>\n").is_empty());
    assert!(
        !file_problems(
            "x.md",
            &format!(
                "## A {{#a}}\n\nOpen login.{}.\n",
                instance::public_instance().0
            )
        )
        .is_empty()
    );
    assert!(!file_problems("x.md", "No heading.\n").is_empty());

    let mut found = Vec::new();
    for f in FILES {
        found.extend(file_problems(f, &file(f)));
    }
    found.extend(include_problems(&page, &summary));
    assert!(found.is_empty(), "{found:#?}");
}

/// FEAT-038 R-1: the commands are the canonical ones. The OpenSSL block is in `linux.md` as
/// written and in `macos.md` with only the Keychain flags added to its last command; the
/// PowerShell block is in `windows.md` as written, and its OpenSSL variant differs only by the
/// line-continuation backtick and the missing `chmod`; the curl block is in `check.md` as written.
#[test]
fn signup_content_has_canonical_commands() {
    let linux = file("linux.md");
    assert!(
        linux.contains(OPENSSL_MAKE),
        "linux.md: the make block changed"
    );
    assert!(
        linux.contains(&format!("{OPENSSL_MAKE}{OPENSSL_EXPORT}\n")),
        "linux.md: the export command changed"
    );

    let macos = file("macos.md");
    assert!(
        macos.contains(OPENSSL_MAKE),
        "macos.md: the make block changed"
    );
    assert!(
        macos.contains(&format!("{OPENSSL_MAKE}{OPENSSL_EXPORT}{MACOS_FLAGS}\n")),
        "macos.md: the export command is not the canonical one plus the Keychain flags"
    );

    let windows = file("windows.md");
    assert!(
        windows.contains(POWERSHELL),
        "windows.md: the PowerShell block changed"
    );
    // `chmod` does not exist in PowerShell, so the variant leaves that one line out.
    let variant = OPENSSL_MAKE
        .replace("chmod 600 sigillr-key.pem\n", "")
        .replace(" \\\n", " `\n");
    assert!(
        windows.contains(&variant) && windows.contains(OPENSSL_EXPORT),
        "windows.md: the OpenSSL variant differs by more than the continuation and the missing chmod"
    );

    assert!(
        file("check.md").contains(CURL),
        "check.md: the curl block changed"
    );

    // The fault, once: one flag changed fails the check.
    let faulty = linux.replace("prime256v1", "secp256r1");
    assert!(!faulty.contains(OPENSSL_MAKE), "a changed flag passes");
}

/// FEAT-038 R-1 (supporting): the page says how each kind of software picks the key.
#[test]
fn certificates_page_says_which_key_is_used() {
    let text = file("which-key.md");
    for needle in [
        "certificate chooser",
        "user.signingkey",
        "gpg.format ssh",
        "IdentityFile",
        "ssh -i",
        "fingerprint",
        "ssh-keygen -lf",
    ] {
        assert!(text.contains(needle), "which-key.md lacks {needle}");
    }
    let page = read(GUIDE_PAGE);
    assert!(
        page.contains("{{#include ../../crates/sigillr-web/content/signup/which-key.md}}"),
        "the guide page does not include which-key.md"
    );
}

/// DEF-047 R-1: the Linux Chrome, Chromium and Edge import creates the NSS store in
/// `~/.pki/nssdb` when it is missing, before `pk12util` imports into it, and leaves an
/// existing store as it is.
#[test]
fn import_creates_the_linux_chrome_store_when_missing() {
    const CREATE: &str = "[ -d ~/.pki/nssdb ] || { mkdir -p ~/.pki/nssdb && certutil -d sql:$HOME/.pki/nssdb -N --empty-password; }\n";
    const IMPORT: &str = "pk12util -d sql:$HOME/.pki/nssdb -i sigillr.p12\n";
    let text = file("import.md");
    assert!(
        text.contains(&format!("{CREATE}{IMPORT}")),
        "import.md: the Chrome store is not created before the import"
    );

    // The fault, once: the import alone, as before, fails the check.
    let faulty = text.replace(CREATE, "");
    assert!(
        !faulty.contains(&format!("{CREATE}{IMPORT}")),
        "the import alone passes"
    );
}
