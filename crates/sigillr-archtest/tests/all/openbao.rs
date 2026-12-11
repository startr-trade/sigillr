//! DEF-027 T13: the public instance's OpenBao (deploy/k8s/openbao and the module's `openbao`
//! option) runs pinned software only, and unseals through Oracle's key service.

use sigillr_archtest::read;

/// openbao/openbao 2.7.3, the multi-platform index (MPL-2.0).
const OPENBAO_IMAGE: &str =
    "docker.io/openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9";
/// The kms-oci v0.1.1 plugin's OCI artifact (openbao-plugins, MPL-2.0), the multi-platform index.
const PLUGIN_IMAGE: &str = "ghcr.io/openbao/openbao-plugin-kms-oci:v0.1.1@sha256:dd666ab68d9ce404e0405a7c4456adb96599c7e53aeb653a089eff6fc535ce67";
/// The plugin binary's SHA-256 per platform, from the release's archives.
const PLUGIN_SHA256: &[(&str, &str)] = &[
    (
        "linux/amd64",
        "e004f76719bcc5f01430d8a583a3cee7241216d7351f34830774e702b15f391b",
    ),
    (
        "linux/arm64",
        "bc50d4723f897c81c773599f97203fa99a269ca4e4b512a1cc63a7d2b1d68fde",
    ),
];

/// DEF-027 R-2 (T13). The public OpenBao runs the pinned image; its server configuration fetches
/// the kms-oci plugin by digest and checks its binary against a SHA-256 the module picks per
/// platform; the seal is `ocikms` with the key and endpoints the module fills in and
/// instance-principal authentication; storage is raft on a claimed volume; the policy file lets
/// Sigillr's token only encrypt and decrypt with its key; the module applies it only when asked,
/// never beside the development engine, and points Sigillr at it.
#[test]
fn openbao_public_wiring_is_pinned() {
    let m = read("deploy/k8s/openbao/openbao.yaml");
    let images: Vec<&str> = m
        .lines()
        .filter_map(|l| l.trim().strip_prefix("image: "))
        .collect();
    assert_eq!(
        images,
        [OPENBAO_IMAGE],
        "the OpenBao image is not the pinned one"
    );
    assert!(
        m.contains(&format!("image     = \"{PLUGIN_IMAGE}\"")),
        "server.hcl does not fetch the pinned kms-oci artifact"
    );
    assert!(
        m.contains("plugin \"kms\" \"ocikms\" {") && m.contains("seal \"ocikms\" {"),
        "server.hcl lacks the kms plugin or the ocikms seal"
    );
    for line in [
        "sha256sum = \"KMS_OCI_PLUGIN_SHA256\"",
        "key_id              = \"OCI_KMS_KEY_ID\"",
        "crypto_endpoint     = \"OCI_KMS_CRYPTO_ENDPOINT\"",
        "management_endpoint = \"OCI_KMS_MANAGEMENT_ENDPOINT\"",
        "auth_type_api_key = false",
        "storage \"raft\" {",
        "path    = \"/openbao/data\"",
    ] {
        assert!(m.contains(line), "server.hcl lacks `{line}`");
    }
    assert!(
        m.contains("- { name: data, mountPath: /openbao/data }")
            && m.contains("volumeClaimTemplates:")
            && m.contains("accessModes: [\"ReadWriteOnce\"]"),
        "raft must live on the StatefulSet's claimed volume"
    );
    let policy = m
        .split("sigillr-transit.hcl: |\n")
        .nth(1)
        .expect("the policy file")
        .split("\n---\n")
        .next()
        .unwrap_or("");
    let paths: Vec<&str> = policy
        .lines()
        .filter_map(|l| l.trim().strip_prefix("path \""))
        .collect();
    assert_eq!(
        paths,
        [
            "transit/encrypt/sigillr-totp\" {",
            "transit/decrypt/sigillr-totp\" {"
        ],
        "the policy must name only the key's encrypt and decrypt"
    );
    assert_eq!(
        policy.matches("capabilities = [\"update\"]").count(),
        2,
        "the policy must allow only update"
    );

    let tf = read("deploy/tofu/modules/sigillr/openbao.tf");
    for (platform, sum) in PLUGIN_SHA256 {
        assert!(
            tf.contains(&format!("\"{platform}\" = \"{sum}\"")),
            "openbao.tf lacks the pinned SHA-256 of {platform}"
        );
    }
    for needle in [
        "\"KMS_OCI_PLUGIN_SHA256\", local.kms_oci_plugin_sha256[var.openbao_platform]",
        "\"OCI_KMS_KEY_ID\", var.openbao_oci_kms_key_id",
        "\"OCI_KMS_CRYPTO_ENDPOINT\", var.openbao_oci_kms_crypto_endpoint",
        "\"OCI_KMS_MANAGEMENT_ENDPOINT\", var.openbao_oci_kms_management_endpoint",
        "!(var.openbao && var.dev_transit)",
    ] {
        assert!(tf.contains(needle), "openbao.tf lacks `{needle}`");
    }
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let on = vars
        .split("variable \"openbao\" {")
        .nth(1)
        .expect("variable openbao");
    assert!(
        on.split("\n}")
            .next()
            .unwrap_or("")
            .contains("default     = false"),
        "openbao must be off by default"
    );
    let main = read("deploy/tofu/modules/sigillr/main.tf");
    assert!(
        main.contains("var.openbao ? \"https://openbao.${var.namespace}.svc:8200\""),
        "with openbao the module does not point Sigillr at it"
    );
}
