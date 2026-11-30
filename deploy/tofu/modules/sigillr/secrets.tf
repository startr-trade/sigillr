# FTR-016: secrets the module can make, each behind its own switch (all off by default). They go
# into a second Secret, `generated_secret_name`, that holds only what was generated, so a value the
# operator brings in Secret `secret_name` never passes through the module and its state. The two
# high-value keys (the sealing key and the registry signing key) are made only when the operator
# states that the state is encrypted. Not made here, ever: TLS certificates, the audit store's
# credentials and the database addresses.

locals {
  generate_any = var.generate_secrets || var.generate_seal_key || var.generate_registry_signing_key

  # The names of the keys of Secret generated_secret_name; the same names as in Secret secret_name.
  generated_keys = concat(
    var.generate_secrets ? ["SIGILLR_CSRF_KEY"] : [],
    var.generate_seal_key ? ["SIGILLR_SEAL_KEY"] : [],
    var.generate_registry_signing_key ? ["registry-signing-key"] : [],
  )

  # ConfigMap rows that point a generated key's file into the generated Secret's mount.
  generated_file_rows = merge(
    var.generate_secrets ? { SIGILLR_CSRF_KEY_FILE = "/run/secrets/sigillr-generated/SIGILLR_CSRF_KEY" } : {},
    var.generate_seal_key ? { SIGILLR_SEAL_KEY_FILE = "/run/secrets/sigillr-generated/SIGILLR_SEAL_KEY" } : {},
    var.generate_registry_signing_key ? { SIGILLR_REGISTRY_SIGNING_KEY_FILE = "/run/secrets/sigillr-generated/registry-signing-key" } : {},
  )

  # The pinned signers: the generated key's line (public), then any lines the operator gives.
  generated_signer = var.generate_registry_signing_key ? "sigillr namespaces=\"git,sigillr-op\" ${trimspace(tls_private_key.registry_signing[0].public_key_openssh)}" : ""
  signers          = join("\n", compact([local.generated_signer, trimspace(var.registry_allowed_signers)]))
}

resource "random_bytes" "csrf_key" {
  count  = var.generate_secrets ? 1 : 0
  length = 32
}

resource "random_bytes" "seal_key" {
  count  = var.generate_seal_key ? 1 : 0
  length = 32

  lifecycle {
    # There is no re-seal command in this release: a replaced sealing key cannot open what the
    # old one sealed. A plan that would replace or destroy it fails.
    prevent_destroy = true

    precondition {
      condition     = var.state_encryption_configured
      error_message = "A generated sealing key is written to the OpenTofu state, and anyone who can read the state could unseal every stored OIDC signing key and TOTP secret. Configure OpenTofu state encryption (guide, \"Encrypt the state\") and set state_encryption_configured = true, or create the key yourself and leave generate_seal_key off."
    }
  }
}

resource "tls_private_key" "registry_signing" {
  count     = var.generate_registry_signing_key ? 1 : 0
  algorithm = "ED25519"

  lifecycle {
    precondition {
      condition     = var.state_encryption_configured
      error_message = "A generated registry signing key is written to the OpenTofu state, and anyone who can read the state could sign registry commits that verifiers accept. Configure OpenTofu state encryption (guide, \"Encrypt the state\") and set state_encryption_configured = true, or create the key yourself and leave generate_registry_signing_key off."
    }
  }
}

# The generated keys only. `.base64` is standard base64 with padding, which the service's key
# settings take; the service reads each value from a file.
resource "kubernetes_manifest" "generated_secret" {
  count = local.generate_any ? 1 : 0
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    type       = "Opaque"
    metadata = {
      name      = var.generated_secret_name
      namespace = var.namespace
      labels    = { "app.kubernetes.io/name" = "sigillr" }
    }
    data = merge(
      var.generate_secrets ? { SIGILLR_CSRF_KEY = base64encode(random_bytes.csrf_key[0].base64) } : {},
      var.generate_seal_key ? { SIGILLR_SEAL_KEY = base64encode(random_bytes.seal_key[0].base64) } : {},
      var.generate_registry_signing_key ? { "registry-signing-key" = base64encode(tls_private_key.registry_signing[0].private_key_openssh) } : {},
    )
  }
  depends_on = [kubernetes_manifest.namespace]
}

# Rules across variables (OpenTofu 1.8 validations see only their own variable).
resource "terraform_data" "refuse_unusable_combinations" {
  lifecycle {
    precondition {
      condition     = local.signers != ""
      error_message = "No registry signer is pinned: set registry_allowed_signers (allowed_signers lines for the registry signing key) or turn on generate_registry_signing_key."
    }
  }
}
