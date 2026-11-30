# The value of TF_ENCRYPTION for the kind environment with module_secrets = true (make kind-test
# KIND_MODULE_SECRETS=true). A fixed local passphrase: the state is local and git-ignored, the
# cluster is disposable, and this sample is not a real secret.
key_provider "pbkdf2" "kind" {
  passphrase = "sample-kind-passphrase-not-real"
}
method "aes_gcm" "kind" {
  keys = key_provider.pbkdf2.kind
}
state {
  method   = method.aes_gcm.kind
  enforced = true
}
plan {
  method   = method.aes_gcm.kind
  enforced = true
}
