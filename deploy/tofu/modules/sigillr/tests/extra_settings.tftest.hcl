# DEF-062: extra_settings are rendered into ConfigMap sigillr; the refused cases are refused at plan.
mock_provider "kubernetes" {}
mock_provider "random" {}
mock_provider "tls" {}

variables {
  image_tag                = "0.3.0"
  transit_addr             = "https://openbao.example.org:8200"
  public_origin            = "https://sigillr.example.org"
  login_origin             = "https://login.sigillr.example.org"
  registry_allowed_signers = "sigillr namespaces=\"git,sigillr-op\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPLACEHOLDERPLACEHOLDERPLACEHOLDERPLACEHOLDER"
}

run "extra_settings_are_written" {
  command = plan
  variables {
    extra_settings = { SIGILLR_OPERATOR_URL = "https://example.org", SIGILLR_SECURITY_TXT_VALIDITY = "30d" }
  }
  assert {
    condition     = kubernetes_manifest.configmap.manifest.data["SIGILLR_OPERATOR_URL"] == "https://example.org"
    error_message = "SIGILLR_OPERATOR_URL is not in ConfigMap sigillr"
  }
  assert {
    condition     = kubernetes_manifest.configmap.manifest.data["SIGILLR_SECURITY_TXT_VALIDITY"] == "30d"
    error_message = "SIGILLR_SECURITY_TXT_VALIDITY is not in ConfigMap sigillr"
  }
  assert {
    condition     = kubernetes_manifest.configmap.manifest.data["SIGILLR_LOG"] == "info"
    error_message = "a base row was lost"
  }
}

run "unprefixed_name_is_refused" {
  command = plan
  variables {
    extra_settings = { RUST_LOG = "debug" }
  }
  expect_failures = [var.extra_settings]
}

run "secret_name_is_refused" {
  command = plan
  variables {
    extra_settings = { SIGILLR_SEAL_KEY = "x" }
  }
  expect_failures = [var.extra_settings]
}

run "base_configmap_name_is_refused" {
  command = plan
  variables {
    extra_settings = { SIGILLR_LOG = "debug" }
  }
  expect_failures = [kubernetes_manifest.configmap]
}

run "module_input_name_is_refused" {
  command = plan
  variables {
    extra_settings = { SIGILLR_PUBLIC_ORIGIN = "https://other.example.org" }
  }
  expect_failures = [kubernetes_manifest.configmap]
}

run "operator_name_row_is_refused" {
  command = plan
  variables {
    extra_settings = { SIGILLR_OPERATOR_NAME = "x" }
  }
  expect_failures = [kubernetes_manifest.configmap]
}

run "deployment_env_name_is_refused" {
  command = plan
  variables {
    extra_settings = { SIGILLR_AUDIT_S3_BUCKET = "b" }
  }
  expect_failures = [kubernetes_manifest.configmap]
}

run "switch_row_is_refused_with_the_switch_off" {
  command = plan
  variables {
    extra_settings = { SIGILLR_TRANSIT_ADDR = "https://openbao.example.org:8200" }
    transit_addr   = ""
  }
  expect_failures = [kubernetes_manifest.configmap, check.two_factor]
}
