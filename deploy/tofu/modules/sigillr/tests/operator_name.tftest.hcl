# DEF-062 T1, OpenTofu 1.8.8 (the pinned version), found by running these files:
# - mock_provider exists in 1.8.8; a kubernetes_manifest plans under it with its manifest known.
# - expect_failures takes var.<name> and a resource whose precondition fails under command = plan.
# - a precondition's error_message may refer to a local.
# - tofu validate reads tests/*.tftest.hcl (a malformed run block fails it); tofu test runs them.
# - a check block that fails (check "two_factor", with no transit_addr) fails a run: the files set
#   transit_addr, and the run with the switch off lists check.two_factor in expect_failures.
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

run "operator_name_is_written" {
  command = plan
  variables {
    operator_name = "Example Operator"
  }
  assert {
    condition     = kubernetes_manifest.configmap.manifest.data["SIGILLR_OPERATOR_NAME"] == "Example Operator"
    error_message = "the operator's name is not in ConfigMap sigillr"
  }
}

run "operator_name_unset_writes_no_row" {
  command = plan
  assert {
    condition     = !contains(keys(kubernetes_manifest.configmap.manifest.data), "SIGILLR_OPERATOR_NAME")
    error_message = "an empty operator_name must write no row"
  }
}

run "operator_name_over_100_characters_is_refused" {
  command = plan
  variables {
    operator_name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }
  expect_failures = [var.operator_name]
}

run "operator_name_with_a_control_character_is_refused" {
  command = plan
  variables {
    operator_name = "Example\nOperator"
  }
  expect_failures = [var.operator_name]
}
