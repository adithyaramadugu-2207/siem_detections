mock_provider "google-beta" {}
variables {
  project       = "secops-example"
  repository_id = "123456"
  owner_id      = "2345"
}
run "isolated_trust" {
  command = plan
  assert {
    condition = length(google_service_account.release) == 3 && alltrue([
      for stage, p in google_iam_workload_identity_pool_provider.github :
      strcontains(p.attribute_condition, "assertion.environment == '${stage}'") && strcontains(p.attribute_condition, local.workflow)
    ])
    error_message = "Trust must bind the release workflow and each environment."
  }
}
