mock_provider "google-beta" {}

run "entire_catalog" {
  command = plan
  assert {
    condition = length(google_chronicle_rule.family) == length(local.rules) && alltrue([
      for k, r in google_chronicle_rule.family : strcontains(r.text, "rule ${local.rules[k].rule} {")
    ])
    error_message = "Missing or mismatched rule."
  }
  assert {
    condition     = length(google_chronicle_reference_list.managed) == length(local.lists)
    error_message = "Incomplete reference lists."
  }
  assert {
    condition = length(google_chronicle_rule_deployment.family) == length(local.rules) && alltrue([
      for k, d in google_chronicle_rule_deployment.family : d.enabled == (var.selection[k] != "disabled") && d.alerting == (var.selection[k] == "alert")
    ])
    error_message = "Invalid deployment mode."
  }
}
