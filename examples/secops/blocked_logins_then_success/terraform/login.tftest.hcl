mock_provider "google-beta" {}

variables {
  tenant = {
    project  = "secops-example"
    location = "us"
    instance = "00000000-0000-4000-8000-000000000001"
  }
}

run "review_login" {
  command = plan
  assert {
    condition     = length(google_chronicle_rule.login) == 1 && alltrue([for id, rule in google_chronicle_rule.login : strcontains(rule.text, "rule ${id} {")])
    error_message = "The manifest must select exactly the reviewed login rule."
  }
  assert {
    condition     = alltrue([for id, deployment in google_chronicle_rule_deployment.login : !deployment.alerting || deployment.enabled])
    error_message = "Alerting requires detection."
  }
}
