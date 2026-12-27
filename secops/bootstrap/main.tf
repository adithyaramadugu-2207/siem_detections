terraform {
  required_version = ">= 1.9, < 2"
  required_providers {
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 8.12.0"
    }
  }
  backend "gcs" {}
}

variable "project" { type = string }
variable "repository_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]+$", var.repository_id))
    error_message = "Supply the numeric GitHub repository ID."
  }
}
variable "owner_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]+$", var.owner_id))
    error_message = "Supply the numeric GitHub owner ID."
  }
}
provider "google-beta" { project = var.project }

locals {
  stages   = toset(["development", "staging", "production"])
  workflow = "adithyaramadugu-2207/siem_detections/.github/workflows/secops.yaml@refs/heads/main"
}

resource "google_iam_workload_identity_pool" "github" {
  provider                  = google-beta
  for_each                  = local.stages
  workload_identity_pool_id = "secops-${each.key}"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  provider                           = google-beta
  for_each                           = local.stages
  workload_identity_pool_id          = google_iam_workload_identity_pool.github[each.key].workload_identity_pool_id
  workload_identity_pool_provider_id = "github-actions"
  attribute_mapping = {
    "google.subject"          = "assertion.sub"
    "attribute.repository_id" = "assertion.repository_id"
  }
  attribute_condition = join(" && ", [
    "assertion.repository_id == '${var.repository_id}'",
    "assertion.repository_owner_id == '${var.owner_id}'",
    "assertion.ref == 'refs/heads/main'",
    "assertion.workflow_ref == '${local.workflow}'",
    "assertion.event_name == 'workflow_dispatch'",
    "assertion.environment == '${each.key}'"
  ])
  oidc { issuer_uri = "https://token.actions.githubusercontent.com" }
}

resource "google_service_account" "release" {
  provider     = google-beta
  for_each     = local.stages
  account_id   = "secops-${each.key}"
  display_name = "SecOps release ${each.key}"
}

resource "google_service_account_iam_member" "federation" {
  provider           = google-beta
  for_each           = local.stages
  service_account_id = google_service_account.release[each.key].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github[each.key].name}/attribute.repository_id/${var.repository_id}"
}

output "github_variables" {
  value = { for stage in local.stages : stage => {
    WIF_PROVIDER        = google_iam_workload_identity_pool_provider.github[stage].name
    WIF_SERVICE_ACCOUNT = google_service_account.release[stage].email
  } }
}
