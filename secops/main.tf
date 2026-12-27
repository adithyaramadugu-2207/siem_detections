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
variable "location" { type = string }
variable "instance" { type = string }
variable "environment" {
  type = string
  validation {
    condition     = contains(["development", "staging", "production"], var.environment)
    error_message = "Unknown environment."
  }
}
variable "selection" {
  type = map(string)
  validation {
    condition     = length(var.selection) > 0 && alltrue([for mode in values(var.selection) : contains(["disabled", "detect", "alert"], mode)])
    error_message = "Enroll at least one family with a valid deployment mode."
  }
}
variable "list_values" {
  type      = map(list(string))
  sensitive = true
}

provider "google-beta" {
  project = var.project
}

locals {
  rules          = yamldecode(file("${path.module}/secops_rules.yaml"))
  lists          = yamldecode(file("${path.module}/secops_reference_lists.yaml"))
  required_lists = toset(flatten([for key in keys(var.selection) : local.rules[key].lists]))
  formats = {
    STRING = "REFERENCE_LIST_SYNTAX_TYPE_PLAIN_TEXT_STRING"
    CIDR   = "REFERENCE_LIST_SYNTAX_TYPE_CIDR"
    REGEX  = "REFERENCE_LIST_SYNTAX_TYPE_REGEX"
  }
}

resource "google_chronicle_reference_list" "managed" {
  provider          = google-beta
  for_each          = local.required_lists
  project           = var.project
  location          = var.location
  instance          = var.instance
  reference_list_id = each.key
  syntax_type       = local.formats[local.lists[each.key].type]
  description       = "Managed SecOps ${var.environment} list: ${each.key}"
  dynamic "entries" {
    for_each = nonsensitive([for i, v in var.list_values[each.key] : i])
    content {
      value = var.list_values[each.key][entries.value]
    }
  }
  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = length(var.list_values[each.key]) > 0
      error_message = "Missing list entries."
    }
  }
}

resource "google_chronicle_rule" "family" {
  provider        = google-beta
  for_each        = var.selection
  project         = var.project
  location        = var.location
  instance        = var.instance
  text            = file("${path.module}/../${local.rules[each.key].path}")
  deletion_policy = "DEFAULT"
  depends_on      = [google_chronicle_reference_list.managed]
  lifecycle {
    prevent_destroy = true
  }
}

resource "google_chronicle_rule_deployment" "family" {
  provider      = google-beta
  for_each      = var.selection
  project       = var.project
  location      = var.location
  instance      = var.instance
  rule          = google_chronicle_rule.family[each.key].rule_id
  enabled       = each.value != "disabled"
  alerting      = each.value == "alert"
  archived      = false
  run_frequency = "LIVE_CUSTOMIZABLE"
  lifecycle {
    prevent_destroy = true
  }
}
