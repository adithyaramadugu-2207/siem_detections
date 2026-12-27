terraform {
  required_version = ">= 1.9, < 2.0"
  required_providers {
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 8.12.0"
    }
  }
  backend "gcs" {}
}

variable "tenant" {
  type = object({ project = string, location = string, instance = string })
}

provider "google-beta" {
  project = var.tenant.project
}

locals {
  rules = yamldecode(file("${path.module}/secops_rules.yaml"))
  lists = yamldecode(file("${path.module}/secops_reference_lists.yaml"))
  formats = {
    STRING = "REFERENCE_LIST_SYNTAX_TYPE_PLAIN_TEXT_STRING"
    CIDR   = "REFERENCE_LIST_SYNTAX_TYPE_CIDR"
    REGEX  = "REFERENCE_LIST_SYNTAX_TYPE_REGEX"
  }
}

resource "google_chronicle_reference_list" "managed" {
  provider          = google-beta
  for_each          = local.lists
  project           = var.tenant.project
  location          = var.tenant.location
  instance          = var.tenant.instance
  reference_list_id = each.key
  description       = each.value.description
  syntax_type       = local.formats[each.value.type]
  dynamic "entries" {
    for_each = toset(compact([for line in split("\n", file("${path.module}/reference_lists/${each.key}.txt")) : trimspace(line)]))
    content {
      value = entries.value
    }
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "google_chronicle_rule" "login" {
  provider        = google-beta
  for_each        = local.rules
  project         = var.tenant.project
  location        = var.tenant.location
  instance        = var.tenant.instance
  text            = file("${path.module}/../${each.key}.yaral")
  deletion_policy = "DEFAULT"
  depends_on      = [google_chronicle_reference_list.managed]
  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = can(regex("^[a-z][a-z0-9_]*$", each.key))
      error_message = "Use the rule identifier as the YAML key."
    }
  }
}

resource "google_chronicle_rule_deployment" "login" {
  provider      = google-beta
  for_each      = local.rules
  project       = var.tenant.project
  location      = var.tenant.location
  instance      = var.tenant.instance
  rule          = google_chronicle_rule.login[each.key].rule_id
  enabled       = each.value.enabled
  alerting      = each.value.alerting
  archived      = each.value.archived
  run_frequency = each.value.run_frequency
  lifecycle {
    precondition {
      condition     = (!each.value.alerting || each.value.enabled) && !(each.value.archived && each.value.enabled)
      error_message = "Alerting requires an enabled rule. An archived rule must be disabled."
    }
  }
}
