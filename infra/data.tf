locals {
  apis = toset([
    "storage.googleapis.com", "monitoring.googleapis.com", "run.googleapis.com", "pubsub.googleapis.com", "firestore.googleapis.com", "bigquery.googleapis.com",
    "firebase.googleapis.com", "firebaserules.googleapis.com", "identitytoolkit.googleapis.com",
    "apikeys.googleapis.com", "cloudscheduler.googleapis.com", "iamcredentials.googleapis.com",
    "secretmanager.googleapis.com", "artifactregistry.googleapis.com", "iam.googleapis.com",
  ])
}

resource "google_project_service" "api" {
  for_each           = local.apis
  project            = var.project_id
  service            = each.key
  disable_on_destroy = false
}

resource "google_firebase_project" "seqmo" {
  count      = var.configure_firebase ? 1 : 0
  provider   = google-beta
  project    = var.project_id
  depends_on = [google_project_service.api]
}

resource "google_identity_platform_config" "auth" {
  count   = var.configure_firebase ? 1 : 0
  project = var.project_id
  client {
    permissions {
      disabled_user_signup   = true
      disabled_user_deletion = true
    }
  }
  sign_in {
    allow_duplicate_emails = false
    email {
      enabled           = true
      password_required = true
    }
  }
  depends_on = [google_firebase_project.seqmo]
}

resource "google_apikeys_key" "sign_in" {
  count        = nonsensitive(var.firebase_web_api_key == null) ? 1 : 0
  project      = var.project_id
  name         = "seqmo-auth"
  display_name = "seQmo Firebase Authentication"
  restrictions {
    api_targets {
      service = "identitytoolkit.googleapis.com"
    }
  }
  depends_on = [google_project_service.api]
}

resource "google_firestore_database" "seqmo" {
  project                           = var.project_id
  name                              = "seqmo-monitor"
  location_id                       = var.region
  type                              = "FIRESTORE_NATIVE"
  deletion_policy                   = "ABANDON"
  delete_protection_state           = "DELETE_PROTECTION_ENABLED"
  point_in_time_recovery_enablement = "POINT_IN_TIME_RECOVERY_ENABLED"
  depends_on                        = [google_project_service.api]
}

resource "google_firebaserules_ruleset" "firestore" {
  project = var.project_id
  source {
    files {
      name    = "firestore.rules"
      content = file("${path.module}/firestore.rules")
    }
  }
  depends_on = [google_firestore_database.seqmo, google_firebase_project.seqmo]
}

resource "google_firebaserules_release" "firestore" {
  project      = var.project_id
  name         = "cloud.firestore/${google_firestore_database.seqmo.name}"
  ruleset_name = google_firebaserules_ruleset.firestore.name
}

resource "google_firestore_field" "ttl" {
  for_each   = toset(["eventReceipts", "detectionWindows", "ingestionQuota"])
  project    = var.project_id
  database   = google_firestore_database.seqmo.name
  collection = each.key
  field      = "expiresAt"
  index_config {}
  ttl_config {}
}

locals {
  issue_indexes = {
    status          = ["status", "last_seen"]
    severity        = ["severity", "last_seen"]
    status_severity = ["status", "severity", "last_seen"]
    critical_total  = ["status", "severity"]
  }
}

resource "google_firestore_index" "issues" {
  for_each    = local.issue_indexes
  project     = var.project_id
  database    = google_firestore_database.seqmo.name
  collection  = "issues"
  query_scope = "COLLECTION"
  dynamic "fields" {
    for_each = each.value
    content {
      field_path = fields.value
      order      = fields.value == "last_seen" ? "DESCENDING" : "ASCENDING"
    }
  }
}

resource "google_bigquery_dataset" "events" {
  project    = var.project_id
  dataset_id = "seqmo_monitor"
  location   = var.region
  depends_on = [google_project_service.api]
  lifecycle {
    prevent_destroy = true
  }
}

resource "google_bigquery_table" "events" {
  project                  = var.project_id
  dataset_id               = google_bigquery_dataset.events.dataset_id
  table_id                 = "security_events"
  deletion_protection      = true
  require_partition_filter = true
  schema                   = file("${path.module}/security-events.schema.json")
  clustering               = ["organization_id", "project_id", "category", "event_id"]
  time_partitioning {
    type          = "DAY"
    field         = "received_at"
    expiration_ms = 7776000000
  }
}

resource "google_firestore_field" "delivery_provider" {
  project    = var.project_id
  database   = google_firestore_database.seqmo.name
  collection = "platform_deliveries"
  field      = "providerId"
  index_config {
    indexes {
      order       = "ASCENDING"
      query_scope = "COLLECTION"
    }
    indexes {
      order       = "ASCENDING"
      query_scope = "COLLECTION_GROUP"
    }
  }
}
resource "google_firestore_index" "delivery_due" {
  project     = var.project_id
  database    = google_firestore_database.seqmo.name
  collection  = "platform_deliveries"
  query_scope = "COLLECTION"
  fields {
    field_path = "status"
    order      = "ASCENDING"
  }
  fields {
    field_path = "nextAttempt"
    order      = "ASCENDING"
  }
}

resource "google_firestore_field" "platform_retention" {
  for_each   = toset(["platform_analyses", "platform_reports", "platform_incidents", "platform_protections", "platform_deliveries", "platform_usage", "platform_replays", "auditLogs"])
  project    = var.project_id
  database   = google_firestore_database.seqmo.name
  collection = each.value
  field      = "retentionAt"
  ttl_config {}
  index_config {}
}
