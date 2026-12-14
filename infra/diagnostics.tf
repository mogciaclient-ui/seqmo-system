# Optional infrastructure only. This file does not activate or run diagnostics by default.
variable "diagnostics_enabled" {
  type    = bool
  default = false
}
variable "diagnostic_project_ids" {
  type    = set(string)
  default = []
  validation {
    condition     = length(var.diagnostic_project_ids) <= 25 && alltrue([for id in var.diagnostic_project_ids : can(regex("^[a-zA-Z0-9_-]{1,100}$", id))])
    error_message = "Provision at most 25 explicit seQmo project IDs."
  }
}
resource "google_service_account" "diagnostics" {
  count        = var.diagnostics_enabled ? 1 : 0
  project      = var.project_id
  account_id   = "seqmo-diagnostics"
  display_name = "seQmo bounded diagnostics worker"
}
# No BigQuery, customer Storage, Secret accessor or IAM administration is granted.
resource "google_project_iam_member" "diagnostics_database" {
  count   = var.diagnostics_enabled ? 1 : 0
  project = var.project_id
  role    = "roles/datastore.user"
  member  = google_service_account.diagnostics[0].member
  condition {
    title      = "seqmo_diagnostics_database_only"
    expression = "resource.name == 'projects/${var.project_id}/databases/${google_firestore_database.seqmo.name}'"
  }
}
resource "google_secret_manager_secret_iam_member" "diagnostics_audit" {
  count     = var.diagnostics_enabled && contains(keys(var.platform_secret_names), "SEQMO_AUDIT_SECRET") ? 1 : 0
  project   = var.project_id
  secret_id = var.platform_secret_names["SEQMO_AUDIT_SECRET"]
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.diagnostics[0].member
}
resource "google_cloud_run_v2_job" "diagnostics" {
  count    = var.diagnostics_enabled ? 1 : 0
  project  = var.project_id
  name     = "seqmo-diagnostics"
  location = var.region
  template {
    task_count = 1
    template {
      service_account = google_service_account.diagnostics[0].email
      max_retries     = 0
      timeout         = "2400s"
      containers {
        image   = var.image
        command = ["node", "scripts/diagnostics-worker.ts"]
        resources {
          limits = { cpu = "1", memory = "1Gi" }
        }
        dynamic "env" {
          for_each = { SEQMO_BACKEND = "gcp", SEQMO_SERVICE_ROLE = "worker", GOOGLE_CLOUD_PROJECT = var.project_id, SEQMO_FIRESTORE_DATABASE = google_firestore_database.seqmo.name, SEQMO_DIAGNOSTIC_PROJECTS = join(",", sort(tolist(var.diagnostic_project_ids))), SEQMO_SOURCE_BINDINGS = var.diagnostic_source_bindings }
          content {
            name  = env.key
            value = env.value
          }
        }
        dynamic "env" {
          for_each = contains(keys(var.platform_secret_names), "SEQMO_AUDIT_SECRET") ? [var.platform_secret_names["SEQMO_AUDIT_SECRET"]] : []
          content {
            name = "SEQMO_AUDIT_SECRET"
            value_source {
              secret_key_ref {
                secret  = env.value
                version = "latest"
              }
            }
          }
        }
      }
    }
  }
  lifecycle {
    precondition {
      condition     = length(var.diagnostic_project_ids) > 0 && contains(keys(var.platform_secret_names), "SEQMO_AUDIT_SECRET")
      error_message = "Diagnostics require explicit project IDs and an audit Secret."
    }
  }
}

variable "diagnostic_source_bindings" {
  type    = string
  default = "[]"
  validation {
    condition     = can(jsondecode(var.diagnostic_source_bindings))
    error_message = "Source bindings must be JSON; runtime validates tenant and source scope."
  }
}
resource "google_cloud_run_v2_job_iam_member" "diagnostics_invoker" {
  count    = var.diagnostics_enabled ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_job.diagnostics[0].name
  role     = "roles/run.invoker"
  member   = google_service_account.invoker["scheduler"].member
}
resource "google_cloud_scheduler_job" "diagnostics" {
  count     = var.diagnostics_enabled ? 1 : 0
  project   = var.project_id
  region    = var.region
  name      = "seqmo-diagnostics"
  schedule  = "*/10 * * * *"
  time_zone = "Asia/Tokyo"
  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/projects/${var.project_id}/locations/${var.region}/jobs/${google_cloud_run_v2_job.diagnostics[0].name}:run"
    body        = base64encode("{}")
    headers     = { "Content-Type" = "application/json" }
    oauth_token {
      service_account_email = google_service_account.invoker["scheduler"].email
      scope                 = "https://www.googleapis.com/auth/cloud-platform"
    }
  }
}
