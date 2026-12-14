resource "google_storage_bucket" "replays" {
  project                     = var.project_id
  name                        = "${var.project_id}-seqmo-replays"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  lifecycle_rule {
    condition {
      days_since_custom_time              = 0
      send_days_since_custom_time_if_zero = true
    }
    action { type = "Delete" }
  }
  lifecycle_rule {
    condition { age = 30 }
    action { type = "Delete" }
  }
  depends_on = [google_project_service.api]
}
resource "google_storage_bucket_iam_member" "replays" {
  for_each = { dashboard = "roles/storage.objectViewer", ingestion = "roles/storage.objectCreator", worker = "roles/storage.objectAdmin" }
  bucket   = google_storage_bucket.replays.name
  role     = each.value
  member   = google_service_account.runtime[each.key].member
}
variable "platform_secret_names" {
  description = "Existing Secret Manager IDs keyed by runtime environment variable. Include SEQMO_AUDIT_SECRET, optional SEQMO_AI_API_KEY and SEQMO_RESEND_WEBHOOK_SECRET."
  type        = map(string)
  default     = {}
}
variable "ai_model" {
  type    = string
  default = ""
}
variable "cloudflare_secret_names" {
  type    = set(string)
  default = []
  validation {
    condition     = alltrue([for name in var.cloudflare_secret_names : can(regex("^seqmo-cloudflare-[a-zA-Z0-9_-]{1,60}$", name))])
    error_message = "Cloudflare secrets must use a dedicated seqmo-cloudflare-* name."
  }
}
resource "google_secret_manager_secret_iam_member" "platform" {
  for_each  = merge([for service in local.services : { for name, secret in var.platform_secret_names : "${service}/${name}" => { service = service, secret = secret } if contains(service == "dashboard" ? ["SEQMO_AUDIT_SECRET", "SEQMO_AI_API_KEY", "SEQMO_RESEND_WEBHOOK_SECRET"] : service == "worker" ? ["SEQMO_AUDIT_SECRET", "SEQMO_AI_API_KEY"] : ["SEQMO_AUDIT_SECRET"], name) }]...)
  project   = var.project_id
  secret_id = each.value.secret
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.runtime[each.value.service].member
}
resource "google_secret_manager_secret_iam_member" "cloudflare" {
  for_each  = var.cloudflare_secret_names
  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.runtime["worker"].member
}
