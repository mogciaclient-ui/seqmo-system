variable "collector_bindings" {
  type        = string
  default     = "[]"
  description = "Non-secret, tenant-scoped collector target bindings. Tokens stay in Secret Manager."
  validation {
    condition     = can(jsondecode(var.collector_bindings))
    error_message = "Collector bindings must be valid JSON; strict resource scope is validated at runtime."
  }
}
variable "collector_secret_names" {
  type    = set(string)
  default = []
  validation {
    condition     = alltrue([for name in var.collector_secret_names : can(regex("^seqmo-connector-[a-zA-Z0-9_-]{1,80}$", name))])
    error_message = "Use dedicated seqmo-connector-* secrets."
  }
}
resource "google_secret_manager_secret_iam_member" "collectors" {
  for_each  = var.collector_secret_names
  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.runtime["worker"].member
}
