variable "firebase_auth_sources" {
  description = "Trusted source log views and monitoring destinations. Authentication failures must not identify a customer tenant from supplied login input."
  type = map(object({
    source_project  = string
    location        = string
    bucket          = string
    organization_id = string
    project_id      = string
    environment     = string
  }))
  default = {}
}
resource "google_logging_log_view" "firebase_auth" {
  for_each        = var.firebase_auth_sources
  name            = "seqmo-auth"
  parent          = "projects/${each.value.source_project}"
  location        = each.value.location
  bucket          = each.value.bucket
  filter          = "SOURCE(\"projects/${each.value.source_project}\") AND LOG_ID(\"identitytoolkit.googleapis.com/requests\")"
  description     = "seQmo authentication monitoring only"
  deletion_policy = "PREVENT"
}
resource "google_logging_log_view_iam_member" "firebase_auth" {
  for_each = var.firebase_auth_sources
  parent   = google_logging_log_view.firebase_auth[each.key].parent
  location = google_logging_log_view.firebase_auth[each.key].location
  bucket   = google_logging_log_view.firebase_auth[each.key].bucket
  name     = google_logging_log_view.firebase_auth[each.key].name
  role     = "roles/logging.viewAccessor"
  member   = google_service_account.runtime["worker"].member
}
locals {
  firebase_auth_sources = [for key, source in var.firebase_auth_sources : {
    sourceProject  = source.source_project
    view           = "projects/${source.source_project}/locations/${source.location}/buckets/${source.bucket}/views/seqmo-auth"
    organizationId = source.organization_id
    projectId      = source.project_id
    environment    = source.environment
  }]
}
