terraform {
  required_version = ">= 1.5"
  backend "gcs" {}
  required_providers {
    google = { source = "hashicorp/google", version = "~> 6.0" }
  }
}
variable "project_id" { type = string }
variable "project_number" { type = string }
variable "team_slug" { type = string }
variable "vercel_project_name" { type = string }
variable "service_account_email" { type = string }
variable "pool_id" {
  type    = string
  default = "seqmo-vercel"
}
variable "environment" {
  type    = string
  default = "production"
  validation {
    condition     = contains(["production", "preview"], var.environment)
    error_message = "Use production or preview, with separate state and service accounts."
  }
}
provider "google" { project = var.project_id }

resource "google_project_service" "federation" {
  for_each           = toset(["sts.googleapis.com", "iamcredentials.googleapis.com"])
  project            = var.project_id
  service            = each.key
  disable_on_destroy = false
}
locals {
  subject = "owner:${var.team_slug}:project:${var.vercel_project_name}:environment:${var.environment}"
}
resource "google_iam_workload_identity_pool" "vercel" {
  project                   = var.project_id
  workload_identity_pool_id = var.pool_id
  display_name              = "seQmo Vercel ${var.environment}"
  depends_on                = [google_project_service.federation]
}
resource "google_iam_workload_identity_pool_provider" "vercel" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.vercel.workload_identity_pool_id
  workload_identity_pool_provider_id = "vercel"
  attribute_mapping                  = { "google.subject" = "assertion.sub" }
  attribute_condition                = "assertion.sub == '${local.subject}'"
  oidc {
    issuer_uri        = "https://oidc.vercel.com/${var.team_slug}"
    allowed_audiences = ["https://vercel.com/${var.team_slug}"]
  }
}
resource "google_service_account_iam_member" "vercel" {
  service_account_id = "projects/${var.project_id}/serviceAccounts/${var.service_account_email}"
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/projects/${var.project_number}/locations/global/workloadIdentityPools/${google_iam_workload_identity_pool.vercel.workload_identity_pool_id}/subject/${local.subject}"
  depends_on         = [google_iam_workload_identity_pool_provider.vercel]
}
output "vercel_environment_identifiers" {
  value = {
    GOOGLE_CLOUD_PROJECT        = var.project_id
    SEQMO_GCP_PROJECT_NUMBER    = var.project_number
    SEQMO_GCP_IDENTITY_POOL     = var.pool_id
    SEQMO_GCP_IDENTITY_PROVIDER = "vercel"
    SEQMO_GCP_SERVICE_ACCOUNT   = var.service_account_email
  }
}
