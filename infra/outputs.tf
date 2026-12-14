output "dashboard_url" {
  value = google_cloud_run_v2_service.dashboard.uri
}

output "ingestion_url" {
  value = google_cloud_run_v2_service.ingestion.uri
}

output "dead_letter_subscription" {
  value = google_pubsub_subscription.dead.id
}
