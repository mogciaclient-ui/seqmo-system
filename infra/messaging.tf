resource "google_project_service_identity" "pubsub" {
  provider   = google-beta
  project    = var.project_id
  service    = "pubsub.googleapis.com"
  depends_on = [google_project_service.api]
}

resource "google_project_service_identity" "scheduler" {
  provider   = google-beta
  project    = var.project_id
  service    = "cloudscheduler.googleapis.com"
  depends_on = [google_project_service.api]
}

resource "google_service_account_iam_member" "push_token" {
  service_account_id = google_service_account.invoker["push"].name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = google_project_service_identity.pubsub.member
}

resource "google_project_iam_member" "scheduler_agent" {
  project = var.project_id
  role    = "roles/cloudscheduler.serviceAgent"
  member  = google_project_service_identity.scheduler.member
}

resource "google_pubsub_topic" "events" {
  project                    = var.project_id
  name                       = "seqmo-monitor-events"
  message_retention_duration = "604800s"
  depends_on                 = [google_project_service.api]
}

resource "google_pubsub_topic" "dead" {
  project                    = var.project_id
  name                       = "seqmo-monitor-events-dead-letter"
  message_retention_duration = "1209600s"
  depends_on                 = [google_project_service.api]
}

resource "google_pubsub_topic_iam_member" "publish" {
  project = var.project_id
  topic   = google_pubsub_topic.events.name
  role    = "roles/pubsub.publisher"
  member  = google_service_account.runtime["ingestion"].member
}

resource "google_pubsub_topic_iam_member" "forward_dead" {
  project = var.project_id
  topic   = google_pubsub_topic.dead.name
  role    = "roles/pubsub.publisher"
  member  = google_project_service_identity.pubsub.member
}

resource "google_pubsub_subscription" "worker" {
  project                    = var.project_id
  name                       = "seqmo-monitor-events-worker"
  topic                      = google_pubsub_topic.events.id
  ack_deadline_seconds       = 600
  message_retention_duration = "604800s"
  expiration_policy { ttl = "" }
  push_config {
    push_endpoint = "${google_cloud_run_v2_service.worker.uri}/internal/events"
    oidc_token {
      service_account_email = google_service_account.invoker["push"].email
      audience              = local.audience
    }
  }
  retry_policy {
    minimum_backoff = "10s"
    maximum_backoff = "600s"
  }
  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.dead.id
    max_delivery_attempts = 10
  }
  depends_on = [
    google_cloud_run_v2_service_iam_member.worker, google_service_account_iam_member.push_token,
    google_pubsub_topic_iam_member.forward_dead,
  ]
}

resource "google_pubsub_subscription_iam_member" "forward_dead" {
  project      = var.project_id
  subscription = google_pubsub_subscription.worker.name
  role         = "roles/pubsub.subscriber"
  member       = google_project_service_identity.pubsub.member
}

resource "google_pubsub_subscription" "dead" {
  project                    = var.project_id
  name                       = "seqmo-monitor-dead-letter-operator"
  topic                      = google_pubsub_topic.dead.id
  message_retention_duration = "1209600s"
  expiration_policy { ttl = "" }
}

resource "google_cloud_scheduler_job" "mail" {
  count            = var.email == null ? 0 : 1
  project          = var.project_id
  region           = var.region
  name             = "seqmo-monitor-email-outbox"
  schedule         = "* * * * *"
  time_zone        = "Etc/UTC"
  attempt_deadline = "90s"
  http_target {
    uri         = "${google_cloud_run_v2_service.worker.uri}/internal/mail"
    http_method = "POST"
    oidc_token {
      service_account_email = google_service_account.invoker["scheduler"].email
      audience              = local.audience
    }
  }
  depends_on = [google_project_iam_member.scheduler_agent, google_cloud_run_v2_service_iam_member.worker]
}

resource "google_cloud_scheduler_job" "health" {
  project          = var.project_id
  region           = var.region
  name             = "seqmo-monitor-heartbeat-check"
  schedule         = "* * * * *"
  time_zone        = "Etc/UTC"
  attempt_deadline = "540s"
  http_target {
    uri         = "${google_cloud_run_v2_service.worker.uri}/internal/health"
    http_method = "POST"
    oidc_token {
      service_account_email = google_service_account.invoker["scheduler"].email
      audience              = local.audience
    }
  }
  depends_on = [google_project_iam_member.scheduler_agent, google_cloud_run_v2_service_iam_member.worker]
}
