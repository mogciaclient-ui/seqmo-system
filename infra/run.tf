locals {
  services = toset(["dashboard", "ingestion", "worker"])
  audience = "https://seqmo.internal/${var.project_id}/worker"
  common_env = {
    SEQMO_BACKEND                    = "gcp"
    SEQMO_COLLECTOR_BINDINGS         = var.collector_bindings
    SEQMO_COLLECTOR_ALLOWED_SECRETS  = join(",", var.collector_secret_names)
    SEQMO_REPLAY_BUCKET              = google_storage_bucket.replays.name
    SEQMO_AI_MODEL                   = var.ai_model
    SEQMO_OFFICIAL_MONITORING        = tostring(var.official_monitoring_enabled)
    SEQMO_CLOUDFLARE_ALLOWED_SECRETS = join(",", var.cloudflare_secret_names)
    SEQMO_FIRESTORE_DATABASE         = google_firestore_database.seqmo.name
    GOOGLE_CLOUD_PROJECT             = var.project_id
  }
  bq_env = {
    SEQMO_BQ_LOCATION  = var.region
    SEQMO_BQ_DATASET   = google_bigquery_dataset.events.dataset_id
    SEQMO_BQ_MAX_BYTES = tostring(var.bq_max_bytes)
  }
}

resource "google_service_account" "runtime" {
  for_each     = local.services
  project      = var.project_id
  account_id   = "seqmo-monitor-${each.key}"
  display_name = "seQmo ${each.key} runtime"
  depends_on   = [google_project_service.api]
}
resource "google_service_account" "invoker" {
  for_each     = toset(["push", "scheduler"])
  project      = var.project_id
  account_id   = "seqmo-monitor-${each.key}"
  display_name = "seQmo ${each.key} invoker"
  depends_on   = [google_project_service.api]
}

resource "google_project_iam_member" "datastore" {
  for_each = local.services
  project  = var.project_id
  role     = "roles/datastore.user"
  member   = google_service_account.runtime[each.key].member
  condition {
    title      = "seqmo_monitor_database_only"
    expression = "resource.name == 'projects/${var.project_id}/databases/${google_firestore_database.seqmo.name}'"
  }
}

resource "google_project_iam_custom_role" "session" {
  project     = var.project_id
  role_id     = "seqmoFirebaseSession"
  title       = "seQmo Firebase session and user lookup"
  permissions = ["firebaseauth.users.createSession", "firebaseauth.users.get"]
  depends_on  = [google_project_service.api]
}
resource "google_project_iam_member" "session" {
  project = var.project_id
  role    = google_project_iam_custom_role.session.name
  member  = google_service_account.runtime["dashboard"].member
}

resource "google_project_iam_member" "dashboard_query" {
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = google_service_account.runtime["dashboard"].member
}
resource "google_bigquery_table_iam_member" "analytics" {
  for_each   = { dashboard = "roles/bigquery.dataViewer", worker = "roles/bigquery.dataEditor" }
  project    = var.project_id
  dataset_id = google_bigquery_dataset.events.dataset_id
  table_id   = google_bigquery_table.events.table_id
  role       = each.value
  member     = google_service_account.runtime[each.key].member
}

resource "google_secret_manager_secret_iam_member" "resend" {
  count     = var.email == null ? 0 : 1
  project   = var.project_id
  secret_id = var.email.secret_name
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.runtime["worker"].member
}

resource "google_cloud_run_v2_service" "dashboard" {
  project              = var.project_id
  name                 = "seqmo-monitor-dashboard"
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true
  deletion_protection  = true
  template {
    service_account                  = google_service_account.runtime["dashboard"].email
    timeout                          = "60s"
    max_instance_request_concurrency = 20
    scaling {
      max_instance_count = 10
    }
    containers {
      dynamic "env" {
        for_each = { for name, secret in var.platform_secret_names : name => secret if contains(["SEQMO_AUDIT_SECRET", "SEQMO_AI_API_KEY", "SEQMO_RESEND_WEBHOOK_SECRET"], name) }
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = env.value
              version = "latest"
            }
          }
        }
      }
      image = var.image
      resources {
        limits = { cpu = "1", memory = "1Gi" }
      }
      env {
        name  = "SEQMO_FIREBASE_WEB_API_KEY"
        value = var.firebase_web_api_key == null ? google_apikeys_key.sign_in[0].key_string : var.firebase_web_api_key
      }
      dynamic "env" {
        for_each = merge(local.common_env, local.bq_env, { SEQMO_SERVICE_ROLE = "dashboard" })
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }
  depends_on = [google_identity_platform_config.auth, google_project_iam_member.session, google_secret_manager_secret_iam_member.platform, google_storage_bucket_iam_member.replays]
}

resource "google_cloud_run_v2_service" "ingestion" {
  project              = var.project_id
  name                 = "seqmo-monitor-ingestion"
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true
  deletion_protection  = true
  template {
    service_account                  = google_service_account.runtime["ingestion"].email
    timeout                          = "30s"
    max_instance_request_concurrency = 30
    scaling {
      max_instance_count = 12
    }
    containers {
      dynamic "env" {
        for_each = { for name, secret in var.platform_secret_names : name => secret if contains(["SEQMO_AUDIT_SECRET"], name) }
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = env.value
              version = "latest"
            }
          }
        }
      }
      image = var.image
      resources {
        limits = { cpu = "1", memory = "1Gi" }
      }
      dynamic "env" {
        for_each = merge(local.common_env, {
          SEQMO_SERVICE_ROLE = "ingestion"
          SEQMO_EVENTS_TOPIC = google_pubsub_topic.events.name
        })
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }
  depends_on = [google_pubsub_topic_iam_member.publish, google_secret_manager_secret_iam_member.platform, google_storage_bucket_iam_member.replays]
}

resource "google_cloud_run_v2_service" "worker" {
  project             = var.project_id
  name                = "seqmo-monitor-worker"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  custom_audiences    = [local.audience]
  deletion_protection = true
  template {
    service_account                  = google_service_account.runtime["worker"].email
    timeout                          = "570s"
    max_instance_request_concurrency = 4
    scaling {
      max_instance_count = 12
    }
    containers {
      dynamic "env" {
        for_each = { for name, secret in var.platform_secret_names : name => secret if contains(["SEQMO_AUDIT_SECRET", "SEQMO_AI_API_KEY"], name) }
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = env.value
              version = "latest"
            }
          }
        }
      }
      image = coalesce(var.worker_image, var.image)
      resources {
        limits = { cpu = "1", memory = "1Gi" }
      }
      dynamic "env" {
        for_each = merge(local.common_env, local.bq_env, {
          SEQMO_SERVICE_ROLE          = "worker"
          SEQMO_FIREBASE_AUTH_SOURCES = jsonencode(local.firebase_auth_sources)
          SEQMO_EVENTS_SUBSCRIPTION   = "projects/${var.project_id}/subscriptions/seqmo-monitor-events-worker"
          SEQMO_WORKER_AUDIENCE       = local.audience
          SEQMO_PUSH_INVOKER          = google_service_account.invoker["push"].email
          SEQMO_SCHEDULER_INVOKER     = google_service_account.invoker["scheduler"].email
          SEQMO_DASHBOARD_ORIGIN      = coalesce(var.dashboard_origin, google_cloud_run_v2_service.dashboard.uri)
        }, var.email == null ? {} : { SEQMO_EMAIL_FROM = var.email.from })
        content {
          name  = env.key
          value = env.value
        }
      }
      dynamic "env" {
        for_each = var.email == null ? [] : [var.email.secret_name]
        content {
          name = "SEQMO_RESEND_API_KEY"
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
  depends_on = [google_secret_manager_secret_iam_member.resend, google_bigquery_table_iam_member.analytics, google_project_iam_member.worker_query, google_secret_manager_secret_iam_member.platform, google_storage_bucket_iam_member.replays]
}

resource "google_cloud_run_v2_service_iam_member" "worker" {
  for_each = toset(["push", "scheduler"])
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.worker.name
  role     = "roles/run.invoker"
  member   = google_service_account.invoker[each.key].member
}

# Scheduled AI comparisons and reports execute bounded aggregate queries in the worker.
resource "google_project_iam_member" "worker_query" {
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = google_service_account.runtime["worker"].member
}
