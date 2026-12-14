# These alerts run outside the seQmo worker, so worker failure cannot suppress them.
resource "google_monitoring_notification_channel" "critical_email" {
  count        = var.monitoring_critical_email == null ? 0 : 1
  project      = var.project_id
  display_name = "seQmo critical platform incidents"
  type         = "email"
  labels       = { email_address = var.monitoring_critical_email }
  enabled      = true
  depends_on   = [google_project_service.api]
}

locals {
  critical_notification_channels = concat(var.monitoring_notification_channels, google_monitoring_notification_channel.critical_email[*].name)
}

resource "google_monitoring_uptime_check_config" "platform" {
  for_each     = { dashboard = google_cloud_run_v2_service.dashboard.uri, ingestion = google_cloud_run_v2_service.ingestion.uri }
  project      = var.project_id
  display_name = "seQmo ${each.key} liveness"
  timeout      = "10s"
  period       = "60s"
  http_check {
    path           = "/health"
    port           = 443
    use_ssl        = true
    validate_ssl   = true
    request_method = "GET"
  }
  monitored_resource {
    type   = "uptime_url"
    labels = { project_id = var.project_id, host = trimprefix(each.value, "https://") }
  }
  depends_on = [google_project_service.api]
}

resource "google_monitoring_alert_policy" "platform" {
  for_each              = google_monitoring_uptime_check_config.platform
  project               = var.project_id
  display_name          = "seQmo ${each.key} unavailable"
  combiner              = "OR"
  notification_channels = local.critical_notification_channels
  severity              = "CRITICAL"
  documentation {
    mime_type = "text/markdown"
    content   = "seQmo.の監視基盤へ接続できません。担当: MOGCIA。ダッシュボードのVercel・DNSと収集基盤のCloud Runの稼働、直近の変更を確認し、復旧後にイベント収集・通知の再開を確認してください。"
  }
  conditions {
    display_name = "Liveness check failing for 3 minutes"
    condition_threshold {
      filter          = "resource.type = \"uptime_url\" AND metric.type = \"monitoring.googleapis.com/uptime_check/check_passed\" AND metric.labels.check_id = \"${each.value.uptime_check_id}\""
      comparison      = "COMPARISON_LT"
      threshold_value = 1
      duration        = "180s"
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_FRACTION_TRUE"
      }
      trigger { count = 2 }
    }
  }
}

resource "google_monitoring_alert_policy" "queue" {
  project               = var.project_id
  display_name          = "seQmo event processing delayed"
  combiner              = "OR"
  notification_channels = local.critical_notification_channels
  severity              = "CRITICAL"
  documentation {
    mime_type = "text/markdown"
    content   = "seQmo.の監視イベント処理が遅延しています。担当: MOGCIA。Pub/Subの未処理件数とworkerのエラーを確認し、復旧後にデータ欠損の有無を確認してください。"
  }
  conditions {
    display_name = "Oldest unacknowledged event exceeds 5 minutes"
    condition_threshold {
      filter          = "resource.type = \"pubsub_subscription\" AND resource.labels.subscription_id = \"${google_pubsub_subscription.worker.name}\" AND metric.type = \"pubsub.googleapis.com/subscription/oldest_unacked_message_age\""
      comparison      = "COMPARISON_GT"
      threshold_value = 300
      duration        = "120s"
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MAX"
      }
      trigger { count = 1 }
    }
  }
  depends_on = [google_project_service.api]
}

resource "google_monitoring_alert_policy" "health_scheduler" {
  count                 = length(var.monitoring_notification_channels) > 0 || var.monitoring_critical_email != null ? 1 : 0
  project               = var.project_id
  display_name          = "seQmo monitoring sweep failed"
  combiner              = "OR"
  notification_channels = local.critical_notification_channels
  severity              = "CRITICAL"
  documentation {
    mime_type = "text/markdown"
    content   = "seQmo.の監視巡回処理に失敗しました。担当: MOGCIA。Cloud Schedulerとworkerを確認し、最後に監視できた時刻と監視不能期間を調査してください。"
  }
  conditions {
    display_name = "Monitoring scheduler execution failed"
    condition_matched_log {
      filter = "resource.type=\"cloud_scheduler_job\" AND resource.labels.job_id=\"${google_cloud_scheduler_job.health.name}\" AND severity>=ERROR"
    }
  }
  alert_strategy {
    auto_close = "1800s"
    notification_rate_limit { period = "300s" }
  }
  depends_on = [google_project_service.api]
}
