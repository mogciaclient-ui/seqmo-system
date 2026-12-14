# Keep this independent of Cloud Run so a Vercel outage is observed separately.
resource "google_monitoring_uptime_check_config" "public_dashboard" {
  count        = var.dashboard_origin == null ? 0 : 1
  project      = var.project_id
  display_name = "seQmo public dashboard liveness"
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
    labels = { project_id = var.project_id, host = trimprefix(var.dashboard_origin, "https://") }
  }
  depends_on = [google_project_service.api]
}

resource "google_monitoring_alert_policy" "public_dashboard" {
  count                 = var.dashboard_origin == null ? 0 : 1
  project               = var.project_id
  display_name          = "seQmo public dashboard unavailable"
  combiner              = "OR"
  notification_channels = local.critical_notification_channels
  severity              = "CRITICAL"
  documentation {
    mime_type = "text/markdown"
    content   = "seQmo.の本番管理画面へ接続できません。担当: MOGCIA。Vercel・DNS・TLSと直近の変更を確認してください。監視対象の障害とは区別してください。"
  }
  conditions {
    display_name = "Public dashboard failing for 3 minutes"
    condition_threshold {
      filter          = "resource.type = \"uptime_url\" AND metric.type = \"monitoring.googleapis.com/uptime_check/check_passed\" AND metric.labels.check_id = \"${google_monitoring_uptime_check_config.public_dashboard[0].uptime_check_id}\""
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
