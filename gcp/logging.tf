# Log-based metric: count login attempts from Cowrie
resource "google_logging_metric" "login_attempts" {
  name   = "honeypot/login_attempts"
  filter = "logName=\"projects/${var.project_id}/logs/cowrie-honeypot\" jsonPayload.eventid=~\"cowrie.login\""

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
    labels {
      key         = "eventid"
      value_type  = "STRING"
      description = "Cowrie event type (login.success or login.failed)"
    }
  }

  label_extractors = {
    "eventid" = "EXTRACT(jsonPayload.eventid)"
  }
}

# Log-based metric: count new connections
resource "google_logging_metric" "new_connections" {
  name   = "honeypot/new_connections"
  filter = "logName=\"projects/${var.project_id}/logs/cowrie-honeypot\" jsonPayload.eventid=\"cowrie.session.connect\""

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Notification channel (email)
resource "google_monitoring_notification_channel" "email" {
  display_name = "Honeypot Alert Email"
  type         = "email"

  labels = {
    email_address = var.alert_email
  }
}

# Alert: successful login to honeypot (should never happen legitimately)
resource "google_monitoring_alert_policy" "login_success" {
  display_name = "Honeypot: Successful Login"
  combiner     = "OR"

  conditions {
    display_name = "Successful login detected"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/honeypot/login_attempts\" AND metric.labels.eventid=\"cowrie.login.success\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [google_monitoring_notification_channel.email.id]

  alert_strategy {
    auto_close = "604800s"
  }
}

# Alert: connection spike (>50 new connections in 5 min)
resource "google_monitoring_alert_policy" "connection_spike" {
  display_name = "Honeypot: Connection Spike"
  combiner     = "OR"

  conditions {
    display_name = "High connection volume"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/honeypot/new_connections\""
      duration        = "0s"
      comparison      = "COMPARISON_GT"
      threshold_value = 50
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }

  notification_channels = [google_monitoring_notification_channel.email.id]

  alert_strategy {
    auto_close = "604800s"
  }
}

# Log sink → Pub/Sub (triggers Cloud Function for enrichment + email)
resource "google_logging_project_sink" "honeypot_to_pubsub" {
  name        = "honeypot-logs-to-pubsub"
  destination = "pubsub.googleapis.com/${google_pubsub_topic.honeypot_events.id}"

  # Only forward interesting Cowrie events to reduce cost
  filter = "logName=\"projects/${var.project_id}/logs/cowrie-honeypot\" jsonPayload.eventid=~\"cowrie\\.(session\\.connect|login\\.(success|failed)|command\\.input|session\\.file_download|session\\.file_upload)\""

  unique_writer_identity = true
}

# Export honeypot logs to a dedicated bucket for retention
resource "google_storage_bucket" "honeypot_logs" {
  name          = "${var.project_id}-honeypot-logs"
  location      = var.region
  force_destroy = false

  uniform_bucket_level_access = true

  retention_policy {
    retention_period = 7776000 # 90 days
  }
}

resource "google_logging_project_sink" "honeypot_to_gcs" {
  name        = "honeypot-logs-to-gcs"
  destination = "storage.googleapis.com/${google_storage_bucket.honeypot_logs.name}"
  filter      = "logName=\"projects/${var.project_id}/logs/cowrie-honeypot\""

  unique_writer_identity = true
}

resource "google_storage_bucket_iam_member" "log_sink_writer" {
  bucket = google_storage_bucket.honeypot_logs.name
  role   = "roles/storage.objectCreator"
  member = google_logging_project_sink.honeypot_to_gcs.writer_identity
}
