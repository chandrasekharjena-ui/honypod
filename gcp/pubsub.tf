resource "google_pubsub_topic" "honeypot_events" {
  name = "honeypot-events"

  message_retention_duration = "86400s" # 1 day
}

# Allow the log sink's writer identity to publish to the topic
resource "google_pubsub_topic_iam_member" "log_sink_publisher" {
  topic  = google_pubsub_topic.honeypot_events.name
  role   = "roles/pubsub.publisher"
  member = google_logging_project_sink.honeypot_to_pubsub.writer_identity
}
