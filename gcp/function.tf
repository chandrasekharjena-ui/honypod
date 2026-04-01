resource "google_service_account" "honeypot_function" {
  account_id   = "honeypot-function"
  display_name = "Honeypot Cloud Function Service Account"
}

resource "google_project_iam_member" "function_logging" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.honeypot_function.email}"
}

# Bucket to store Cloud Function source zip
resource "google_storage_bucket" "function_source" {
  name                        = "${var.project_id}-honeypot-fn-src"
  location                    = var.region
  uniform_bucket_level_access = true
  force_destroy               = true
}

data "archive_file" "function_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../functions"
  output_path = "${path.module}/.build/honeypot_function.zip"
}

resource "google_storage_bucket_object" "function_zip" {
  name   = "honeypot_function_${data.archive_file.function_zip.output_md5}.zip"
  bucket = google_storage_bucket.function_source.name
  source = data.archive_file.function_zip.output_path
}

resource "google_cloudfunctions2_function" "honeypot_alerter" {
  name     = "honeypot-alerter"
  location = var.region

  build_config {
    runtime     = "python311"
    entry_point = "process_honeypot_event"

    source {
      storage_source {
        bucket = google_storage_bucket.function_source.name
        object = google_storage_bucket_object.function_zip.name
      }
    }
  }

  service_config {
    min_instance_count             = 0
    max_instance_count             = 5
    available_memory               = "256M"
    timeout_seconds                = 60
    service_account_email          = google_service_account.honeypot_function.email
    ingress_settings               = "ALLOW_INTERNAL_ONLY"
    all_traffic_on_latest_revision = true

    environment_variables = {
      ALERT_EMAIL = var.alert_email
      FROM_EMAIL  = var.from_email
    }

    # Inject SendGrid key from Secret Manager at runtime
    secret_environment_variables {
      key        = "SENDGRID_API_KEY"
      project_id = var.project_id
      secret     = google_secret_manager_secret.sendgrid_api_key.secret_id
      version    = "latest"
    }
  }

  event_trigger {
    trigger_region        = var.region
    event_type            = "google.cloud.pubsub.topic.v1.messagePublished"
    pubsub_topic          = google_pubsub_topic.honeypot_events.id
    retry_policy          = "RETRY_POLICY_RETRY"
    service_account_email = google_service_account.honeypot_function.email
  }

  depends_on = [
    google_secret_manager_secret_version.sendgrid_api_key,
    google_project_iam_member.function_logging,
  ]
}
