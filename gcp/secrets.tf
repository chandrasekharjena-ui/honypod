resource "google_secret_manager_secret" "sendgrid_api_key" {
  secret_id = "honeypot-sendgrid-api-key"

  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_version" "sendgrid_api_key" {
  secret      = google_secret_manager_secret.sendgrid_api_key.id
  secret_data = var.sendgrid_api_key
}

# Allow the Cloud Function service account to read the secret
resource "google_secret_manager_secret_iam_member" "function_can_read" {
  secret_id = google_secret_manager_secret.sendgrid_api_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.honeypot_function.email}"
}
