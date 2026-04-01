output "honeypot_public_ip" {
  description = "Public IP of the honeypot VM"
  value       = google_compute_instance.honeypot.network_interface[0].access_config[0].nat_ip
}

output "honeypot_internal_ip" {
  description = "Internal IP of the honeypot VM"
  value       = google_compute_instance.honeypot.network_interface[0].network_ip
}

output "log_bucket" {
  description = "GCS bucket storing honeypot logs"
  value       = google_storage_bucket.honeypot_logs.name
}

output "cloud_function" {
  description = "Cloud Function name handling alerts"
  value       = google_cloudfunctions2_function.honeypot_alerter.name
}

output "ssh_note" {
  description = "Note about SSH access"
  value       = "SSH is controlled by Cowrie. Do NOT add your own SSH keys to this VM."
}
