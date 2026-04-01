resource "google_service_account" "honeypot" {
  account_id   = "honeypot-vm"
  display_name = "Honeypot VM Service Account"
}

# Allow the VM to write logs and metrics only
resource "google_project_iam_member" "honeypot_logging" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.honeypot.email}"
}

resource "google_project_iam_member" "honeypot_metrics" {
  project = var.project_id
  role    = "roles/monitoring.metricWriter"
  member  = "serviceAccount:${google_service_account.honeypot.email}"
}

resource "google_compute_instance" "honeypot" {
  name         = "honeypot"
  machine_type = var.machine_type
  zone         = var.zone

  tags = ["honeypot"]

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
      size  = 20
      type  = "pd-standard"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.honeypot.id

    access_config {
      # Ephemeral public IP — attackers need to reach this
    }
  }

  metadata = {
    startup-script = file("${path.module}/startup.sh")
    # Disable OS Login so Cowrie controls SSH entirely
    enable-oslogin = "FALSE"
  }

  service_account {
    email  = google_service_account.honeypot.email
    scopes = ["cloud-platform"]
  }

  # Shielded VM for host integrity
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
}
