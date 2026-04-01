resource "google_compute_network" "honeypot" {
  name                    = "honeypot-network"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "honeypot" {
  name          = "honeypot-subnet"
  ip_cidr_range = "10.10.0.0/24"
  region        = var.region
  network       = google_compute_network.honeypot.id

  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 1.0
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

# Allow all inbound traffic — honeypot should be reachable by attackers
resource "google_compute_firewall" "allow_inbound" {
  name    = "honeypot-allow-inbound"
  network = google_compute_network.honeypot.name

  direction = "INGRESS"
  priority  = 1000

  allow {
    protocol = "tcp"
    ports    = ["21", "22", "23", "25", "80", "443", "445", "1433", "3306", "3389", "5432", "5900", "8080", "8443"]
  }

  allow {
    protocol = "icmp"
  }

  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["honeypot"]
}

# Block all outbound except to GCP APIs (logging, monitoring)
# Prevents honeypot from being used as a jump host
resource "google_compute_firewall" "deny_outbound" {
  name    = "honeypot-deny-outbound"
  network = google_compute_network.honeypot.name

  direction = "EGRESS"
  priority  = 1000

  deny {
    protocol = "all"
  }

  destination_ranges = ["0.0.0.0/0"]
  target_tags        = ["honeypot"]
}

resource "google_compute_firewall" "allow_outbound_gcp" {
  name    = "honeypot-allow-outbound-gcp"
  network = google_compute_network.honeypot.name

  direction = "EGRESS"
  priority  = 900

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }

  # GCP APIs and logging endpoints
  destination_ranges = ["199.36.153.8/30", "199.36.153.4/30", "34.126.0.0/18"]
  target_tags        = ["honeypot"]
}
