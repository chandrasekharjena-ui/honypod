variable "project_id" {
  description = "GCP project ID"
  type        = string
}

variable "region" {
  description = "GCP region"
  type        = string
  default     = "us-central1"
}

variable "zone" {
  description = "GCP zone"
  type        = string
  default     = "us-central1-a"
}

variable "machine_type" {
  description = "VM machine type"
  type        = string
  default     = "e2-small"
}

variable "alert_email" {
  description = "Email address to receive honeypot alerts"
  type        = string
}

variable "from_email" {
  description = "Verified SendGrid sender email address"
  type        = string
}

variable "sendgrid_api_key" {
  description = "SendGrid API key for sending alert emails"
  type        = string
  sensitive   = true
}
