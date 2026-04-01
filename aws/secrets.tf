resource "aws_secretsmanager_secret" "sendgrid_api_key" {
  name                    = "honeypot/sendgrid-api-key"
  recovery_window_in_days = 0 # allow immediate deletion
}

resource "aws_secretsmanager_secret_version" "sendgrid_api_key" {
  secret_id     = aws_secretsmanager_secret.sendgrid_api_key.id
  secret_string = var.sendgrid_api_key
}
