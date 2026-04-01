output "honeypot_public_ip" {
  description = "Public IP of the honeypot EC2 instance"
  value       = aws_instance.honeypot.public_ip
}

output "honeypot_public_dns" {
  description = "Public DNS of the honeypot EC2 instance"
  value       = aws_instance.honeypot.public_dns
}

output "cloudwatch_log_group" {
  description = "CloudWatch Log Group for Cowrie events"
  value       = aws_cloudwatch_log_group.cowrie.name
}

output "lambda_function" {
  description = "Lambda function handling alerts"
  value       = aws_lambda_function.honeypot_alerter.function_name
}

output "ssh_note" {
  description = "Note about SSH"
  value       = "SSH is controlled by Cowrie. Do NOT add your own SSH keys."
}
