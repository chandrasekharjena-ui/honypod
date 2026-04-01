# Log group for Cowrie events
resource "aws_cloudwatch_log_group" "cowrie" {
  name              = "/honeypot/cowrie"
  retention_in_days = 90
}

# Subscription filter — send all Cowrie JSON logs to Lambda
resource "aws_cloudwatch_log_subscription_filter" "to_lambda" {
  name            = "honeypot-to-lambda"
  log_group_name  = aws_cloudwatch_log_group.cowrie.name
  filter_pattern  = ""   # all events — Lambda does the filtering
  destination_arn = aws_lambda_function.honeypot_alerter.arn

  depends_on = [aws_lambda_permission.allow_cloudwatch]
}

# Metric filter: login attempts
resource "aws_cloudwatch_log_metric_filter" "login_attempts" {
  name           = "honeypot-login-attempts"
  log_group_name = aws_cloudwatch_log_group.cowrie.name
  pattern        = "{ $.eventid = \"cowrie.login*\" }"

  metric_transformation {
    name      = "LoginAttempts"
    namespace = "Honeypot"
    value     = "1"
  }
}

# Metric filter: new connections
resource "aws_cloudwatch_log_metric_filter" "connections" {
  name           = "honeypot-connections"
  log_group_name = aws_cloudwatch_log_group.cowrie.name
  pattern        = "{ $.eventid = \"cowrie.session.connect\" }"

  metric_transformation {
    name      = "NewConnections"
    namespace = "Honeypot"
    value     = "1"
  }
}

# SNS topic for CloudWatch alarm notifications
resource "aws_sns_topic" "alarms" {
  name = "honeypot-alarms"
}

resource "aws_sns_topic_subscription" "alarm_email" {
  topic_arn = aws_sns_topic.alarms.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Alarm: successful login (any count > 0)
resource "aws_cloudwatch_metric_alarm" "login_success" {
  alarm_name          = "honeypot-login-success"
  alarm_description   = "Successful login to honeypot detected"
  namespace           = "Honeypot"
  metric_name         = "LoginAttempts"
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

# Alarm: connection spike (>50 in 5 minutes)
resource "aws_cloudwatch_metric_alarm" "connection_spike" {
  alarm_name          = "honeypot-connection-spike"
  alarm_description   = "High volume of connections to honeypot"
  namespace           = "Honeypot"
  metric_name         = "NewConnections"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 50
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}
