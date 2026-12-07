output "topic_arn" {
  description = "ARN of the encrypted security alerts SNS topic. Pass it to alarms and EventBridge rules."
  value       = aws_sns_topic.security_alerts.arn
}

output "topic_name" {
  description = "Name of the security alerts SNS topic."
  value       = aws_sns_topic.security_alerts.name
}

output "kms_key_arn" {
  description = "ARN of the customer managed KMS key that encrypts the topic."
  value       = aws_kms_key.sns.arn
}

output "email_subscription_count" {
  description = "Number of email subscriptions created. Each one stays pending until the recipient confirms it."
  value       = length(aws_sns_topic_subscription.email)
}
