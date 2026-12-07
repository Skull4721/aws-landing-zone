output "log_bucket_name" {
  description = "Name of the central, KMS-encrypted log bucket (CloudTrail and AWS Config)."
  value       = aws_s3_bucket.logs.id
}

output "log_bucket_arn" {
  description = "ARN of the central log bucket."
  value       = aws_s3_bucket.logs.arn
}

output "access_log_bucket_name" {
  description = "Name of the bucket that receives S3 server access logs for the log bucket."
  value       = aws_s3_bucket.access_logs.id
}

output "kms_key_arn" {
  description = "ARN of the KMS key for logs. Reuse it for other CloudWatch Logs groups in this account and region (for example VPC flow logs) and for AWS Config delivery."
  value       = aws_kms_key.logs.arn
}

output "cloudtrail_arn" {
  description = "ARN of the multi-region CloudTrail trail."
  value       = aws_cloudtrail.this.arn
}

output "cloudtrail_log_group_name" {
  description = "CloudWatch Logs group that receives CloudTrail events."
  value       = aws_cloudwatch_log_group.cloudtrail.name
}

output "cis_alarm_names" {
  description = "Map of CIS monitoring check to CloudWatch alarm name."
  value       = { for k, a in aws_cloudwatch_metric_alarm.cis : k => a.alarm_name }
}
