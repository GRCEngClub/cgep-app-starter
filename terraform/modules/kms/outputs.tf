output "key_arn" {
  value       = aws_kms_key.this.arn
  description = "ARN of the customer-managed KMS key."
}