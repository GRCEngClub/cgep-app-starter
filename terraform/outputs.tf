output "api_url" {
  value       = "${aws_apigatewayv2_api.intake.api_endpoint}/intake"
  description = "POST /intake endpoint."
}

output "intake_table" {
  value       = aws_dynamodb_table.intake.name
  description = "DynamoDB table holding patient submissions."
}

output "uploads_bucket" {
  value       = aws_s3_bucket.uploads.id
  description = "S3 bucket where intake attachments land."
}

output "lambda_function_name" {
  value = aws_lambda_function.intake.function_name
}

output "vpc_id" {
  value = aws_vpc.main.id
}

output "private_subnet_ids" {
  value = aws_subnet.private[*].id
}

output "vault_name" {
  value       = aws_s3_bucket.vault.id
  description = "S3 bucket name of the compliance evidence vault."
}

output "trail_name" {
  value       = aws_cloudtrail.mgmt.name
  description = "CloudTrail name for verify commands."
}

output "trail_bucket" {
  value       = aws_s3_bucket.trail.id
  description = "S3 bucket receiving CloudTrail logs."
}

output "github_plan_role_arn" {
  value       = aws_iam_role.github["plan"].arn
  description = "GitHub Actions planning role."
}

output "github_apply_role_arn" {
  value       = aws_iam_role.github["apply"].arn
  description = "GitHub Actions deployment role."
}
