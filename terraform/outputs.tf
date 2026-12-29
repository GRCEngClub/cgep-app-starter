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

output "phi_kms_key_arn" {
  value       = aws_kms_key.phi.arn
  description = "Customer-managed KMS key for PHI encryption."
}

output "evidence_bucket" {
  value       = aws_s3_bucket.evidence.id
  description = "Object-Locked bucket for retained capstone evidence."
}

output "trail_name" {
  value       = aws_cloudtrail.audit.name
  description = "Multi-region management-event CloudTrail trail."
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

output "aws_region" {
  value       = var.aws_region
  description = "AWS region containing the governed workload."
}

output "github_actions_role_arn" {
  value       = aws_iam_role.github_actions.arn
  description = "OIDC-trusted GitHub Actions role; attach a reviewed deployment permission policy before use."
}

output "github_evidence_main_role_arn" {
  value       = aws_iam_role.github_evidence_main.arn
  description = "OIDC role restricted to writing evidence under the main/ S3 prefix."
}

output "github_evidence_pr_role_arn" {
  value       = aws_iam_role.github_evidence_pr.arn
  description = "OIDC role restricted to writing evidence under the pr/ S3 prefix from the pr-evidence environment."
}
