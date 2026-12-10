locals {
  github_subject   = "repo:sirchiles@253379017/cgep-capstone@1490504746"
  state_object_arn = "arn:aws:s3:::acme-health-intake-tfstate-ccb49857/capstone/terraform.tfstate"
}

# Reuse the existing GitHub OIDC provider.
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

# Separate planning and deployment identities.
resource "aws_iam_role" "github" {
  for_each = {
    plan  = "pull_request"
    apply = "ref:refs/heads/main"
  }

  name = "${local.name_prefix}-github-${each.key}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = data.aws_iam_openid_connect_provider.github.arn
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "${local.github_subject}:${each.value}"
        }
      }
    }]
  })
}

# Retain Lab 4.3's infrastructure inspection permissions.
resource "aws_iam_role_policy_attachment" "github_readonly" {
  for_each = aws_iam_role.github

  role       = each.value.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# Shared state-locking and evidence permissions.
resource "aws_iam_role_policy" "github_common" {
  for_each = aws_iam_role.github

  name = "state-locking-and-evidence"
  role = each.value.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ManageStateLock"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:DeleteObject"
        ]
        Resource = "${local.state_object_arn}.tflock"
      },
      {
        Sid      = "UploadEvidence"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:AbortMultipartUpload"]
        Resource = "${aws_s3_bucket.vault.arn}/*"
      },
      {
        Sid      = "EncryptEvidence"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = module.evidence_kms.key_arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = "s3.${var.aws_region}.amazonaws.com"
          }
        }
      },
      {
        Sid    = "ProtectEvidence"
        Effect = "Deny"
        Action = [
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
          "s3:BypassGovernanceRetention"
        ]
        Resource = "${aws_s3_bucket.vault.arn}/*"
      }
    ]
  })
}

# Deployment-only permissions.
resource "aws_iam_role_policy" "github_apply" {
  name = "workload-deployment"
  role = aws_iam_role.github["apply"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "UpdateTerraformState"
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = local.state_object_arn
      },
      {
        Sid    = "UpdateLambda"
        Effect = "Allow"
        Action = [
          "lambda:UpdateFunctionConfiguration",
          "lambda:UpdateFunctionCode",
          "lambda:TagResource",
          "lambda:UntagResource"
        ]
        Resource = aws_lambda_function.intake.arn
      },
      {
        Sid      = "PassLambdaRole"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = aws_iam_role.lambda.arn
        Condition = {
          StringEquals = {
            "iam:PassedToService" = "lambda.amazonaws.com"
          }
        }
      }
    ]
  })
}