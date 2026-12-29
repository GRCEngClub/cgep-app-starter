# GitHub Actions can assume this role only from the exact protected main branch.
# Attach a separately reviewed, least-privilege permission policy before enabling deployment.
locals {
  github_owner           = split("/", var.github_repository)[0]
  github_repository_name = split("/", var.github_repository)[1]
  github_main_subject    = "repo:${local.github_owner}@${var.github_owner_id}/${local.github_repository_name}@${var.github_repository_id}:ref:refs/heads/main"
  github_pr_evidence_subject = "repo:${local.github_owner}@${var.github_owner_id}/${local.github_repository_name}@${var.github_repository_id}:environment:pr-evidence"
}

resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

resource "aws_iam_role" "github_actions" {
  name = "${local.name_prefix}-github-actions-${local.suffix}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = aws_iam_openid_connect_provider.github.arn
      }

      resource "aws_iam_role" "github_evidence_main" {
        name = "${local.name_prefix}-github-evidence-main-${local.suffix}"

        assume_role_policy = jsonencode({
          Version = "2012-10-17"
          Statement = [{
            Effect = "Allow"
            Principal = {
              Federated = aws_iam_openid_connect_provider.github.arn
            }
            Action = "sts:AssumeRoleWithWebIdentity"
            Condition = {
              StringEquals = {
                "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
                "token.actions.githubusercontent.com:sub" = local.github_main_subject
              }
            }
          }]
        })

        tags = {
          Name      = "${local.name_prefix}-github-evidence-main"
          ManagedBy = "terraform"
        }
      }

      resource "aws_iam_role_policy" "github_evidence_main" {
        name = "write-main-evidence"
        role = aws_iam_role.github_evidence_main.id

        policy = jsonencode({
          Version = "2012-10-17"
          Statement = [
            {
              Effect   = "Allow"
              Action   = ["s3:PutObject"]
              Resource = "${aws_s3_bucket.evidence.arn}/main/*"
            },
            {
              Effect   = "Allow"
              Action   = ["kms:GenerateDataKey"]
              Resource = aws_kms_key.evidence.arn
              Condition = {
                StringEquals = {
                  "kms:ViaService"                   = "s3.${var.aws_region}.amazonaws.com"
                  "kms:EncryptionContext:aws:s3:arn" = aws_s3_bucket.evidence.arn
                }
              }
            }
          ]
        })
      }

      resource "aws_iam_role" "github_evidence_pr" {
        name = "${local.name_prefix}-github-evidence-pr-${local.suffix}"

        assume_role_policy = jsonencode({
          Version = "2012-10-17"
          Statement = [{
            Effect = "Allow"
            Principal = {
              Federated = aws_iam_openid_connect_provider.github.arn
            }
            Action = "sts:AssumeRoleWithWebIdentity"
            Condition = {
              StringEquals = {
                "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
                "token.actions.githubusercontent.com:sub" = local.github_pr_evidence_subject
              }
            }
          }]
        })

        tags = {
          Name      = "${local.name_prefix}-github-evidence-pr"
          ManagedBy = "terraform"
        }
      }

      resource "aws_iam_role_policy" "github_evidence_pr" {
        name = "write-pr-evidence"
        role = aws_iam_role.github_evidence_pr.id

        policy = jsonencode({
          Version = "2012-10-17"
          Statement = [
            {
              Effect   = "Allow"
              Action   = ["s3:PutObject"]
              Resource = "${aws_s3_bucket.evidence.arn}/pr/*"
            },
            {
              Effect   = "Allow"
              Action   = ["kms:GenerateDataKey"]
              Resource = aws_kms_key.evidence.arn
              Condition = {
                StringEquals = {
                  "kms:ViaService"                   = "s3.${var.aws_region}.amazonaws.com"
                  "kms:EncryptionContext:aws:s3:arn" = aws_s3_bucket.evidence.arn
                }
              }
            }
          ]
        })
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = local.github_main_subject
        }
      }
    }]
  })

  tags = {
    Name      = "${local.name_prefix}-github-actions"
    ManagedBy = "terraform"
  }
}
