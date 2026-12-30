# This policy supports the current reviewed plan only. Update it when managed
# resources or their required Terraform operations change.
locals {
  terraform_state_bucket = "cgep-tfstate-834289204223-us-east-1"
  terraform_state_key    = "cgep/intake/terraform.tfstate"
  terraform_state_arn    = "arn:aws:s3:::${local.terraform_state_bucket}/${local.terraform_state_key}"

  github_actions_deployment_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "GetTerraformStateBucketLocation"
        Effect   = "Allow"
        Action   = ["s3:GetBucketLocation"]
        Resource = ["arn:aws:s3:::${local.terraform_state_bucket}"]
      },
      {
        Sid      = "ListOnlyTerraformStateKeys"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = ["arn:aws:s3:::${local.terraform_state_bucket}"]
        Condition = {
          StringLike = {
            "s3:prefix" = [local.terraform_state_key, "${local.terraform_state_key}.tflock"]
          }
        }
      },
      {
        Sid      = "ReadAndWriteTerraformState"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = [local.terraform_state_arn]
      },
      {
        Sid      = "ManageOnlyTerraformStateLock"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = ["${local.terraform_state_arn}.tflock"]
      },
      {
        Sid      = "ReadCallerIdentity"
        Effect   = "Allow"
        Action   = ["sts:GetCallerIdentity"]
        Resource = ["*"]
      },
      {
        Sid    = "ReadRegionalNetworkState"
        Effect = "Allow"
        Action = [
          "ec2:DescribeAvailabilityZones",
          "ec2:DescribeInternetGateways",
          "ec2:DescribeRouteTables",
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeSubnets",
          "ec2:DescribeTags",
          "ec2:DescribeVpcs",
          "ec2:DescribeVpcEndpoints",
          "ec2:DescribeVpcAttribute",
          "ec2:DescribePrefixLists",
          "ec2:DescribeNetworkInterfaces",
        ]
        Resource = ["*"]
        Condition = {
          StringEquals = {
            "aws:RequestedRegion" = [var.aws_region]
          }
        }
      },
      {
        Sid    = "ReadWorkloadBucketConfiguration"
        Effect = "Allow"
        Action = [
          "s3:GetBucketAcl",
          "s3:GetAccelerateConfiguration",
          "s3:GetBucketCORS",
          "s3:GetBucketLogging",
          "s3:GetBucketLocation",
          "s3:GetBucketPolicy",
          "s3:GetBucketPolicyStatus",
          "s3:GetBucketPublicAccessBlock",
          "s3:GetBucketRequestPayment",
          "s3:GetBucketTagging",
          "s3:GetBucketVersioning",
          "s3:GetBucketWebsite",
          "s3:GetEncryptionConfiguration",
          "s3:GetBucketObjectLockConfiguration",
          "s3:GetLifecycleConfiguration",
          "s3:GetReplicationConfiguration",
          "s3:ListBucket",
        ]
        Resource = ["arn:aws:s3:::${local.name_prefix}-*"]
      },
      {
        Sid    = "ReadWorkloadIamState"
        Effect = "Allow"
        Action = [
          "iam:GetRole",
          "iam:GetRolePolicy",
          "iam:ListAttachedRolePolicies",
          "iam:ListRolePolicies",
        ]
        Resource = ["arn:aws:iam::${local.account_id}:role/${local.name_prefix}-*"]
      },
      {
        Sid      = "ReadGithubOidcProvider"
        Effect   = "Allow"
        Action   = ["iam:GetOpenIDConnectProvider"]
        Resource = ["arn:aws:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com"]
      },
      {
        Sid    = "ReadLambdaManagedPolicies"
        Effect = "Allow"
        Action = ["iam:GetPolicy"]
        Resource = [
          "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
          "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole",
        ]
      },
      {
        Sid    = "ReadWorkloadLambdaConfiguration"
        Effect = "Allow"
        Action = [
          "lambda:GetFunction",
          "lambda:GetFunctionCodeSigningConfig",
          "lambda:GetFunctionConfiguration",
          "lambda:GetPolicy",
          "lambda:ListTags",
          "lambda:ListVersionsByFunction",
        ]
        Resource = ["arn:aws:lambda:${var.aws_region}:${local.account_id}:function:${local.name_prefix}-*"]
      },
      {
        Sid    = "ReadWorkloadDynamoDbConfiguration"
        Effect = "Allow"
        Action = [
          "dynamodb:DescribeTable",
          "dynamodb:DescribeContinuousBackups",
          "dynamodb:DescribeTimeToLive",
          "dynamodb:ListTagsOfResource",
        ]
        Resource = ["arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${local.name_prefix}-*"]
      },
      {
        Sid    = "ReadWorkloadKmsConfiguration"
        Effect = "Allow"
        Action = [
          "kms:DescribeKey",
          "kms:GetKeyPolicy",
          "kms:GetKeyRotationStatus",
          "kms:ListResourceTags",
        ]
        Resource = [
          "arn:aws:kms:${var.aws_region}:${local.account_id}:alias/${local.name_prefix}-*",
          "arn:aws:kms:${var.aws_region}:${local.account_id}:key/*",
        ]
      },
      {
        Sid      = "ListKmsAliasesInRegion"
        Effect   = "Allow"
        Action   = ["kms:ListAliases"]
        Resource = ["*"]
        Condition = {
          StringEquals = {
            "aws:RequestedRegion" = [var.aws_region]
          }
        }
      },
      {
        Sid      = "DecryptOnlyTheCloudTrailBucketKey"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [aws_kms_key.evidence.arn]
        Condition = {
          StringEquals = {
            "kms:EncryptionContext:aws:s3:arn" = aws_s3_bucket.cloudtrail.arn
          }
        }
      },
      {
        Sid    = "ReadWorkloadCloudTrailConfiguration"
        Effect = "Allow"
        Action = [
          "cloudtrail:GetEventSelectors",
          "cloudtrail:GetTrail",
          "cloudtrail:GetTrailStatus",
          "cloudtrail:ListTags",
        ]
        Resource = ["arn:aws:cloudtrail:${var.aws_region}:${local.account_id}:trail/${local.name_prefix}-*"]
      },
      {
        Sid      = "ListCloudTrails"
        Effect   = "Allow"
        Action   = ["cloudtrail:DescribeTrails", "cloudtrail:ListTrails"]
        Resource = ["*"]
      },
      {
        Sid    = "ReadWorkloadApiGatewayConfiguration"
        Effect = "Allow"
        Action = ["apigateway:GET"]
        Resource = [
          "arn:aws:apigateway:${var.aws_region}::/apis",
          "arn:aws:apigateway:${var.aws_region}::/apis/*",
        ]
      },
      {
        Sid      = "CreateCurrentCloudTrail"
        Effect   = "Allow"
        Action   = ["cloudtrail:AddTags", "cloudtrail:CreateTrail", "cloudtrail:PutEventSelectors", "cloudtrail:StartLogging"]
        Resource = [local.evidence_trail_arn]
      },
      {
        Sid      = "AddOnlyTheLambdaKmsPolicy"
        Effect   = "Allow"
        Action   = ["iam:PutRolePolicy"]
        Resource = [aws_iam_role.lambda.arn]
      },
      {
        Sid      = "UpdateOnlyThePhiKeyPolicy"
        Effect   = "Allow"
        Action   = ["kms:PutKeyPolicy"]
        Resource = [aws_kms_key.phi.arn]
      },
      {
        Sid      = "UpdateOnlyTheIntakeLambda"
        Effect   = "Allow"
        Action   = ["lambda:UpdateFunctionConfiguration"]
        Resource = [aws_lambda_function.intake.arn]
      },
      {
        Sid      = "PassOnlyTheIntakeLambdaRole"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = [aws_iam_role.lambda.arn]
        Condition = {
          StringEquals = {
            "iam:PassedToService" = ["lambda.amazonaws.com"]
          }
        }
      },
      {
        Sid      = "CreateOnlyTaggedLambdaSecurityGroup"
        Effect   = "Allow"
        Action   = ["ec2:CreateSecurityGroup"]
        Resource = ["arn:aws:ec2:${var.aws_region}:${local.account_id}:security-group/*"]
        Condition = {
          StringEquals = {
            "aws:RequestTag/Project" = ["acme-health-intake"]
          }
        }
      },
      {
        Sid      = "AddOnlyHttpsEgressToTaggedLambdaSecurityGroup"
        Effect   = "Allow"
        Action   = ["ec2:AuthorizeSecurityGroupEgress", "ec2:RevokeSecurityGroupEgress"]
        Resource = ["arn:aws:ec2:${var.aws_region}:${local.account_id}:security-group/*"]
        Condition = {
          StringEquals = {
            "aws:ResourceTag/Project" = ["acme-health-intake"]
          }
        }
      },
      {
        Sid    = "CreateOnlyTheDynamoDbGatewayEndpoint"
        Effect = "Allow"
        Action = ["ec2:CreateVpcEndpoint"]
        Resource = [
          "arn:aws:ec2:${var.aws_region}:${local.account_id}:vpc-endpoint/*",
          "arn:aws:ec2:${var.aws_region}:${local.account_id}:vpc/${aws_vpc.main.id}",
          "arn:aws:ec2:${var.aws_region}:${local.account_id}:route-table/${aws_route_table.private.id}",
        ]
        Condition = {
          StringEquals = {
            "ec2:VpceServiceName" = ["com.amazonaws.${var.aws_region}.dynamodb"]
          }
        }
      },
      {
        Sid    = "TagOnlyTheCurrentPlanResources"
        Effect = "Allow"
        Action = ["ec2:CreateTags"]
        Resource = [
          "arn:aws:ec2:${var.aws_region}:${local.account_id}:security-group/*",
          "arn:aws:ec2:${var.aws_region}:${local.account_id}:vpc-endpoint/*",
        ]
        Condition = {
          StringEquals = {
            "aws:RequestTag/Project" = ["acme-health-intake"]
            "ec2:CreateAction"       = ["CreateSecurityGroup", "CreateVpcEndpoint"]
          }
        }
      },
    ]
  })
}

resource "aws_iam_role_policy" "github_actions_deployment" {
  name   = "terraform-current-plan-deployment"
  role   = aws_iam_role.github_actions.id
  policy = local.github_actions_deployment_policy
}
