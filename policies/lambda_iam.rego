# METADATA
# title: CC6.3 - Lambda Least Privilege
# description: Restrict Lambda inline IAM permissions to approved operations.
# custom:
#   framework: soc2
#   controls: ["CC6.3"]
#   gap_id: GAP-07
#   severity: high
#   remediation: Restore the approved Lambda execution role permissions.
package compliance.lambda_iam

import rego.v1

deny contains msg if {
    not compliant
    msg := "[CC6.3] GAP-07: Lambda IAM permissions must match the approved least-privilege baseline."
}

compliant if {
    resources := input.planned_values.root_module.resources

    some lambda in resources
    lambda.address == "aws_lambda_function.intake"

    some role in resources
    role.address == "aws_iam_role.lambda"
    is_string(role.values.arn)
    role.values.arn != ""
    is_string(role.values.id)
    role.values.id != ""
    lambda.values.role == role.values.arn

    some policy in resources
    policy.address == "aws_iam_role_policy.lambda_inline"
    policy.values.role == role.values.id

    some table in resources
    table.address == "aws_dynamodb_table.intake"

    some bucket in resources
    bucket.address == "aws_s3_bucket.uploads"

    some module in input.planned_values.root_module.child_modules
    module.address == "module.workload_kms"

    some key in module.resources
    key.address == "module.workload_kms.aws_kms_key.this"

    every arn in [table.values.arn, bucket.values.arn, key.values.arn] {
        is_string(arn)
        arn != ""
    }

    document := json.unmarshal(policy.values.policy)

    actual := {object.remove(statement, ["Sid"]) |
        some statement in document.Statement
    }

    expected := {
        {
            "Effect": "Allow",
            "Action": "dynamodb:PutItem",
            "Resource": table.values.arn
        },
        {
            "Effect": "Allow",
            "Action": "s3:PutObject",
            "Resource": sprintf("%s/uploads/*", [bucket.values.arn])
        },
        {
            "Effect": "Allow",
            "Action": "kms:GenerateDataKey",
            "Resource": key.values.arn,
            "Condition": {
                "StringEquals": {
                    "kms:ViaService": "s3.us-east-1.amazonaws.com"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": "kms:Decrypt",
            "Resource": key.values.arn,
            "Condition": {
                "StringEquals": {
                    "kms:ViaService": "dynamodb.us-east-1.amazonaws.com"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateNetworkInterface",
                "ec2:DescribeNetworkInterfaces",
                "ec2:DescribeSubnets",
                "ec2:DeleteNetworkInterface",
                "ec2:AssignPrivateIpAddresses",
                "ec2:UnassignPrivateIpAddresses"
            ],
            "Resource": "*"
        }
    }

    actual == expected
}