# policies/tests/lambda_iam_test.rego
# Adapted from the completed CGE-P Lab 3.3 test pattern.
package compliance.lambda_iam_test

import rego.v1
import data.compliance.lambda_iam

compliant_input := {
    "planned_values": {
        "root_module": {
            "resources": [
                {
                    "address": "aws_lambda_function.intake",
                    "type": "aws_lambda_function",
                    "values": {
                        "role": "arn:aws:iam::123456789012:role/test-lambda"
                    }
                },
                {
                    "address": "aws_iam_role.lambda",
                    "type": "aws_iam_role",
                    "values": {
                        "arn": "arn:aws:iam::123456789012:role/test-lambda",
                        "id": "test-lambda"
                    }
                },
                {
                    "address": "aws_iam_role_policy.lambda_inline",
                    "type": "aws_iam_role_policy",
                    "values": {
                        "role": "test-lambda",
                        "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"dynamodb:PutItem\",\"Resource\":\"arn:aws:dynamodb:us-east-1:123456789012:table/test-intake\"},{\"Effect\":\"Allow\",\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::test-uploads/uploads/*\"},{\"Effect\":\"Allow\",\"Action\":\"kms:GenerateDataKey\",\"Resource\":\"arn:aws:kms:us-east-1:123456789012:key/test-key\",\"Condition\":{\"StringEquals\":{\"kms:ViaService\":\"s3.us-east-1.amazonaws.com\"}}},{\"Effect\":\"Allow\",\"Action\":\"kms:Decrypt\",\"Resource\":\"arn:aws:kms:us-east-1:123456789012:key/test-key\",\"Condition\":{\"StringEquals\":{\"kms:ViaService\":\"dynamodb.us-east-1.amazonaws.com\"}}},{\"Effect\":\"Allow\",\"Action\":[\"ec2:CreateNetworkInterface\",\"ec2:DescribeNetworkInterfaces\",\"ec2:DescribeSubnets\",\"ec2:DeleteNetworkInterface\",\"ec2:AssignPrivateIpAddresses\",\"ec2:UnassignPrivateIpAddresses\"],\"Resource\":\"*\"}]}"
                    }
                },
                {
                    "address": "aws_dynamodb_table.intake",
                    "type": "aws_dynamodb_table",
                    "values": {
                        "arn": "arn:aws:dynamodb:us-east-1:123456789012:table/test-intake"
                    }
                },
                {
                    "address": "aws_s3_bucket.uploads",
                    "type": "aws_s3_bucket",
                    "values": {
                        "id": "test-uploads",
                        "arn": "arn:aws:s3:::test-uploads"
                    }
                }
            ],
            "child_modules": [
                {
                    "address": "module.workload_kms",
                    "resources": [
                        {
                            "address": "module.workload_kms.aws_kms_key.this",
                            "type": "aws_kms_key",
                            "values": {
                                "arn": "arn:aws:kms:us-east-1:123456789012:key/test-key"
                            }
                        }
                    ]
                }
            ]
        }
    }
}

noncompliant_input := {
    "planned_values": {
        "root_module": {
            "resources": [
                {
                    "address": "aws_lambda_function.intake",
                    "type": "aws_lambda_function",
                    "values": {
                        "role": "arn:aws:iam::123456789012:role/test-lambda"
                    }
                },
                {
                    "address": "aws_iam_role.lambda",
                    "type": "aws_iam_role",
                    "values": {
                        "arn": "arn:aws:iam::123456789012:role/test-lambda",
                        "id": "test-lambda"
                    }
                },
                {
                    "address": "aws_iam_role_policy.lambda_inline",
                    "type": "aws_iam_role_policy",
                    "values": {
                        "role": "test-lambda",
                        "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"dynamodb:*\",\"Resource\":\"arn:aws:dynamodb:us-east-1:123456789012:table/test-intake\"},{\"Effect\":\"Allow\",\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::test-uploads/uploads/*\"},{\"Effect\":\"Allow\",\"Action\":\"kms:GenerateDataKey\",\"Resource\":\"arn:aws:kms:us-east-1:123456789012:key/test-key\",\"Condition\":{\"StringEquals\":{\"kms:ViaService\":\"s3.us-east-1.amazonaws.com\"}}},{\"Effect\":\"Allow\",\"Action\":\"kms:Decrypt\",\"Resource\":\"arn:aws:kms:us-east-1:123456789012:key/test-key\",\"Condition\":{\"StringEquals\":{\"kms:ViaService\":\"dynamodb.us-east-1.amazonaws.com\"}}},{\"Effect\":\"Allow\",\"Action\":[\"ec2:CreateNetworkInterface\",\"ec2:DescribeNetworkInterfaces\",\"ec2:DescribeSubnets\",\"ec2:DeleteNetworkInterface\",\"ec2:AssignPrivateIpAddresses\",\"ec2:UnassignPrivateIpAddresses\"],\"Resource\":\"*\"}]}"
                    }
                },
                {
                    "address": "aws_dynamodb_table.intake",
                    "type": "aws_dynamodb_table",
                    "values": {
                        "arn": "arn:aws:dynamodb:us-east-1:123456789012:table/test-intake"
                    }
                },
                {
                    "address": "aws_s3_bucket.uploads",
                    "type": "aws_s3_bucket",
                    "values": {
                        "id": "test-uploads",
                        "arn": "arn:aws:s3:::test-uploads"
                    }
                }
            ],
            "child_modules": [
                {
                    "address": "module.workload_kms",
                    "resources": [
                        {
                            "address": "module.workload_kms.aws_kms_key.this",
                            "type": "aws_kms_key",
                            "values": {
                                "arn": "arn:aws:kms:us-east-1:123456789012:key/test-key"
                            }
                        }
                    ]
                }
            ]
        }
    }
}

test_compliant_passes if { count(lambda_iam.deny) == 0 with input as compliant_input }

test_noncompliant_fails if {
    some msg in lambda_iam.deny with input as noncompliant_input
    contains(msg, "CC6.3")
    contains(msg, "GAP-07")
}

test_unresolved_role_arn_fails if {
    fixture := json.patch(compliant_input, [{"op": "replace", "path": "/planned_values/root_module/resources/0/values/role", "value": null}, {"op": "replace", "path": "/planned_values/root_module/resources/1/values/arn", "value": null}])
    some msg in lambda_iam.deny with input as fixture
    contains(msg, "CC6.3")
    contains(msg, "GAP-07")
}

test_unresolved_role_id_fails if {
    fixture := json.patch(compliant_input, [{"op": "replace", "path": "/planned_values/root_module/resources/1/values/id", "value": null}, {"op": "replace", "path": "/planned_values/root_module/resources/2/values/role", "value": null}])
    some msg in lambda_iam.deny with input as fixture
    contains(msg, "CC6.3")
    contains(msg, "GAP-07")
}
