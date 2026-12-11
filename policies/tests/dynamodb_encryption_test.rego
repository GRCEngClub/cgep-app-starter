# policies/tests/dynamodb_encryption_test.rego
# Adapted from the completed CGE-P Lab 3.3 test pattern.
package compliance.dynamodb_encryption_test

import rego.v1
import data.compliance.dynamodb_encryption

compliant_input := {
    "planned_values": {
        "root_module": {
            "resources": [
                {
                    "address": "aws_dynamodb_table.intake",
                    "type": "aws_dynamodb_table",
                    "values": {
                        "arn": "arn:aws:dynamodb:us-east-1:123456789012:table/test-intake",
                        "server_side_encryption": [
                            {
                                "enabled": true,
                                "kms_key_arn": "arn:aws:kms:us-east-1:123456789012:key/test-key"
                            }
                        ]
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
                    "address": "aws_dynamodb_table.intake",
                    "type": "aws_dynamodb_table",
                    "values": {
                        "arn": "arn:aws:dynamodb:us-east-1:123456789012:table/test-intake",
                        "server_side_encryption": [
                            {
                                "enabled": false,
                                "kms_key_arn": "arn:aws:kms:us-east-1:123456789012:key/test-key"
                            }
                        ]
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

test_compliant_passes if { count(dynamodb_encryption.deny) == 0 with input as compliant_input }

test_noncompliant_fails if {
    some msg in dynamodb_encryption.deny with input as noncompliant_input
    contains(msg, "CC6.1")
    contains(msg, "GAP-02")
}
