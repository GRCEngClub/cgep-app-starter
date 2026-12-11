# policies/tests/s3_encryption_test.rego
# Adapted from the completed CGE-P Lab 3.3 test pattern.
package compliance.s3_encryption_test

import rego.v1
import data.compliance.s3_encryption

compliant_input := {
    "planned_values": {
        "root_module": {
            "resources": [
                {
                    "address": "aws_s3_bucket.uploads",
                    "type": "aws_s3_bucket",
                    "values": {
                        "id": "test-uploads",
                        "arn": "arn:aws:s3:::test-uploads"
                    }
                },
                {
                    "address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
                    "type": "aws_s3_bucket_server_side_encryption_configuration",
                    "values": {
                        "bucket": "test-uploads",
                        "rule": [
                            {
                                "apply_server_side_encryption_by_default": [
                                    {
                                        "sse_algorithm": "aws:kms",
                                        "kms_master_key_id": "arn:aws:kms:us-east-1:123456789012:key/test-key"
                                    }
                                ]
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
                    "address": "aws_s3_bucket.uploads",
                    "type": "aws_s3_bucket",
                    "values": {
                        "id": "test-uploads",
                        "arn": "arn:aws:s3:::test-uploads"
                    }
                },
                {
                    "address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
                    "type": "aws_s3_bucket_server_side_encryption_configuration",
                    "values": {
                        "bucket": "test-uploads",
                        "rule": [
                            {
                                "apply_server_side_encryption_by_default": [
                                    {
                                        "sse_algorithm": "AES256",
                                        "kms_master_key_id": "arn:aws:kms:us-east-1:123456789012:key/test-key"
                                    }
                                ]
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

test_compliant_passes if { count(s3_encryption.deny) == 0 with input as compliant_input }

test_noncompliant_fails if {
    some msg in s3_encryption.deny with input as noncompliant_input
    contains(msg, "CC6.1")
    contains(msg, "GAP-01")
}

test_unresolved_bucket_fails if {
    fixture := json.patch(compliant_input, [{"op": "replace", "path": "/planned_values/root_module/resources/0/values/id", "value": null}, {"op": "replace", "path": "/planned_values/root_module/resources/1/values/bucket", "value": null}])
    some msg in s3_encryption.deny with input as fixture
    contains(msg, "CC6.1")
    contains(msg, "GAP-01")
}

test_unresolved_key_fails if {
    fixture := json.patch(compliant_input, [{"op": "replace", "path": "/planned_values/root_module/child_modules/0/resources/0/values/arn", "value": null}, {"op": "replace", "path": "/planned_values/root_module/resources/1/values/rule/0/apply_server_side_encryption_by_default/0/kms_master_key_id", "value": null}])
    some msg in s3_encryption.deny with input as fixture
    contains(msg, "CC6.1")
    contains(msg, "GAP-01")
}
