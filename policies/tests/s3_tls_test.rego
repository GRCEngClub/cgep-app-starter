# policies/tests/s3_tls_test.rego
# Adapted from the completed CGE-P Lab 3.3 test pattern.
package compliance.s3_tls_test

import rego.v1
import data.compliance.s3_tls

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
                    "address": "aws_s3_bucket_policy.uploads",
                    "type": "aws_s3_bucket_policy",
                    "values": {
                        "bucket": "test-uploads",
                        "policy": "{\"Statement\":[{\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}},\"Resource\":[\"arn:aws:s3:::test-uploads\",\"arn:aws:s3:::test-uploads/*\"]}]}"
                    }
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
                }
            ]
        }
    }
}

test_compliant_passes if { count(s3_tls.deny) == 0 with input as compliant_input }

test_noncompliant_fails if {
    some msg in s3_tls.deny with input as noncompliant_input
    contains(msg, "CC6.7")
    contains(msg, "GAP-03")
}

test_unresolved_bucket_fails if {
    fixture := json.patch(compliant_input, [{"op": "replace", "path": "/planned_values/root_module/resources/0/values/id", "value": null}, {"op": "replace", "path": "/planned_values/root_module/resources/1/values/bucket", "value": null}])
    some msg in s3_tls.deny with input as fixture
    contains(msg, "CC6.7")
    contains(msg, "GAP-03")
}
