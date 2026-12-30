package cgep.gap03

import rego.v1

fixture(secure_transport) := {"planned_values": {"root_module": {"resources": [
  {"address": "aws_s3_bucket.uploads", "values": {"id": "uploads-id", "arn": "arn:aws:s3:::uploads-test"}},
  {"address": "aws_s3_bucket_policy.uploads_tls", "values": {
    "bucket": "uploads-id",
    "policy": json.marshal({"Statement": [{
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": ["arn:aws:s3:::uploads-test", "arn:aws:s3:::uploads-test/*"],
      "Condition": {"Bool": {"aws:SecureTransport": secure_transport}}
    }]})
  }}
]}}}

test_gap03_accepts_bucket_scoped_tls_deny if {
  denials := deny with input as fixture("false")
  count(denials) == 0
}

test_gap03_rejects_policy_that_does_not_deny_insecure_transport if {
  denials := deny with input as fixture("true")
  count(denials) == 1
}

test_gap03_rejects_missing_bucket_policy if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.uploads", "values": {"id": "uploads-id", "arn": "arn:aws:s3:::uploads-test"}}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap03_rejects_missing_upload_bucket if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket_policy.uploads_tls", "values": {
      "bucket": "uploads-id",
      "policy": json.marshal({"Statement": [{
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": ["arn:aws:s3:::uploads-test", "arn:aws:s3:::uploads-test/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}
      }]})
    }}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap03_deny_message_cites_hipaa_control if {
  denials := deny with input as {"planned_values": {"root_module": {"resources": []}}}
  some denial in denials
  contains(denial, "HIPAA 164.312(e)(1)")
}
