package main

import rego.v1

test_gap03_accepts_explicit_tls_deny if {
  bucket_arn := "arn:aws:s3:::uploads-test"
  policy := json.marshal({
    "Statement": [{
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [bucket_arn, sprintf("%s/*", [bucket_arn])],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    }]
  })
  plan := {"resource_changes": [
    {"type": "aws_s3_bucket", "name": "uploads", "change": {"after": {"arn": bucket_arn}}},
    {"type": "aws_s3_bucket_policy", "name": "uploads_tls", "change": {"after": {"policy": policy}}}
  ]}
  uploads_deny_insecure_transport with input as plan
}

test_gap03_rejects_missing_tls_deny if {
  not uploads_deny_insecure_transport with input as {"resource_changes": []}
}
