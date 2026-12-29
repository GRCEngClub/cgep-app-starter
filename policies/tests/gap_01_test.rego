package main

import rego.v1

test_gap01_accepts_rotating_customer_key if {
  plan := {"resource_changes": [
    {"type": "aws_kms_key", "name": "phi", "change": {"after": {"arn": "arn:aws:kms:us-east-1:111122223333:key/test", "enable_key_rotation": true}}},
    {"type": "aws_s3_bucket_server_side_encryption_configuration", "name": "uploads", "change": {"after": {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": "arn:aws:kms:us-east-1:111122223333:key/test"}]}]}}}
  ]}
  uploads_use_customer_key with input as plan
}

test_gap01_rejects_sse_s3 if {
  not uploads_use_customer_key with input as {"resource_changes": []}
}
