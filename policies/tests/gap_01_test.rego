package cgep.gap01

import rego.v1

fixture(algorithm, key_arn) := {"planned_values": {"root_module": {"resources": [
  {"address": "aws_s3_bucket.uploads", "values": {"id": "uploads-id"}},
  {"address": "aws_s3_bucket_server_side_encryption_configuration.uploads", "values": {
    "bucket": "uploads-id",
    "rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": algorithm, "kms_master_key_id": key_arn}]}]
  }},
  {"address": "aws_kms_key.phi", "values": {"arn": "arn:aws:kms:us-east-1:111122223333:key/phi", "enable_key_rotation": true}}
]}}}

test_gap01_accepts_rotating_customer_key if {
  denials := deny with input as fixture("aws:kms", "arn:aws:kms:us-east-1:111122223333:key/phi")
  count(denials) == 0
}

test_gap01_rejects_wrong_algorithm_and_key if {
  denials := deny with input as fixture("AES256", "arn:aws:kms:us-east-1:111122223333:key/other")
  count(denials) == 1
}

test_gap01_rejects_missing_encryption_resource if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.uploads", "values": {"id": "uploads-id"}}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap01_rejects_missing_upload_bucket if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket_server_side_encryption_configuration.uploads", "values": {
      "bucket": "uploads-id",
      "rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": "arn:aws:kms:us-east-1:111122223333:key/phi"}]}]
    }},
    {"address": "aws_kms_key.phi", "values": {"arn": "arn:aws:kms:us-east-1:111122223333:key/phi", "enable_key_rotation": true}}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap01_rejects_missing_customer_key if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.uploads", "values": {"id": "uploads-id"}},
    {"address": "aws_s3_bucket_server_side_encryption_configuration.uploads", "values": {
      "bucket": "uploads-id",
      "rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": "arn:aws:kms:us-east-1:111122223333:key/phi"}]}]
    }}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap01_deny_message_cites_hipaa_control if {
  denials := deny with input as {"planned_values": {"root_module": {"resources": []}}}
  some denial in denials
  contains(denial, "HIPAA 164.312(a)(2)(iv)")
}
