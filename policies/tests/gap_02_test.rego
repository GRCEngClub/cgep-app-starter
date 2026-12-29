package main

import rego.v1

test_gap02_accepts_table_cmk if {
  plan := {"resource_changes": [
    {"type": "aws_kms_key", "name": "phi", "change": {"after": {"arn": "arn:aws:kms:us-east-1:111122223333:key/test", "enable_key_rotation": true}}},
    {"type": "aws_dynamodb_table", "name": "intake", "change": {"after": {"server_side_encryption": [{"enabled": true, "kms_key_arn": "arn:aws:kms:us-east-1:111122223333:key/test"}]}}}
  ]}
  intake_table_uses_customer_key with input as plan
}

test_gap02_rejects_unencrypted_table if {
  not intake_table_uses_customer_key with input as {"resource_changes": []}
}
