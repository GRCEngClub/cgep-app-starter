package cgep.gap02

import rego.v1

fixture(enabled, key_arn) := {"planned_values": {"root_module": {"resources": [
  {"address": "aws_dynamodb_table.intake", "values": {
    "name": "intake-table",
    "server_side_encryption": [{"enabled": enabled, "kms_key_arn": key_arn}]
  }},
  {"address": "aws_kms_key.phi", "values": {"arn": "arn:aws:kms:us-east-1:111122223333:key/phi", "enable_key_rotation": true}}
]}}}

test_gap02_accepts_table_cmk if {
  denials := deny with input as fixture(true, "arn:aws:kms:us-east-1:111122223333:key/phi")
  count(denials) == 0
}

test_gap02_rejects_disabled_or_unrelated_key if {
  denials := deny with input as fixture(false, "arn:aws:kms:us-east-1:111122223333:key/other")
  count(denials) == 1
}

test_gap02_rejects_missing_table_resource if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_kms_key.phi", "values": {"arn": "arn:aws:kms:us-east-1:111122223333:key/phi", "enable_key_rotation": true}}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap02_rejects_missing_customer_key if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_dynamodb_table.intake", "values": {
      "name": "intake-table",
      "server_side_encryption": [{"enabled": true, "kms_key_arn": "arn:aws:kms:us-east-1:111122223333:key/phi"}]
    }}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap02_deny_message_cites_hipaa_control if {
  denials := deny with input as {"planned_values": {"root_module": {"resources": []}}}
  some denial in denials
  contains(denial, "HIPAA 164.312(a)(2)(iv)")
}
