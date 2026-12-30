package cgep.gap07

import rego.v1

fixture(ddb_action, kms_action) := {"planned_values": {"root_module": {"resources": [
  {"address": "aws_dynamodb_table.intake", "values": {
    "name": "intake-table", "arn": "arn:aws:dynamodb:us-east-1:111122223333:table/intake-table"
  }},
  {"address": "aws_s3_bucket.uploads", "values": {"arn": "arn:aws:s3:::uploads-test"}},
  {"address": "aws_kms_key.phi", "values": {"arn": "arn:aws:kms:us-east-1:111122223333:key/phi"}},
  {"address": "aws_iam_role_policy.lambda_inline", "values": {"policy": json.marshal({"Statement": [
    {"Effect": "Allow", "Action": [ddb_action], "Resource": "arn:aws:dynamodb:us-east-1:111122223333:table/intake-table"},
    {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": "arn:aws:s3:::uploads-test/uploads/*"}
  ]})}},
  {"address": "aws_iam_role_policy.lambda_kms", "values": {"policy": json.marshal({"Statement": [{
    "Effect": "Allow",
    "Action": [kms_action],
    "Resource": "arn:aws:kms:us-east-1:111122223333:key/phi",
    "Condition": {"StringEquals": {
      "kms:ViaService": "dynamodb.us-east-1.amazonaws.com",
      "kms:EncryptionContext:aws:dynamodb:tableName": "intake-table"
    }}
  }]})}}
]}}}

resources_without(address) := [resource |
  some resource in fixture("dynamodb:PutItem", "kms:Decrypt").planned_values.root_module.resources
  resource.address != address
]

test_gap07_accepts_scoped_data_and_kms_permissions if {
  denials := deny with input as fixture("dynamodb:PutItem", "kms:Decrypt")
  count(denials) == 0
}

test_gap07_rejects_wildcard_data_action if {
  denials := deny with input as fixture("dynamodb:*", "kms:Decrypt")
  count(denials) == 1
}

test_gap07_rejects_wildcard_kms_action if {
  denials := deny with input as fixture("dynamodb:PutItem", "kms:*")
  count(denials) == 1
}

test_gap07_rejects_missing_policy_resources if {
  denials := deny with input as {"planned_values": {"root_module": {"resources": []}}}
  count(denials) == 2
}

test_gap07_rejects_each_missing_required_resource if {
  every address in [
    "aws_dynamodb_table.intake",
    "aws_s3_bucket.uploads",
    "aws_kms_key.phi",
    "aws_iam_role_policy.lambda_inline",
    "aws_iam_role_policy.lambda_kms"
  ] {
    plan := {"planned_values": {"root_module": {"resources": resources_without(address)}}}
    denials := deny with input as plan
    count(denials) > 0
  }
}

test_gap07_all_deny_messages_cite_hipaa_control if {
  denials := deny with input as {"planned_values": {"root_module": {"resources": []}}}
  count(denials) == 2
  every denial in denials {
    contains(denial, "HIPAA 164.312(a)(1)")
  }
}
