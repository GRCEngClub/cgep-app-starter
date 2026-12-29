package main

import rego.v1

deny contains msg if {
	not intake_table_uses_customer_key
	msg := "GAP-02: the intake table must use the configured customer-managed KMS key"
}

# METADATA
# title: Require customer-managed KMS encryption for intake table
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(a)(2)(iv)"
#   gap: GAP-02
intake_table_uses_customer_key if {
	some table in input.resource_changes
	table.type == "aws_dynamodb_table"
	table.name == "intake"
	table.change.after.server_side_encryption[0].enabled == true
	some key in input.resource_changes
	key.type == "aws_kms_key"
	key.name == "phi"
	key.change.after.enable_key_rotation == true
	dynamodb_kms_reference_matches_key(table, key)
}

dynamodb_kms_reference_matches_key(table, key) if {
	table.change.after.server_side_encryption[0].kms_key_arn == key.change.after.arn
}

dynamodb_kms_reference_matches_key(table, key) if {
	table.change.after_unknown.server_side_encryption[0].kms_key_arn == true
}