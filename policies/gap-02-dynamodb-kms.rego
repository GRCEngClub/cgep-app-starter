# METADATA
# title: Require customer-managed KMS encryption for intake table
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(a)(2)(iv)"
#   severity: high
#   remediation: Enable DynamoDB server-side encryption with the rotating PHI customer-managed key.
#   gap: GAP-02
package cgep.gap02

import rego.v1

resources := object.get(object.get(object.get(input, "planned_values", {}), "root_module", {}), "resources", [])

intake_table_uses_customer_key if {
	some table in resources
	table.address == "aws_dynamodb_table.intake"
	table_name := object.get(table.values, "name", null)
	is_string(table_name)
	table_name != ""
	encryption := object.get(table.values, "server_side_encryption", [])
	count(encryption) > 0
	encryption[0].enabled == true
	some key in resources
	key.address == "aws_kms_key.phi"
	key_arn := object.get(key.values, "arn", null)
	is_string(key_arn)
	key_arn != ""
	key.values.enable_key_rotation == true
	encryption[0].kms_key_arn == key_arn
}

deny contains msg if {
	not intake_table_uses_customer_key
	msg := "HIPAA 164.312(a)(2)(iv) | GAP-02 | The intake table must use the rotating PHI customer-managed KMS key."
}