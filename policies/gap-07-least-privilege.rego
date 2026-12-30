# METADATA
# title: Restrict the intake Lambda data permissions
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(a)(1)"
#   severity: high
#   remediation: Limit Lambda permissions to PutItem, PutObject on uploads/*, and table-scoped kms:Decrypt through DynamoDB.
#   gap: GAP-07
package cgep.gap07

import rego.v1

resources := object.get(object.get(object.get(input, "planned_values", {}), "root_module", {}), "resources", [])

intake_permissions_are_scoped if {
	some policy_resource in resources
	policy_resource.address == "aws_iam_role_policy.lambda_inline"
	policy := json.unmarshal(policy_resource.values.policy)
	statements := [statement | some statement in policy.Statement; statement.Effect == "Allow"]
	count(statements) == 2
	some table in resources
	table.address == "aws_dynamodb_table.intake"
	some bucket in resources
	bucket.address == "aws_s3_bucket.uploads"
	dynamodb_statement := [statement | some statement in statements; statement.Action == ["dynamodb:PutItem"]]
	count(dynamodb_statement) == 1
	dynamodb_statement[0].Resource == table.values.arn
	s3_statement := [statement | some statement in statements; statement.Action == ["s3:PutObject"]]
	count(s3_statement) == 1
	s3_statement[0].Resource == sprintf("%s/uploads/*", [bucket.values.arn])
	every statement in statements {
		is_array(statement.Action)
		count(statement.Action) == 1
		is_string(statement.Resource)
		statement.Resource != "*"
	}
}

intake_kms_permissions_are_scoped if {
	some policy_resource in resources
	policy_resource.address == "aws_iam_role_policy.lambda_kms"
	policy := json.unmarshal(policy_resource.values.policy)
	statements := [statement | some statement in policy.Statement; statement.Effect == "Allow"]
	count(statements) == 1
	statement := statements[0]
	statement.Action == ["kms:Decrypt"]
	some key in resources
	key.address == "aws_kms_key.phi"
	statement.Resource == key.values.arn
	some table in resources
	table.address == "aws_dynamodb_table.intake"
	key_region := split(key.values.arn, ":")[3]
	statement.Condition.StringEquals["kms:ViaService"] == sprintf("dynamodb.%s.amazonaws.com", [key_region])
	statement.Condition.StringEquals["kms:EncryptionContext:aws:dynamodb:tableName"] == table.values.name
}

deny contains msg if {
	not intake_permissions_are_scoped
	msg := "HIPAA 164.312(a)(1) | GAP-07 | Lambda data permissions must be limited to PutItem and PutObject on the workload resources."
}

deny contains msg if {
	not intake_kms_permissions_are_scoped
	msg := "HIPAA 164.312(a)(1) | GAP-07 | Lambda table-key decrypt permission must be limited to the intake CMK through DynamoDB."
}