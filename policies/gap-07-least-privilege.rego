package main

import rego.v1

default allowed_actions := {
	"dynamodb:PutItem",
	"s3:PutObject",
}

deny contains msg if {
	not intake_permissions_are_scoped
	msg := "GAP-07: Lambda data permissions must be limited to PutItem and PutObject on the workload resources"
}

# METADATA
# title: Restrict the intake Lambda data permissions
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(a)(1)"
#   gap: GAP-07
intake_permissions_are_scoped if {
	some rc in input.resource_changes
	rc.type == "aws_iam_role_policy"
	rc.name == "lambda_inline"
	policy := json.unmarshal(rc.change.after.policy)
	statements := [statement | some statement in policy.Statement; statement.Effect == "Allow"]
	count(statements) == 2
	scoped_statement(statements, "dynamodb:PutItem", "aws_dynamodb_table.intake")
	scoped_statement(statements, "s3:PutObject", "aws_s3_bucket.uploads")
	every statement in statements {
		is_array(statement.Action)
		count(statement.Action) == 1
		action := statement.Action[0]
		action in allowed_actions
		not endswith(action, "*")
		is_string(statement.Resource)
		statement.Resource != "*"
	}
	{statement.Action[0] | some statement in statements} == allowed_actions
}

scoped_statement(statements, action, resource_address) if {
	some statement in statements
	statement.Action == [action]
	some resource in input.resource_changes
	resource.address == resource_address
	statement.Resource == resource.change.after.arn
}

scoped_statement(statements, "s3:PutObject", resource_address) if {
	some statement in statements
	statement.Action == ["s3:PutObject"]
	some resource in input.resource_changes
	resource.address == resource_address
	statement.Resource == sprintf("%s/uploads/*", [resource.change.after.arn])
}