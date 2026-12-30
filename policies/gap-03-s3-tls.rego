# METADATA
# title: Require uploads bucket policy to deny non-TLS requests
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(e)(1)"
#   severity: high
#   remediation: Add an S3 bucket policy denying non-TLS requests to the uploads bucket and its objects.
#   gap: GAP-03
package cgep.gap03

import rego.v1

resources := object.get(object.get(object.get(input, "planned_values", {}), "root_module", {}), "resources", [])

uploads_deny_insecure_transport if {
	some bucket in resources
	bucket.address == "aws_s3_bucket.uploads"
	bucket_id := object.get(bucket.values, "id", null)
	is_string(bucket_id)
	bucket_id != ""
	bucket_arn := object.get(bucket.values, "arn", null)
	is_string(bucket_arn)
	bucket_arn != ""
	some policy_resource in resources
	policy_resource.address == "aws_s3_bucket_policy.uploads_tls"
	object.get(policy_resource.values, "bucket", null) == bucket_id
	policy := json.unmarshal(policy_resource.values.policy)
	some statement in policy.Statement
	statement.Effect == "Deny"
	statement.Principal == "*"
	has_s3_wildcard_action(statement)
	statement.Condition.Bool["aws:SecureTransport"] == "false"
	statement_resources := object.get(statement, "Resource", [])
	is_array(statement_resources)
	resource_set := {resource | some resource in statement_resources}
	{bucket_arn, sprintf("%s/*", [bucket_arn])} <= resource_set
}

deny contains msg if {
	not uploads_deny_insecure_transport
	msg := "HIPAA 164.312(e)(1) | GAP-03 | The uploads bucket policy must deny all non-TLS bucket and object requests."
}

has_s3_wildcard_action(statement) if {
	statement.Action == "s3:*"
}

has_s3_wildcard_action(statement) if {
	"s3:*" in statement.Action
}