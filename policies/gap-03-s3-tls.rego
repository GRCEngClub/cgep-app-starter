package main

import rego.v1

deny contains msg if {
	not uploads_deny_insecure_transport
	msg := "GAP-03: the uploads bucket policy must deny all non-TLS bucket and object requests"
}

# METADATA
# title: Require uploads bucket policy to deny non-TLS requests
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(e)(1)"
#   gap: GAP-03
uploads_deny_insecure_transport if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_policy"
	rc.name == "uploads_tls"
	policy := json.unmarshal(rc.change.after.policy)
	some bucket in input.resource_changes
	bucket.type == "aws_s3_bucket"
	bucket.name == "uploads"
	bucket_arn := bucket.change.after.arn
	some statement in policy.Statement
	statement.Effect == "Deny"
	statement.Principal == "*"
	has_s3_wildcard_action(statement)
	statement.Condition.Bool["aws:SecureTransport"] == "false"
	count(statement.Resource) == 2
	bucket_arn in statement.Resource
	sprintf("%s/*", [bucket_arn]) in statement.Resource
}

has_s3_wildcard_action(statement) if {
	statement.Action == "s3:*"
}

has_s3_wildcard_action(statement) if {
	"s3:*" in statement.Action
}