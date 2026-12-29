package main

import rego.v1

deny contains msg if {
	not uploads_use_customer_key
	msg := "GAP-01: uploads must use SSE-KMS with the configured customer-managed key"
}

# METADATA
# title: Require customer-managed KMS encryption for uploads
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(a)(2)(iv)"
#   gap: GAP-01
uploads_use_customer_key if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_server_side_encryption_configuration"
	rc.name == "uploads"
	rc.change.after.rule[0].apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms"
	some key in input.resource_changes
	key.type == "aws_kms_key"
	key.name == "phi"
	key.change.after.enable_key_rotation == true
	kms_reference_matches_key(rc, key)
}

kms_reference_matches_key(rc, key) if {
	rc.change.after.rule[0].apply_server_side_encryption_by_default[0].kms_master_key_id == key.change.after.arn
}

kms_reference_matches_key(rc, key) if {
	rc.change.after_unknown.rule[0].apply_server_side_encryption_by_default[0].kms_master_key_id == true
}