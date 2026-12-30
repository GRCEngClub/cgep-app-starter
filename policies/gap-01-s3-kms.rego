# METADATA
# title: Require customer-managed KMS encryption for uploads
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(a)(2)(iv)"
#   severity: high
#   remediation: Configure the uploads bucket with SSE-KMS using the rotating PHI customer-managed key.
#   gap: GAP-01
package cgep.gap01

import rego.v1

resources := object.get(object.get(object.get(input, "planned_values", {}), "root_module", {}), "resources", [])

uploads_use_customer_key if {
	some bucket in resources
	bucket.address == "aws_s3_bucket.uploads"
	bucket_id := object.get(bucket.values, "id", null)
	is_string(bucket_id)
	bucket_id != ""
	some config in resources
	config.address == "aws_s3_bucket_server_side_encryption_configuration.uploads"
	object.get(config.values, "bucket", null) == bucket_id
	rules := object.get(config.values, "rule", [])
	count(rules) > 0
	encryption := object.get(rules[0], "apply_server_side_encryption_by_default", [])
	count(encryption) > 0
	encryption[0].sse_algorithm == "aws:kms"
	some key in resources
	key.address == "aws_kms_key.phi"
	key_arn := object.get(key.values, "arn", null)
	is_string(key_arn)
	key_arn != ""
	key.values.enable_key_rotation == true
	encryption[0].kms_master_key_id == key_arn
}

deny contains msg if {
	not uploads_use_customer_key
	msg := "HIPAA 164.312(a)(2)(iv) | GAP-01 | Uploads must use SSE-KMS with the rotating PHI customer-managed key."
}