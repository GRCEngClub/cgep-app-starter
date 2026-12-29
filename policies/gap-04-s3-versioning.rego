# METADATA
# title: GAP-04 upload recovery
# custom:
#   framework: HIPAA Security Rule
#   controls: ["164.308(a)(7)"]
#   severity: high
#   remediation: Enable versioning on the uploads bucket.
package cgep.gap04

import rego.v1

protected if {
	resources := object.get(object.get(object.get(input, "planned_values", {}), "root_module", {}), "resources", [])
	some bucket in resources
	bucket.address == "aws_s3_bucket.uploads"
	bucket_id := object.get(bucket.values, "id", null)
	is_string(bucket_id)
	bucket_id != ""
	some versioning in resources
	versioning.address == "aws_s3_bucket_versioning.uploads"
	object.get(versioning.values, "bucket", null) == bucket_id
	configurations := object.get(versioning.values, "versioning_configuration", [])
	count(configurations) > 0
	object.get(configurations[0], "status", null) == "Enabled"
}

deny contains msg if {
	not protected
	msg := "GAP-04 | 164.308(a)(7) | Enable versioning on uploads."
}