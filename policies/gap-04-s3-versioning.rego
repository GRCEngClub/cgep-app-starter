package main

import rego.v1

deny contains msg if {
	not uploads_versioning_enabled
	msg := "GAP-04: uploads bucket versioning must be explicitly Enabled"
}

# METADATA
# title: Require versioning for PHI uploads
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.308(a)(7)"
#   gap: GAP-04
uploads_versioning_enabled if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_versioning"
	rc.name == "uploads"
	rc.change.after.versioning_configuration[0].status == "Enabled"
}