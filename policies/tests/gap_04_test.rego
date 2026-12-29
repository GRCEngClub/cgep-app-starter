package main

import rego.v1

test_gap04_accepts_enabled_versioning if {
  plan := {"resource_changes": [{
    "type": "aws_s3_bucket_versioning",
    "name": "uploads",
    "change": {"after": {"versioning_configuration": [{"status": "Enabled"}]}}
  }]}
  uploads_versioning_enabled with input as plan
}

test_gap04_rejects_suspended_versioning if {
  plan := {"resource_changes": [{
    "type": "aws_s3_bucket_versioning",
    "name": "uploads",
    "change": {"after": {"versioning_configuration": [{"status": "Suspended"}]}}
  }]}
  not uploads_versioning_enabled with input as plan
}
