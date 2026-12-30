package cgep.gap04

import rego.v1

resources(bucket_id, versioning_bucket, status) := [
  {"address": "aws_s3_bucket.uploads", "values": {"id": bucket_id}},
  {"address": "aws_s3_bucket_versioning.uploads", "values": {
    "bucket": versioning_bucket,
    "versioning_configuration": [{"status": status}]
  }}
]

test_gap04_accepts_enabled_versioning_for_uploads_bucket if {
  plan := {"planned_values": {"root_module": {"resources": resources("uploads-id", "uploads-id", "Enabled")}}}
  denials := deny with input as plan
  count(denials) == 0
}

test_gap04_accepts_enabled_versioning_without_planned_ids if {
  plan := {
  	"planned_values": {"root_module": {"resources": [
  		{"address": "aws_s3_bucket_versioning.uploads", "values": {
  			"versioning_configuration": [{"status": "Enabled"}]
  		}}
  	]}},
  	"configuration": {"root_module": {"resources": [
  		{"address": "aws_s3_bucket_versioning.uploads", "expressions": {
  			"bucket": {"references": ["aws_s3_bucket.uploads.id"]}
  		}}
  	]}}
  }
  denials := deny with input as plan
  count(denials) == 0
}

test_gap04_rejects_suspended_versioning if {
  plan := {"planned_values": {"root_module": {"resources": resources("uploads-id", "uploads-id", "Suspended")}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap04_rejects_suspended_versioning_without_planned_ids if {
  plan := {
  	"planned_values": {"root_module": {"resources": [
  		{"address": "aws_s3_bucket_versioning.uploads", "values": {
  			"versioning_configuration": [{"status": "Suspended"}]
  		}}
  	]}},
  	"configuration": {"root_module": {"resources": [
  		{"address": "aws_s3_bucket_versioning.uploads", "expressions": {
  			"bucket": {"references": ["aws_s3_bucket.uploads.id"]}
  		}}
  	]}}
  }
  denials := deny with input as plan
  count(denials) == 1
  some denial in denials
  contains(denial, "HIPAA 164.308(a)(7)")
}

test_gap04_rejects_versioning_for_unrelated_bucket if {
  plan := {"planned_values": {"root_module": {"resources": resources("uploads-id", "other-id", "Enabled")}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap04_rejects_missing_upload_bucket_id if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.uploads", "values": {}},
    {"address": "aws_s3_bucket_versioning.uploads", "values": {
      "bucket": "uploads-id",
      "versioning_configuration": [{"status": "Enabled"}]
    }}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap04_rejects_missing_upload_bucket if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket_versioning.uploads", "values": {
      "bucket": "uploads-id",
      "versioning_configuration": [{"status": "Enabled"}]
    }}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap04_rejects_missing_versioning_resource if {
  plan := {"planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.uploads", "values": {"id": "uploads-id"}}
  ]}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap04_rejects_absent_plan_structure if {
  denials := deny with input as {}
  count(denials) == 1
}
