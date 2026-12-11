# METADATA
# title: CC6.1 - S3 Encryption at Rest
# description: Require workload CMK encryption for the uploads bucket.
# custom:
#   framework: soc2
#   controls: ["CC6.1"]
#   gap_id: GAP-01
#   severity: high
#   remediation: Configure SSE-KMS using the workload KMS key.
package compliance.s3_encryption

import rego.v1

deny contains msg if {
    not compliant
    msg := "[CC6.1] GAP-01: Uploads bucket must use SSE-KMS with the workload CMK."
}

compliant if {
    some bucket in input.planned_values.root_module.resources
    bucket.address == "aws_s3_bucket.uploads"
    is_string(bucket.values.id)
    bucket.values.id != ""


    some encryption in input.planned_values.root_module.resources
    encryption.type == "aws_s3_bucket_server_side_encryption_configuration"
    encryption.values.bucket == bucket.values.id

    some module in input.planned_values.root_module.child_modules
    module.address == "module.workload_kms"

    some key in module.resources
    key.address == "module.workload_kms.aws_kms_key.this"
    is_string(key.values.arn)
    key.values.arn != ""

    some rule in encryption.values.rule
    some config in rule.apply_server_side_encryption_by_default

    config.sse_algorithm == "aws:kms"
    config.kms_master_key_id == key.values.arn
}