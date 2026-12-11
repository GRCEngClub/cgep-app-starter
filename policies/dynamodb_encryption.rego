# METADATA
# title: CC6.1 - DynamoDB Encryption at Rest
# description: Require workload CMK encryption for the intake table.
# custom:
#   framework: soc2
#   controls: ["CC6.1"]
#   gap_id: GAP-02
#   severity: high
#   remediation: Enable server-side encryption using the workload KMS key.
package compliance.dynamodb_encryption

import rego.v1

deny contains msg if {
    not compliant
    msg := "[CC6.1] GAP-02: Intake table must use the workload CMK."
}

compliant if {
    some table in input.planned_values.root_module.resources
    table.address == "aws_dynamodb_table.intake"

    some module in input.planned_values.root_module.child_modules
    module.address == "module.workload_kms"

    some key in module.resources
    key.address == "module.workload_kms.aws_kms_key.this"
    is_string(key.values.arn)
    key.values.arn != ""

    some encryption in table.values.server_side_encryption
    encryption.enabled == true
    encryption.kms_key_arn == key.values.arn
}