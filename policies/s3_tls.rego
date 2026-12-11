# METADATA
# title: CC6.7 - S3 Transmission Security
# description: Require encrypted transport for the uploads bucket.
# custom:
#   framework: soc2
#   controls: ["CC6.7"]
#   gap_id: GAP-03
#   severity: high
#   remediation: Deny S3 requests using insecure transport.
package compliance.s3_tls

import rego.v1

deny contains msg if {
    not compliant
    msg := "[CC6.7] GAP-03: Uploads bucket must deny insecure transport."
}

compliant if {
    some bucket in input.planned_values.root_module.resources
    bucket.address == "aws_s3_bucket.uploads"
    is_string(bucket.values.id)
    bucket.values.id != ""

    some policy in input.planned_values.root_module.resources
    policy.type == "aws_s3_bucket_policy"
    policy.values.bucket == bucket.values.id

    document := json.unmarshal(policy.values.policy)

    some statement in document.Statement
    statement.Effect == "Deny"
    statement.Principal == "*"
    statement.Action == "s3:*"
    statement.Condition == {"Bool": {"aws:SecureTransport": "false"}}

    bucket.values.arn in statement.Resource
    sprintf("%s/*", [bucket.values.arn]) in statement.Resource
}