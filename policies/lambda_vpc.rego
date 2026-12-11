# METADATA
# title: CC6.6 - Lambda Network Boundary
# description: Require Lambda placement within designated private subnets.
# custom:
#   framework: soc2
#   controls: ["CC6.6"]
#   gap_id: GAP-05
#   severity: high
#   remediation: Attach Lambda to the private subnets and dedicated security group.
package compliance.lambda_vpc

import rego.v1

deny contains msg if {
    not compliant
    msg := "[CC6.6] GAP-05: Lambda must use the designated private subnets and security group."
}

compliant if {
    resources := input.planned_values.root_module.resources

    some lambda in resources
    lambda.address == "aws_lambda_function.intake"

    some sg in resources
    sg.address == "aws_security_group.lambda"
    is_string(sg.values.id)
    sg.values.id != ""

    private_subnets := [subnet |
        some subnet in resources
        subnet.type == "aws_subnet"
        startswith(subnet.address, "aws_subnet.private[")
    ]

    count(private_subnets) > 0

    every subnet in private_subnets {
        is_string(subnet.values.id)
        subnet.values.id != ""
    }

    expected_subnets := {subnet.values.id |
        some subnet in private_subnets
    }

    some config in lambda.values.vpc_config

    expected_subnets == {id | some id in config.subnet_ids}
    {sg.values.id} == {id | some id in config.security_group_ids}
}