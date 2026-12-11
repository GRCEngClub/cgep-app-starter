# policies/tests/lambda_vpc_test.rego
# Adapted from the completed CGE-P Lab 3.3 test pattern.
package compliance.lambda_vpc_test

import rego.v1
import data.compliance.lambda_vpc

compliant_input := {
    "planned_values": {
        "root_module": {
            "resources": [
                {
                    "address": "aws_lambda_function.intake",
                    "type": "aws_lambda_function",
                    "values": {
                        "vpc_config": [
                            {
                                "subnet_ids": [
                                    "subnet-test-a",
                                    "subnet-test-b"
                                ],
                                "security_group_ids": [
                                    "sg-test"
                                ]
                            }
                        ]
                    }
                },
                {
                    "address": "aws_security_group.lambda",
                    "type": "aws_security_group",
                    "values": {
                        "id": "sg-test"
                    }
                },
                {
                    "address": "aws_subnet.private[0]",
                    "type": "aws_subnet",
                    "values": {
                        "id": "subnet-test-a"
                    }
                },
                {
                    "address": "aws_subnet.private[1]",
                    "type": "aws_subnet",
                    "values": {
                        "id": "subnet-test-b"
                    }
                }
            ]
        }
    }
}

noncompliant_input := {
    "planned_values": {
        "root_module": {
            "resources": [
                {
                    "address": "aws_lambda_function.intake",
                    "type": "aws_lambda_function",
                    "values": {
                        "vpc_config": []
                    }
                },
                {
                    "address": "aws_security_group.lambda",
                    "type": "aws_security_group",
                    "values": {
                        "id": "sg-test"
                    }
                },
                {
                    "address": "aws_subnet.private[0]",
                    "type": "aws_subnet",
                    "values": {
                        "id": "subnet-test-a"
                    }
                },
                {
                    "address": "aws_subnet.private[1]",
                    "type": "aws_subnet",
                    "values": {
                        "id": "subnet-test-b"
                    }
                }
            ]
        }
    }
}

test_compliant_passes if { count(lambda_vpc.deny) == 0 with input as compliant_input }

test_noncompliant_fails if {
    some msg in lambda_vpc.deny with input as noncompliant_input
    contains(msg, "CC6.6")
    contains(msg, "GAP-05")
}
