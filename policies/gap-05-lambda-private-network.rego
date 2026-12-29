package main

import rego.v1

deny contains msg if {
	not intake_lambda_is_private
	msg := "GAP-05: intake Lambda must use both existing private subnets and private S3/DynamoDB gateway endpoints"
}

# METADATA
# title: Require private Lambda networking with data-store endpoints
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(e)(1)"
#   gap: GAP-05
intake_lambda_is_private if {
	some lambda in input.resource_changes
	lambda.type == "aws_lambda_function"
	lambda.name == "intake"
	vpc_config := lambda.change.after.vpc_config[0]
	count(vpc_config.subnet_ids) == 2
	lambda_security_group_is_configured(lambda, vpc_config)
	some vpc in input.resource_changes
	vpc.address == "aws_vpc.main"
	every subnet_id in vpc_config.subnet_ids {
		some subnet in input.resource_changes
		subnet.type == "aws_subnet"
		startswith(subnet.address, "aws_subnet.private[")
		subnet.change.after.id == subnet_id
		subnet.change.after.vpc_id == vpc.change.after.id
	}
	endpoint_exists("aws_vpc_endpoint.s3", ".s3")
	endpoint_exists("aws_vpc_endpoint.dynamodb", ".dynamodb")
	some security_group in input.resource_changes
	security_group.address == "aws_security_group.lambda"
	count(object.get(security_group.change.after, "ingress", [])) == 0
	egress_rules := object.get(security_group.change.after, "egress", [])
	count(egress_rules) == 2
	every rule in egress_rules {
		rule.protocol == "tcp"
		rule.from_port == 443
		rule.to_port == 443
	}
	unknown_egress_rules := object.get(security_group.change.after_unknown, "egress", [])
	count(unknown_egress_rules) == 2
	every unknown_rule in unknown_egress_rules { unknown_rule.prefix_list_ids == true }
	count([association |
		some association in input.resource_changes
		association.type == "aws_route_table_association"
		startswith(association.address, "aws_route_table_association.private[")
	]) == 2
}

lambda_security_group_is_configured(lambda, vpc_config) if {
	count(object.get(vpc_config, "security_group_ids", [])) == 1
}

lambda_security_group_is_configured(lambda, vpc_config) if {
	lambda.change.after_unknown.vpc_config[0].security_group_ids == true
}

endpoint_exists(address, service_suffix) if {
	some endpoint in input.resource_changes
	endpoint.address == address
	endpoint.change.after.vpc_endpoint_type == "Gateway"
	endswith(endpoint.change.after.service_name, service_suffix)
	endpoint_route_table_is_configured(endpoint)
}

endpoint_route_table_is_configured(endpoint) if {
	count(endpoint.change.after.route_table_ids) > 0
}

endpoint_route_table_is_configured(endpoint) if {
	endpoint.change.after_unknown.route_table_ids == true
}
