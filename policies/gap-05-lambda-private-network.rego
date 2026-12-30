# METADATA
# title: Require private Lambda networking with data-store endpoints
# custom:
#   framework: HIPAA Security Rule
#   controls:
#     - "164.312(e)(1)"
#   severity: high
#   remediation: Attach the intake Lambda to both private subnets, restrict egress to HTTPS, and configure S3 and DynamoDB gateway endpoints with private route associations.
#   gap: GAP-05
package cgep.gap05

import rego.v1

resources := object.get(object.get(object.get(input, "planned_values", {}), "root_module", {}), "resources", [])

intake_lambda_is_private if {
	some lambda in resources
	lambda.address == "aws_lambda_function.intake"
	vpc_configs := object.get(lambda.values, "vpc_config", [])
	count(vpc_configs) > 0
	vpc_config := vpc_configs[0]
	subnet_ids := object.get(vpc_config, "subnet_ids", [])
	count(subnet_ids) == 2
	security_group_ids := object.get(vpc_config, "security_group_ids", [])
	count(security_group_ids) == 1
	some vpc in resources
	vpc.address == "aws_vpc.main"
	vpc_id := object.get(vpc.values, "id", null)
	is_string(vpc_id)
	vpc_id != ""
	every subnet_id in subnet_ids {
		some subnet in resources
		startswith(subnet.address, "aws_subnet.private[")
		subnet.values.id == subnet_id
		subnet.values.vpc_id == vpc_id
	}
	some security_group in resources
	security_group.address == "aws_security_group.lambda"
	security_group.values.id == security_group_ids[0]
	count(object.get(security_group.values, "ingress", [])) == 0
	egress_rules := object.get(security_group.values, "egress", [])
	count(egress_rules) == 2
	every rule in egress_rules {
		rule.protocol == "tcp"
		rule.from_port == 443
		rule.to_port == 443
		count(object.get(rule, "prefix_list_ids", [])) == 1
	}
	endpoint_exists("aws_vpc_endpoint.s3", ".s3")
	endpoint_exists("aws_vpc_endpoint.dynamodb", ".dynamodb")
	private_routes_cover_subnets(subnet_ids)
}

endpoint_exists(address, service_suffix) if {
	some endpoint in resources
	endpoint.address == address
	endpoint.values.vpc_endpoint_type == "Gateway"
	endswith(endpoint.values.service_name, service_suffix)
	count(object.get(endpoint.values, "route_table_ids", [])) > 0
}

private_routes_cover_subnets(subnet_ids) if {
	associations := [association |
		some association in resources
		startswith(association.address, "aws_route_table_association.private[")
	]
	count(associations) == 2
	{association.values.subnet_id | some association in associations} == {subnet_id | some subnet_id in subnet_ids}
}

deny contains msg if {
	not intake_lambda_is_private
	msg := "HIPAA 164.312(e)(1) | GAP-05 | The intake Lambda must use both private subnets, restricted HTTPS egress, and S3/DynamoDB gateway endpoints."
}
