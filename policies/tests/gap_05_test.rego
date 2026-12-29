package main

import rego.v1

private_plan := {"planned_values": {"root_module": {"resources": [
  {"address": "aws_lambda_function.intake", "values": {"vpc_config": [{
    "subnet_ids": ["subnet-a", "subnet-b"],
    "security_group_ids": ["sg-lambda"]
  }]}},
  {"address": "aws_vpc.main", "values": {"id": "vpc-1"}},
  {"address": "aws_subnet.private[0]", "values": {"id": "subnet-a", "vpc_id": "vpc-1"}},
  {"address": "aws_subnet.private[1]", "values": {"id": "subnet-b", "vpc_id": "vpc-1"}},
  {"address": "aws_security_group.lambda", "values": {
    "id": "sg-lambda",
    "ingress": [],
    "egress": [
      {"protocol": "tcp", "from_port": 443, "to_port": 443, "prefix_list_ids": ["pl-s3"]},
      {"protocol": "tcp", "from_port": 443, "to_port": 443, "prefix_list_ids": ["pl-ddb"]}
    ]
  }},
  {"address": "aws_vpc_endpoint.s3", "values": {
    "vpc_endpoint_type": "Gateway", "service_name": "com.amazonaws.us-east-1.s3", "route_table_ids": ["rtb-private"]
  }},
  {"address": "aws_vpc_endpoint.dynamodb", "values": {
    "vpc_endpoint_type": "Gateway", "service_name": "com.amazonaws.us-east-1.dynamodb", "route_table_ids": ["rtb-private"]
  }},
  {"address": "aws_route_table_association.private[0]", "values": {"subnet_id": "subnet-a", "route_table_id": "rtb-private"}},
  {"address": "aws_route_table_association.private[1]", "values": {"subnet_id": "subnet-b", "route_table_id": "rtb-private"}}
]}}}

test_gap05_accepts_private_lambda_networking if {
  denials := deny with input as private_plan
  count(denials) == 0
}

test_gap05_rejects_missing_lambda_resource if {
  denials := deny with input as {"planned_values": {"root_module": {"resources": []}}}
  count(denials) == 1
}

test_gap05_rejects_missing_gateway_endpoint if {
  resources := array.concat(
    array.slice(private_plan.planned_values.root_module.resources, 0, 6),
    array.slice(private_plan.planned_values.root_module.resources, 7, 9)
  )
  plan := {"planned_values": {"root_module": {"resources": resources}}}
  denials := deny with input as plan
  count(denials) == 1
}

test_gap05_rejects_subnet_outside_starter_vpc if {
  resources := array.concat(
    array.concat(
      array.slice(private_plan.planned_values.root_module.resources, 0, 3),
      [{"address": "aws_subnet.private[1]", "values": {"id": "subnet-b", "vpc_id": "vpc-other"}}]
    ),
    array.slice(private_plan.planned_values.root_module.resources, 4, 9)
  )
  plan := {"planned_values": {"root_module": {"resources": resources}}}
  denials := deny with input as plan
  count(denials) == 1
}
