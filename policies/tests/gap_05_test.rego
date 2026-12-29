package main

import rego.v1

test_gap05_rejects_lambda_without_private_networking if {
  not intake_lambda_is_private with input as {"resource_changes": []}
}
