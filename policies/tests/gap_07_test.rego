package main

import rego.v1

test_gap07_rejects_unbounded_permissions if {
  not intake_permissions_are_scoped with input as {"resource_changes": []}
}
