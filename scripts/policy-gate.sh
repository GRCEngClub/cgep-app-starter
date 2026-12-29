#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FIXTURE="$ROOT_DIR/test/fixtures/compliant-plan.json"
POLICY_DIR="$ROOT_DIR/policies"
PLAN_JSON="${1:-}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [terraform-plan.json]" >&2
  exit 2
fi

command -v conftest >/dev/null || { echo "conftest is required" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

if [[ -n "$PLAN_JSON" && ! -f "$PLAN_JSON" ]]; then
  echo "Terraform plan JSON not found: $PLAN_JSON" >&2
  exit 2
fi

# Run Rego unit tests when supported by the installed Conftest version.
conftest verify --policy "$POLICY_DIR"
conftest test --all-namespaces --policy "$POLICY_DIR" "$FIXTURE"
if [[ -n "$PLAN_JSON" ]]; then
  conftest test --all-namespaces --policy "$POLICY_DIR" "$PLAN_JSON"
fi

expect_policy_rejects() {
  local policy="$1"
  local mutation="$2"
  local description="$3"

  jq "$mutation" "$FIXTURE" > "$TMP_DIR/plan.json"
  if conftest test --all-namespaces --policy "$POLICY_DIR/$policy" "$TMP_DIR/plan.json" >/dev/null 2>&1; then
    echo "FAIL: $policy accepted $description" >&2
    exit 1
  fi
  echo "PASS: $policy rejects $description"
}

expect_policy_rejects \
  gap-01-s3-kms.rego \
  '(.planned_values.root_module.resources[] | select(.address == "aws_s3_bucket_server_side_encryption_configuration.uploads").values.rule[0].apply_server_side_encryption_by_default[0].sse_algorithm) = "AES256"' \
  "SSE-S3 instead of SSE-KMS"

expect_policy_rejects \
  gap-02-dynamodb-kms.rego \
  '(.planned_values.root_module.resources[] | select(.address == "aws_dynamodb_table.intake").values.server_side_encryption[0].enabled) = false' \
  "DynamoDB encryption disabled"

expect_policy_rejects \
  gap-03-s3-tls.rego \
  '(.planned_values.root_module.resources[] | select(.address == "aws_s3_bucket_policy.uploads_tls").values.policy) |= (fromjson | .Statement[0].Condition.Bool["aws:SecureTransport"] = "true" | tojson)' \
  "missing non-TLS deny"

expect_policy_rejects \
  gap-04-s3-versioning.rego \
  '(.planned_values.root_module.resources[] | select(.address == "aws_s3_bucket_versioning.uploads").values.versioning_configuration[0].status) = "Suspended"' \
  "suspended uploads versioning"

expect_policy_rejects \
  gap-07-least-privilege.rego \
  '(.planned_values.root_module.resources[] | select(.address == "aws_iam_role_policy.lambda_inline").values.policy) |= (fromjson | .Statement[0].Action = ["dynamodb:*"] | tojson)' \
  "wildcard DynamoDB permissions"

expect_policy_rejects \
  gap-07-least-privilege.rego \
  '(.planned_values.root_module.resources[] | select(.address == "aws_iam_role_policy.lambda_kms").values.policy) |= (fromjson | .Statement[0].Action = ["kms:*"] | tojson)' \
  "wildcard KMS permissions"

expect_policy_rejects \
  gap-05-lambda-private-network.rego \
  '(.planned_values.root_module.resources[] | select(.address == "aws_lambda_function.intake").values.vpc_config[0].subnet_ids) = []' \
  "Lambda detached from the private subnets"
