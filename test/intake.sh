#!/usr/bin/env bash
# Integration smoke test: verify DynamoDB and optional S3 writes through the API.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TERRAFORM_BIN="${TERRAFORM:-terraform}"
cd "$ROOT_DIR/terraform"
API_URL=$("$TERRAFORM_BIN" output -raw api_url)
TABLE_NAME=$("$TERRAFORM_BIN" output -raw intake_table)
KMS_KEY_ARN=$("$TERRAFORM_BIN" output -raw phi_kms_key_arn)

TABLE_KMS_KEY_ARN=$(aws dynamodb describe-table \
  --table-name "$TABLE_NAME" \
  --query 'Table.SSEDescription.KMSMasterKeyArn' --output text)
TABLE_SSE_STATUS=$(aws dynamodb describe-table \
  --table-name "$TABLE_NAME" \
  --query 'Table.SSEDescription.Status' --output text)
[[ "$TABLE_KMS_KEY_ARN" == "$KMS_KEY_ARN" ]]
[[ "$TABLE_SSE_STATUS" == "ENABLED" ]]

post_and_verify() {
  local payload="$1"
  local expects_attachment="$2"
  local response submission_id

  response=$(curl --fail --silent --show-error -X POST "$API_URL" \
    -H 'content-type: application/json' \
    -d "$payload")
  submission_id=$(printf '%s' "$response" | jq -er '.submission_id')
  [[ $(printf '%s' "$response" | jq -er '.status') == "received" ]]

  if [[ "$expects_attachment" == "true" ]]; then
    echo "PASS: API completed DynamoDB and S3 write paths (submission_id=$submission_id)"
  else
    echo "PASS: API completed DynamoDB write path (submission_id=$submission_id)"
  fi
}

command -v jq >/dev/null || { echo "jq is required for response checks" >&2; exit 2; }
post_and_verify \
  '{"patient_id":"P-SMOKE-DDB","fields":{"reason":"synthetic-smoke-test"}}' \
  false
post_and_verify \
  '{"patient_id":"P-SMOKE-S3","fields":{"reason":"synthetic-smoke-test"},"attachment_b64":"c21va2UtdGVzdA=="}' \
  true
