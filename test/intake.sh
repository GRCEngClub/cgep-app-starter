#!/usr/bin/env bash
# Integration smoke test: verify DynamoDB and S3 writes through the API.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TERRAFORM_BIN="${TERRAFORM:-terraform}"
cd "$ROOT_DIR/terraform"
API_URL=$("$TERRAFORM_BIN" output -raw api_url)
TABLE_NAME=$("$TERRAFORM_BIN" output -raw intake_table)
UPLOAD_BUCKET=$("$TERRAFORM_BIN" output -raw uploads_bucket)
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
  local response submission_id stored_id object_key kms_key_id

  response=$(curl --fail --silent --show-error -X POST "$API_URL" \
    -H 'content-type: application/json' \
    -d "$payload")
  submission_id=$(printf '%s' "$response" | jq -er '.submission_id')
  [[ $(printf '%s' "$response" | jq -er '.status') == "received" ]]

  stored_id=$(aws dynamodb get-item \
    --table-name "$TABLE_NAME" \
    --key "{\"submission_id\":{\"S\":\"$submission_id\"}}" \
    --query 'Item.submission_id.S' --output text)
  [[ "$stored_id" == "$submission_id" ]]

  if [[ "$expects_attachment" == "true" ]]; then
    object_key="uploads/$submission_id.bin"
    kms_key_id=$(aws s3api head-object \
      --bucket "$UPLOAD_BUCKET" --key "$object_key" \
      --query SSEKMSKeyId --output text)
    [[ "$kms_key_id" == "$KMS_KEY_ARN" ]]
    echo "PASS: DynamoDB record and S3 attachment use the configured customer KMS key"
  else
    echo "PASS: DynamoDB record verified"
  fi
}

command -v jq >/dev/null || { echo "jq is required for response checks" >&2; exit 2; }
post_and_verify \
  '{"patient_id":"P-SMOKE-DDB","fields":{"reason":"synthetic-smoke-test"}}' \
  false
post_and_verify \
  '{"patient_id":"P-SMOKE-S3","fields":{"reason":"synthetic-smoke-test"},"attachment_b64":"c21va2UtdGVzdA=="}' \
  true
