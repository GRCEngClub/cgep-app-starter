#!/usr/bin/env bash
# Capture configuration-only evidence; never read patient records or object contents.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TERRAFORM_BIN="${TERRAFORM:-terraform}"
OUTPUT_DIR="${1:-$ROOT_DIR/evidence/live-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUTPUT_DIR"

cd "$ROOT_DIR/terraform"
REGION=$("$TERRAFORM_BIN" output -raw aws_region)
UPLOADS_BUCKET=$("$TERRAFORM_BIN" output -raw uploads_bucket)
INTAKE_TABLE=$("$TERRAFORM_BIN" output -raw intake_table)
LAMBDA_NAME=$("$TERRAFORM_BIN" output -raw lambda_function_name)
EVIDENCE_BUCKET=$("$TERRAFORM_BIN" output -raw evidence_bucket)
TRAIL_NAME=$("$TERRAFORM_BIN" output -raw trail_name)
PHI_KMS_KEY_ARN=$("$TERRAFORM_BIN" output -raw phi_kms_key_arn)

aws s3api get-bucket-encryption --bucket "$UPLOADS_BUCKET" --region "$REGION" \
  | jq . > "$OUTPUT_DIR/uploads-encryption.json"
aws s3api get-bucket-versioning --bucket "$UPLOADS_BUCKET" --region "$REGION" \
  | jq . > "$OUTPUT_DIR/uploads-versioning.json"
aws s3api get-bucket-policy --bucket "$UPLOADS_BUCKET" --region "$REGION" \
  --query Policy --output text | jq . > "$OUTPUT_DIR/uploads-policy.json"
aws dynamodb describe-table --table-name "$INTAKE_TABLE" --region "$REGION" \
  --query 'Table.{TableName:TableName,TableArn:TableArn,SSEDescription:SSEDescription}' --output json \
  | jq . > "$OUTPUT_DIR/intake-table-encryption.json"
aws kms describe-key --key-id "$PHI_KMS_KEY_ARN" --region "$REGION" \
  --query 'KeyMetadata.{KeyId:KeyId,Arn:Arn,Enabled:Enabled,KeyState:KeyState,KeyManager:KeyManager}' --output json \
  | jq . > "$OUTPUT_DIR/phi-kms-key.json"
aws kms get-key-rotation-status --key-id "$PHI_KMS_KEY_ARN" --region "$REGION" \
  | jq . > "$OUTPUT_DIR/phi-kms-rotation.json"
aws lambda get-function-configuration --function-name "$LAMBDA_NAME" --region "$REGION" \
  --query '{FunctionName:FunctionName,State:State,Runtime:Runtime,VpcConfig:VpcConfig,TracingConfig:TracingConfig}' --output json \
  | jq . > "$OUTPUT_DIR/lambda-network.json"
aws s3api get-object-lock-configuration --bucket "$EVIDENCE_BUCKET" --region "$REGION" \
  | jq . > "$OUTPUT_DIR/evidence-retention.json"
aws cloudtrail get-trail --name "$TRAIL_NAME" --region "$REGION" \
  --query Trail --output json | jq . > "$OUTPUT_DIR/cloudtrail-configuration.json"
aws cloudtrail get-trail-status --name "$TRAIL_NAME" --region "$REGION" \
  | jq . > "$OUTPUT_DIR/cloudtrail-delivery-status.json"
printf '{"captured_at_utc":"%s","region":"%s","scope":"resource configuration and delivery status only"}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$REGION" | jq . > "$OUTPUT_DIR/capture-metadata.json"

(
  cd "$OUTPUT_DIR"
  find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.bundle.json -print \
    | LC_ALL=C sort \
    | while IFS= read -r file; do shasum -a 256 "$file"; done > SHA256SUMS
)
echo "Captured configuration evidence at $OUTPUT_DIR"
echo "Sign SHA256SUMS before upload; do not add plans, state files, or patient data."
