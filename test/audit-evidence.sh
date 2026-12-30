#!/usr/bin/env bash
# Verify Object Lock defaults and CloudTrail delivery after a successful apply.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TERRAFORM_BIN="${TERRAFORM:-terraform}"
cd "$ROOT_DIR/terraform"

EVIDENCE_BUCKET=$("$TERRAFORM_BIN" output -raw evidence_bucket)
TRAIL_NAME=$("$TERRAFORM_BIN" output -raw trail_name)

lock_mode=$(aws s3api get-object-lock-configuration \
  --bucket "$EVIDENCE_BUCKET" \
  --query 'ObjectLockConfiguration.Rule.DefaultRetention.Mode' --output text)
lock_days=$(aws s3api get-object-lock-configuration \
  --bucket "$EVIDENCE_BUCKET" \
  --query 'ObjectLockConfiguration.Rule.DefaultRetention.Days' --output text)
[[ "$lock_mode" == "GOVERNANCE" && "$lock_days" == "60" ]]
echo "PASS: evidence bucket has the 60-day GOVERNANCE default retention"

is_logging=$(aws cloudtrail get-trail-status \
  --name "$TRAIL_NAME" \
  --query IsLogging --output text)
latest_error=$(aws cloudtrail get-trail-status \
  --name "$TRAIL_NAME" \
  --query LatestDeliveryError --output text)
[[ "$is_logging" == "True" || "$is_logging" == "true" ]]
[[ "$latest_error" == "None" || -z "$latest_error" ]]
echo "PASS: CloudTrail reports logging enabled with no latest delivery error"

log_bucket=$(aws cloudtrail get-trail \
  --name "$TRAIL_NAME" --query 'Trail.S3BucketName' --output text)
account_id=$(aws sts get-caller-identity --query Account --output text)
log_prefix="AWSLogs/$account_id/CloudTrail/"
log_key=$(aws s3api list-objects-v2 \
  --bucket "$log_bucket" \
  --prefix "$log_prefix" \
  --query 'Contents[?Size > `0`].Key | [0]' --output text)
if [[ -z "$log_key" || "$log_key" == "None" ]]; then
  echo "FAIL: no non-empty CloudTrail log object found under $log_prefix" >&2
  exit 1
fi
echo "PASS: at least one CloudTrail log object was delivered"
