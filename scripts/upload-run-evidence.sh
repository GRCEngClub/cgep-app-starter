#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <evidence-directory>" >&2
  exit 2
fi

EVIDENCE_DIR="$1"
VAULT="${VAULT:-}"
REGION="${AWS_REGION:-}"
SIGN_OUTCOME="${SIGN_OUTCOME:-unknown}"
SOURCE_EVENT_NAME="${SOURCE_EVENT_NAME:-${GITHUB_EVENT_NAME:-unknown}}"
SOURCE_COMMIT_SHA="${SOURCE_COMMIT_SHA:-${GITHUB_SHA:-unknown}}"

if [[ -z "$VAULT" || -z "$REGION" ]]; then
  echo "VAULT and AWS_REGION are required" >&2
  exit 2
fi
if ! command -v aws >/dev/null || ! command -v jq >/dev/null; then
  echo "aws CLI and jq are required to upload evidence" >&2
  exit 2
fi

case "${GITHUB_EVENT_NAME:-}:${GITHUB_REF:-}" in
  push:refs/heads/main)
    channel="main"
    source_run_id="${GITHUB_RUN_ID:-}"
    source_run_attempt="${GITHUB_RUN_ATTEMPT:-}"
    ;;
  pull_request_target:refs/heads/main)
    if [[ "${EVIDENCE_CHANNEL:-}" != "pr" || "$SOURCE_EVENT_NAME" != "pull_request" ]]; then
      echo "Only the trusted PR evidence collector may upload to the pr channel" >&2
      exit 2
    fi
    channel="pr"
    source_run_id="${SOURCE_RUN_ID:-}"
    source_run_attempt="${SOURCE_RUN_ATTEMPT:-}"
    ;;
  *)
    echo "Evidence uploads are allowed only for main pushes or the trusted PR collector" >&2
    exit 2
    ;;
esac

if [[ ! "$source_run_id" =~ ^[0-9]+$ || ! "$source_run_attempt" =~ ^[0-9]+$ ]]; then
  echo "A numeric source run ID and attempt are required" >&2
  exit 2
fi

PREFIX="$channel/$source_run_id/$source_run_attempt"
archive_version=""
checksum_version=""
signature_version=""
receipt_version=""
upload_failures=0
if [[ "$SIGN_OUTCOME" != "success" ]]; then
  echo "Signing stage outcome was $SIGN_OUTCOME; marking the receipt incomplete" >&2
  upload_failures=$((upload_failures + 1))
fi

if [[ -s "$EVIDENCE_DIR/evidence.tar.gz" && -s "$EVIDENCE_DIR/evidence.tar.gz.sha256" ]]; then
  if ! (cd "$EVIDENCE_DIR" && sha256sum -c evidence.tar.gz.sha256 >/dev/null); then
    echo "Archive checksum verification failed" >&2
    upload_failures=$((upload_failures + 1))
  fi
else
  echo "Archive or checksum is missing before upload" >&2
  upload_failures=$((upload_failures + 1))
fi

put_evidence_object() {
  local filename="$1"
  local path="$EVIDENCE_DIR/$filename"
  local key="$PREFIX/$filename"
  local response="$TMP_DIR/put-object.json"
  local version

  if [[ ! -s "$path" || -L "$path" ]]; then
    echo "Missing reviewed evidence file: $path" >&2
    upload_failures=$((upload_failures + 1))
    return 1
  fi
  if ! aws s3api put-object \
    --bucket "$VAULT" \
    --key "$key" \
    --body "$path" \
    --region "$REGION" \
    --checksum-algorithm SHA256 \
    --output json >"$response"; then
    echo "Failed to upload s3://$VAULT/$key" >&2
    upload_failures=$((upload_failures + 1))
    return 1
  fi
  if ! version="$(jq -er '.VersionId | select(type == "string" and length > 0 and . != "null")' "$response")"; then
    echo "S3 did not return a version ID for s3://$VAULT/$key" >&2
    upload_failures=$((upload_failures + 1))
    return 1
  fi

  case "$filename" in
    evidence.tar.gz) archive_version="$version" ;;
    evidence.tar.gz.sha256) checksum_version="$version" ;;
    evidence.tar.gz.sigstore.json) signature_version="$version" ;;
  esac
  echo "Uploaded s3://$VAULT/$key (version $version)"
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
put_evidence_object evidence.tar.gz || true
put_evidence_object evidence.tar.gz.sha256 || true
put_evidence_object evidence.tar.gz.sigstore.json || true

receipt_status="complete"
if [[ "$upload_failures" -ne 0 ]]; then
  receipt_status="incomplete"
fi
RECEIPT_PATH="$EVIDENCE_DIR/version-receipt.json"
jq -n \
  --arg artifacts_status "$receipt_status" \
  --arg created_at_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg repository "${GITHUB_REPOSITORY:-unknown}" \
  --arg commit_sha "$SOURCE_COMMIT_SHA" \
  --arg event_name "$SOURCE_EVENT_NAME" \
  --arg run_id "$source_run_id" \
  --arg run_attempt "$source_run_attempt" \
  --arg collector_run_id "${GITHUB_RUN_ID:-unknown}" \
  --arg collector_run_attempt "${GITHUB_RUN_ATTEMPT:-unknown}" \
  --arg sign_outcome "$SIGN_OUTCOME" \
  --arg bucket "$VAULT" \
  --arg prefix "$PREFIX" \
  --arg archive_version "$archive_version" \
  --arg checksum_version "$checksum_version" \
  --arg signature_version "$signature_version" \
  '{
    artifacts_status: $artifacts_status,
    created_at_utc: $created_at_utc,
    repository: $repository,
    commit_sha: $commit_sha,
    event_name: $event_name,
    run_id: $run_id,
    run_attempt: $run_attempt,
    collector_run_id: $collector_run_id,
    collector_run_attempt: $collector_run_attempt,
    sign_outcome: $sign_outcome,
    bucket: $bucket,
    prefix: $prefix,
    objects: {
      archive: {key: ($prefix + "/evidence.tar.gz"), version_id: (if $archive_version == "" then null else $archive_version end)},
      checksum: {key: ($prefix + "/evidence.tar.gz.sha256"), version_id: (if $checksum_version == "" then null else $checksum_version end)},
      signature_bundle: {key: ($prefix + "/evidence.tar.gz.sigstore.json"), version_id: (if $signature_version == "" then null else $signature_version end)},
      version_receipt: {key: ($prefix + "/version-receipt.json"), version_id: null}
    },
    note: "The receipt version ID is recorded in the corresponding collector or main Actions run summary."
  }' >"$RECEIPT_PATH"

receipt_key="$PREFIX/version-receipt.json"
if aws s3api put-object \
  --bucket "$VAULT" \
  --key "$receipt_key" \
  --body "$RECEIPT_PATH" \
  --region "$REGION" \
  --checksum-algorithm SHA256 \
  --output json >"$TMP_DIR/receipt-put.json"; then
  if receipt_version="$(jq -er '.VersionId | select(type == "string" and length > 0 and . != "null")' "$TMP_DIR/receipt-put.json")"; then
    echo "Uploaded s3://$VAULT/$receipt_key (version $receipt_version)"
  else
    echo "S3 did not return a version ID for s3://$VAULT/$receipt_key" >&2
    upload_failures=$((upload_failures + 1))
  fi
else
  echo "Failed to upload s3://$VAULT/$receipt_key" >&2
  upload_failures=$((upload_failures + 1))
fi

source_run_url="https://github.com/${GITHUB_REPOSITORY}/actions/runs/$source_run_id"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### Evidence object versions"
    echo "Source Actions run: [$source_run_id]($source_run_url), attempt $source_run_attempt"
    echo "S3 prefix: \`s3://$VAULT/$PREFIX/\`"
    echo "| Object | Version ID |"
    echo "|---|---|"
    echo "| Archive | \`${archive_version:-missing}\` |"
    echo "| Checksum | \`${checksum_version:-missing}\` |"
    echo "| Signature bundle | \`${signature_version:-missing}\` |"
    echo "| Version receipt | \`${receipt_version:-missing}\` |"
  } >>"$GITHUB_STEP_SUMMARY"
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "complete=$([[ "$upload_failures" -eq 0 ]] && echo true || echo false)"
    echo "prefix=$PREFIX"
    echo "receipt_version_id=$receipt_version"
  } >>"$GITHUB_OUTPUT"
fi

if [[ "$upload_failures" -ne 0 ]]; then
  echo "Evidence upload incomplete ($upload_failures upload/version failures)" >&2
  exit 1
fi
