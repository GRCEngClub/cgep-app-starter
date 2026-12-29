#!/usr/bin/env bash
set -uo pipefail

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 <evidence-directory> <bucket> <prefix>" >&2
  exit 2
fi

EVIDENCE_DIR="$1"
BUCKET="$2"
PREFIX="$3"
REGION="${AWS_REGION:-}"
SIGN_OUTCOME="${SIGN_OUTCOME:-unknown}"

if [[ -z "$BUCKET" || -z "$REGION" || ! "$PREFIX" =~ ^capstone/[0-9]+/[0-9]+$ ]]; then
  echo "Bucket, AWS_REGION, and a run-specific capstone/<run-id>/<attempt> prefix are required" >&2
  exit 2
fi
if ! command -v aws >/dev/null || ! command -v jq >/dev/null; then
  echo "aws CLI and jq are required to upload evidence" >&2
  exit 2
fi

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
  local version

  if [[ ! -s "$path" || -L "$path" ]]; then
    echo "Missing reviewed evidence file: $path" >&2
    upload_failures=$((upload_failures + 1))
    return 1
  fi
  if ! version="$(aws s3api put-object \
    --bucket "$BUCKET" \
    --key "$key" \
    --body "$path" \
    --region "$REGION" \
    --query VersionId \
    --output text)"; then
    echo "Failed to upload s3://$BUCKET/$key" >&2
    upload_failures=$((upload_failures + 1))
    return 1
  fi
  if [[ -z "$version" || "$version" == "None" || "$version" == "null" ]]; then
    echo "S3 did not return a version ID for s3://$BUCKET/$key" >&2
    upload_failures=$((upload_failures + 1))
    return 1
  fi

  case "$filename" in
    evidence.tar.gz) archive_version="$version" ;;
    evidence.tar.gz.sha256) checksum_version="$version" ;;
    evidence.tar.gz.sigstore.json) signature_version="$version" ;;
  esac
  echo "Uploaded s3://$BUCKET/$key (version $version)"
}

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
  --arg commit_sha "${GITHUB_SHA:-unknown}" \
  --arg run_id "${GITHUB_RUN_ID:-unknown}" \
  --arg run_attempt "${GITHUB_RUN_ATTEMPT:-unknown}" \
  --arg sign_outcome "$SIGN_OUTCOME" \
  --arg bucket "$BUCKET" \
  --arg prefix "$PREFIX" \
  --arg archive_version "$archive_version" \
  --arg checksum_version "$checksum_version" \
  --arg signature_version "$signature_version" \
  '{
    artifacts_status: $artifacts_status,
    created_at_utc: $created_at_utc,
    repository: $repository,
    commit_sha: $commit_sha,
    run_id: $run_id,
    run_attempt: $run_attempt,
    sign_outcome: $sign_outcome,
    bucket: $bucket,
    prefix: $prefix,
    objects: {
      archive: {key: ($prefix + "/evidence.tar.gz"), version_id: (if $archive_version == "" then null else $archive_version end)},
      checksum: {key: ($prefix + "/evidence.tar.gz.sha256"), version_id: (if $checksum_version == "" then null else $checksum_version end)},
      signature_bundle: {key: ($prefix + "/evidence.tar.gz.sigstore.json"), version_id: (if $signature_version == "" then null else $signature_version end)},
      version_receipt: {key: ($prefix + "/version-receipt.json"), version_id: null}
    },
    note: "The version_receipt version ID is emitted by the upload step because a receipt cannot contain its own version ID."
  }' >"$RECEIPT_PATH" || {
  echo "Could not create version receipt" >&2
  exit 1
}

receipt_key="$PREFIX/version-receipt.json"
if version="$(aws s3api put-object \
  --bucket "$BUCKET" \
  --key "$receipt_key" \
  --body "$RECEIPT_PATH" \
  --region "$REGION" \
  --query VersionId \
  --output text)"; then
  if [[ -n "$version" && "$version" != "None" && "$version" != "null" ]]; then
    receipt_version="$version"
    echo "Uploaded s3://$BUCKET/$receipt_key (version $receipt_version)"
  else
    echo "S3 did not return a version ID for s3://$BUCKET/$receipt_key" >&2
    upload_failures=$((upload_failures + 1))
  fi
else
  echo "Failed to upload s3://$BUCKET/$receipt_key" >&2
  upload_failures=$((upload_failures + 1))
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### Evidence object versions"
    echo "| Object | S3 key | Version ID |"
    echo "|---|---|---|"
    echo "| Archive | \`$PREFIX/evidence.tar.gz\` | \`${archive_version:-missing}\` |"
    echo "| Checksum | \`$PREFIX/evidence.tar.gz.sha256\` | \`${checksum_version:-missing}\` |"
    echo "| Signature bundle | \`$PREFIX/evidence.tar.gz.sigstore.json\` | \`${signature_version:-missing}\` |"
    echo "| Version receipt | \`$receipt_key\` | \`${receipt_version:-missing}\` |"
  } >>"$GITHUB_STEP_SUMMARY"
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "complete=$([[ "$upload_failures" -eq 0 ]] && echo true || echo false)"
    echo "receipt_version_id=$receipt_version"
  } >>"$GITHUB_OUTPUT"
fi

if [[ "$upload_failures" -ne 0 ]]; then
  echo "Evidence upload incomplete ($upload_failures upload/version failures)" >&2
  exit 1
fi
