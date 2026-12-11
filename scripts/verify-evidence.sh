#!/usr/bin/env bash
# Adapted from CGE-P Lab 4.4.
# Usage: verify-evidence.sh RUN_ID RUN_ATTEMPT VAULT

set -euo pipefail
umask 077
export AWS_PAGER=""

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

[[ $# -eq 3 ]] || fail "Usage: $0 RUN_ID RUN_ATTEMPT VAULT"

RUN_ID="$1"
RUN_ATTEMPT="$2"
VAULT="$3"

[[ "$RUN_ID" =~ ^[0-9]+$ && "$RUN_ATTEMPT" =~ ^[0-9]+$ ]] \
  || fail "Invalid run identifier"

PREFIX="runs/$RUN_ID/$RUN_ATTEMPT"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

# Retrieve the receipt.
aws s3api get-object \
  --bucket "$VAULT" \
  --key "$PREFIX/receipt.json" \
  receipt.json > /dev/null

# Resolve the evidence object and its versions.
COMMIT=$(jq -er '.commit' receipt.json)
KEY=$(jq -er '.bundle_key' receipt.json)
VERSION=$(jq -er '.version_id' receipt.json)
HASH_VERSION=$(jq -er '.sha256_version_id' receipt.json)
SIG_VERSION=$(jq -er '.signature_version_id' receipt.json)

[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || fail "Invalid commit"

BUNDLE="evidence-${RUN_ID}-${RUN_ATTEMPT}-${COMMIT}.tar.gz"

[[ "$KEY" == "$PREFIX/$BUNDLE" ]] || fail "Unexpected bundle key"

download() {
  [[ -n "$2" && "$2" != "null" ]] || fail "Missing version ID"

  aws s3api get-object \
    --bucket "$VAULT" \
    --key "$1" \
    --version-id "$2" \
    "$3" > /dev/null
}

download "$KEY" "$VERSION" "$BUNDLE"
download "$KEY.sha256" "$HASH_VERSION" "$BUNDLE.sha256"
download "$KEY.sig.bundle" "$SIG_VERSION" "$BUNDLE.sig.bundle"

# 1. Integrity.
EXPECTED=$(cat "$BUNDLE.sha256")

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL=$(sha256sum "$BUNDLE" | awk '{print $1}')
else
  ACTUAL=$(shasum -a 256 "$BUNDLE" | awk '{print $1}')
fi

[[ "$EXPECTED" == "$ACTUAL" ]] || fail "SHA-256 mismatch"
[[ "$ACTUAL" == "$(jq -er '.sha256' receipt.json)" ]] \
  || fail "Receipt hash mismatch"

echo "PASS: integrity"

# 2. Authenticity and timeliness.
cosign verify-blob \
  --bundle "$BUNDLE.sig.bundle" \
  --certificate-identity-regexp \
  '^https://github\.com/sirchiles/cgep-capstone/\.github/workflows/grc-gate\.yml@refs/(heads/main|pull/[0-9]+/merge)$' \
  --certificate-oidc-issuer \
  'https://token.actions.githubusercontent.com' \
  "$BUNDLE"

# Confirm signed metadata matches the requested run.
tar -xOzf "$BUNDLE" ./metadata.json | jq -e \
  --arg run "$RUN_ID" \
  --arg attempt "$RUN_ATTEMPT" \
  --arg commit "$COMMIT" \
  '.run_id == $run and
   .run_attempt == $attempt and
   .commit == $commit' > /dev/null \
  || fail "Signed metadata mismatch"

echo "PASS: authenticity and timeliness"

# 3. Preservation.
RETENTION=$(aws s3api get-object-retention \
  --bucket "$VAULT" \
  --key "$KEY" \
  --version-id "$VERSION" \
  --output json)

echo "$RETENTION" | jq -e '
  .Retention.Mode == "GOVERNANCE" and
  (
    .Retention.RetainUntilDate
    | sub("\\+00:00$"; "Z")
    | sub("\\.[0-9]+Z$"; "Z")
    | fromdateiso8601
  ) > now
' > /dev/null || fail "Invalid or expired retention"

echo "PASS: preservation"
echo "CHAIN INTACT for run $RUN_ID, attempt $RUN_ATTEMPT"