#!/usr/bin/env bash
# Package capstone evidence for signing and vault upload.
# Usage: capture-evidence.sh RUN_ID RUN_ATTEMPT POLICY_OUTCOME APPLY_OUTCOME

set -euo pipefail
umask 077

if [[ $# -ne 4 ]]; then
  echo "Usage: $0 RUN_ID RUN_ATTEMPT POLICY_OUTCOME APPLY_OUTCOME" >&2
  exit 2
fi

RUN_ID="$1"
RUN_ATTEMPT="$2"
POLICY_OUTCOME="$3"
APPLY_OUTCOME="$4"

[[ "$RUN_ID" =~ ^[0-9]+$ && "$RUN_ATTEMPT" =~ ^[0-9]+$ ]] || exit 2

SHA=$(git rev-parse HEAD)
CAPTURED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

PLAN="terraform/plan.json"
REPORT="evidence/capstone/conftest-results.json"
OUT="evidence/capstone/run-${RUN_ID}-${RUN_ATTEMPT}"
BUNDLE="evidence-${RUN_ID}-${RUN_ATTEMPT}-${SHA}.tar.gz"

# Reject missing or invalid evidence.
jq -e 'type == "object" and has("planned_values")' "$PLAN" > /dev/null
jq -e 'type == "array" and length == 5' "$REPORT" > /dev/null

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$OUT"

cp "$PLAN" "$WORK/plan.json"
cp "$REPORT" "$WORK/conftest-results.json"

terraform version > "$WORK/version.txt"

# Record execution context.
jq -n \
  --arg run_id "$RUN_ID" \
  --arg run_attempt "$RUN_ATTEMPT" \
  --arg commit "$SHA" \
  --arg captured_at "$CAPTURED_AT" \
  --arg event "${GITHUB_EVENT_NAME:-local}" \
  --arg policy_outcome "$POLICY_OUTCOME" \
  --arg apply_outcome "$APPLY_OUTCOME" \
  '{
    run_id: $run_id,
    run_attempt: $run_attempt,
    commit: $commit,
    captured_at_utc: $captured_at,
    event: $event,
    policy_outcome: $policy_outcome,
    apply_outcome: $apply_outcome
  }' > "$WORK/metadata.json"

# Package evidence.
tar -czf "$OUT/$BUNDLE" -C "$WORK" .

# Generate archive hash on Linux or macOS.
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$OUT/$BUNDLE" | awk '{print $1}' > "$OUT/$BUNDLE.sha256"
else
  shasum -a 256 "$OUT/$BUNDLE" | awk '{print $1}' > "$OUT/$BUNDLE.sha256"
fi

echo "Evidence bundle: $OUT/$BUNDLE"