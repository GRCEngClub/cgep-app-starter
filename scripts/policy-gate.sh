#!/usr/bin/env bash
# scripts/policy-gate.sh
# Adapted from CGE-P Lab 3.4
# Usage: policy-gate.sh --workspace <path> [--policy <dir>]
# Requires a saved tfplan inside the workspace.

set -euo pipefail

POLICY_DIR="policies"
WORKSPACE=""
EVIDENCE_DIR="evidence/capstone"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workspace) WORKSPACE="$2"; shift 2 ;;
    --policy)    POLICY_DIR="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

[[ -z "$WORKSPACE" ]] && {
  echo "Usage: $0 --workspace <path>" >&2
  exit 2
}

mkdir -p "$EVIDENCE_DIR"
REPORT="$EVIDENCE_DIR/conftest-results.json"
rm -f "$REPORT" "$REPORT.tmp"

terraform -chdir="$WORKSPACE" show -json tfplan > "$WORKSPACE/plan.json"

EXIT=0

conftest test \
  --policy "$POLICY_DIR" \
  --namespace compliance.s3_encryption \
  --namespace compliance.dynamodb_encryption \
  --namespace compliance.s3_tls \
  --namespace compliance.lambda_vpc \
  --namespace compliance.lambda_iam \
  --output=json \
  "$WORKSPACE/plan.json" > "$REPORT.tmp" || EXIT=$?

# Verify that all five namespaces produced evaluation results.
if ! jq -e '
  type == "array" and
  (map(.namespace) | sort) == [
    "compliance.dynamodb_encryption",
    "compliance.lambda_iam",
    "compliance.lambda_vpc",
    "compliance.s3_encryption",
    "compliance.s3_tls"
  ] and
  all(.[];
    ((.successes // 0) + ((.failures // []) | length)) > 0
  )
' "$REPORT.tmp" > /dev/null; then
  echo "policy-gate: ERROR — incomplete or invalid results" >&2
  rm -f "$REPORT.tmp"
  exit 2
fi

mv "$REPORT.tmp" "$REPORT"

if [[ $EXIT -eq 0 ]]; then
  echo "policy-gate: PASS"
else
  echo "policy-gate: FAIL"
  echo "See $REPORT"
fi

exit "$EXIT"
