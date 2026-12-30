#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <evidence-directory> <archive-path>" >&2
  exit 2
fi

EVIDENCE_DIR="$1"
ARCHIVE_PATH="$2"
mkdir -p "$EVIDENCE_DIR" "$(dirname "$ARCHIVE_PATH")"

if [[ ! -s "$EVIDENCE_DIR/policy-results.json" ]]; then
  printf '{"status":"missing","tool_error":true,"check_count":0,"denials":[]}\n' >"$EVIDENCE_DIR/policy-results.json"
fi
if [[ ! -s "$EVIDENCE_DIR/plan-summary.json" ]]; then
  printf '{"status":"unavailable"}\n' >"$EVIDENCE_DIR/plan-summary.json"
fi

terraform_version="unavailable"
if command -v terraform >/dev/null; then
  terraform_version="$(terraform version -json 2>/dev/null | jq -r '.terraform_version // "unavailable"' 2>/dev/null || printf 'unavailable')"
fi
conftest_version="unavailable"
if command -v conftest >/dev/null; then
  conftest_version="$(conftest --version 2>/dev/null | head -n 1 || printf 'unavailable')"
fi
cosign_version="unavailable"
if command -v cosign >/dev/null; then
  cosign_version="$(cosign version 2>/dev/null | head -n 1 || printf 'unavailable')"
fi
aws_version="unavailable"
if command -v aws >/dev/null; then
  aws_version="$(aws --version 2>&1 | head -n 1 || printf 'unavailable')"
fi

PLAN_OUTCOME="${PLAN_OUTCOME:-skipped}"
POLICY_OUTCOME="${POLICY_OUTCOME:-skipped}"
APPLY_OUTCOME="${APPLY_OUTCOME:-skipped}"
API_VERIFY_OUTCOME="${API_VERIFY_OUTCOME:-skipped}"
CAPTURE_OUTCOME="${CAPTURE_OUTCOME:-skipped}"
POLICY_GATE_PASSED="${POLICY_GATE_PASSED:-false}"
CREATED_AT_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
EVIDENCE_REPOSITORY="${EVIDENCE_REPOSITORY:-${GITHUB_REPOSITORY:-unknown}}"
EVIDENCE_COMMIT_SHA="${EVIDENCE_COMMIT_SHA:-${GITHUB_SHA:-unknown}}"
EVIDENCE_EVENT_NAME="${EVIDENCE_EVENT_NAME:-${GITHUB_EVENT_NAME:-unknown}}"
EVIDENCE_REF="${EVIDENCE_REF:-${GITHUB_REF:-unknown}}"
EVIDENCE_RUN_ID="${EVIDENCE_RUN_ID:-${GITHUB_RUN_ID:-unknown}}"
EVIDENCE_RUN_ATTEMPT="${EVIDENCE_RUN_ATTEMPT:-${GITHUB_RUN_ATTEMPT:-unknown}}"
COLLECTOR_RUN_ID="${COLLECTOR_RUN_ID:-${GITHUB_RUN_ID:-unknown}}"
COLLECTOR_RUN_ATTEMPT="${COLLECTOR_RUN_ATTEMPT:-${GITHUB_RUN_ATTEMPT:-unknown}}"
source_run_json="null"
if [[ -s "$EVIDENCE_DIR/pr-run.json" ]]; then
  source_run_json="$(jq -c '.' "$EVIDENCE_DIR/pr-run.json")"
fi

jq -n \
  --arg repository "$EVIDENCE_REPOSITORY" \
  --arg commit_sha "$EVIDENCE_COMMIT_SHA" \
  --arg event_name "$EVIDENCE_EVENT_NAME" \
  --arg ref "$EVIDENCE_REF" \
  --arg created_at_utc "$CREATED_AT_UTC" \
  --arg run_id "$EVIDENCE_RUN_ID" \
  --arg run_attempt "$EVIDENCE_RUN_ATTEMPT" \
  --arg collector_run_id "$COLLECTOR_RUN_ID" \
  --arg collector_run_attempt "$COLLECTOR_RUN_ATTEMPT" \
  --arg terraform "$terraform_version" \
  --arg conftest "$conftest_version" \
  --arg cosign "$cosign_version" \
  --arg aws_cli "$aws_version" \
  --arg jq "$(jq --version)" \
  --arg plan_outcome "$PLAN_OUTCOME" \
  --arg policy_outcome "$POLICY_OUTCOME" \
  --arg apply_outcome "$APPLY_OUTCOME" \
  --arg api_verify_outcome "$API_VERIFY_OUTCOME" \
  --arg capture_outcome "$CAPTURE_OUTCOME" \
  --arg gate_passed "$POLICY_GATE_PASSED" \
  --argjson source_run "$source_run_json" \
  --slurpfile plan "$EVIDENCE_DIR/plan-summary.json" \
  --slurpfile policy "$EVIDENCE_DIR/policy-results.json" \
  '{
    schema_version: 1,
    repository: $repository,
    commit_sha: $commit_sha,
    event_name: $event_name,
    ref: $ref,
    created_at_utc: $created_at_utc,
    run_id: $run_id,
    run_attempt: $run_attempt,
    collector_run: {
      run_id: $collector_run_id,
      run_attempt: $collector_run_attempt
    },
    tools: {
      terraform: $terraform,
      conftest: $conftest,
      cosign: $cosign,
      aws_cli: $aws_cli,
      jq: $jq
    },
    outcomes: {
      plan: $plan_outcome,
      policy_check: $policy_outcome,
      policy_gate_passed: ($gate_passed == "true"),
      apply: {
        status: $apply_outcome,
        skipped: ($apply_outcome == "skipped"),
        skip_reason: (if $apply_outcome == "skipped" then "policy gate or an upstream stage did not pass" else null end)
      },
      api_verification: $api_verify_outcome,
      configuration_capture: $capture_outcome
    },
    plan_summary: $plan[0],
    policy_results: $policy[0],
    source_run: $source_run
  }' >"$EVIDENCE_DIR/manifest.json"

files=(
  manifest.json
  policy-results.json
  plan-summary.json
)
if [[ -s "$EVIDENCE_DIR/pr-run.json" ]]; then
  files+=(pr-run.json)
fi
for file in \
  uploads-encryption.json \
  uploads-versioning.json \
  uploads-policy.json \
  intake-table-encryption.json \
  phi-kms-key.json \
  phi-kms-rotation.json \
  lambda-network.json \
  evidence-retention.json \
  cloudtrail-configuration.json \
  cloudtrail-delivery-status.json \
  capture-metadata.json \
  SHA256SUMS; do
  if [[ -f "$EVIDENCE_DIR/configuration/$file" ]]; then
    files+=("configuration/$file")
  fi
done

tar -czf "$ARCHIVE_PATH" -C "$EVIDENCE_DIR" "${files[@]}"
(cd "$(dirname "$ARCHIVE_PATH")" && sha256sum "$(basename "$ARCHIVE_PATH")" >"$(basename "$ARCHIVE_PATH").sha256")
cosign sign-blob --yes --bundle "$ARCHIVE_PATH.sigstore.json" "$ARCHIVE_PATH"
cosign verify-blob \
  --bundle "$ARCHIVE_PATH.sigstore.json" \
  --certificate-identity "${COSIGN_IDENTITY:?COSIGN_IDENTITY is required}" \
  --certificate-oidc-issuer "${COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}" \
  "$ARCHIVE_PATH"
