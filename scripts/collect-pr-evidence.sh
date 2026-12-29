#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <downloaded-artifact-directory> <evidence-directory>" >&2
  exit 2
fi

ARTIFACT_DIR="$1"
EVIDENCE_DIR="$2"
mkdir -p "$EVIDENCE_DIR"

artifact_valid=true
if [[ ! -d "$ARTIFACT_DIR" ]]; then
  artifact_valid=false
fi

for filename in plan-summary.json policy-results.json pr-run.json; do
  path="$ARTIFACT_DIR/$filename"
  if [[ ! -f "$path" || -L "$path" ]]; then
    artifact_valid=false
  fi
done

if [[ "$artifact_valid" == true ]] &&
  jq -e '
    type == "object" and
    all([.resource_change_count, .create_count, .update_count, .delete_count, .replacement_count][];
      type == "number" and . >= 0 and . <= 1000000)
  ' "$ARTIFACT_DIR/plan-summary.json" >/dev/null 2>&1 &&
  jq -e '
    type == "object" and
    .validation_mode == "offline_pr" and
    (.status == "passed" or .status == "failed") and
    all([.policy_gate_exit_code, .plan_test_exit_code, .control_count, .check_count, .passed_count, .denied_count][];
      type == "number" and . >= 0 and . <= 1000000) and
    (.controls | type == "array" and length <= 6) and
    (.denials | type == "array" and length <= 100) and
    all(.denials[]; (.package | type == "string" and length <= 100) and
      (.message | type == "string" and length <= 1000))
  ' "$ARTIFACT_DIR/policy-results.json" >/dev/null 2>&1 &&
  jq -e \
    --arg repository "${SOURCE_REPOSITORY:?}" \
    --arg run_id "${SOURCE_RUN_ID:?}" \
    --arg run_attempt "${SOURCE_RUN_ATTEMPT:?}" \
    --arg head_sha "${SOURCE_HEAD_SHA:?}" \
    --arg merge_sha "${SOURCE_MERGE_SHA:?}" \
    --arg pr_number "${SOURCE_PR_NUMBER:?}" '
      type == "object" and
      .repository == $repository and
      .run_id == $run_id and
      .run_attempt == $run_attempt and
      .head_sha == $head_sha and
      .merge_sha == $merge_sha and
      .pull_request_number == $pr_number and
      .event_name == "pull_request" and
      .outcomes.apply == "skipped" and
      (.outcomes.plan == "success" or .outcomes.plan == "failure" or
        .outcomes.plan == "cancelled" or .outcomes.plan == "skipped") and
      (.outcomes.policy_check == "success" or .outcomes.policy_check == "failure" or
        .outcomes.policy_check == "cancelled" or .outcomes.policy_check == "skipped") and
      (.outcomes.policy_gate_passed | type == "boolean") and
      (.tools | type == "object") and
      all([.tools.terraform, .tools.conftest, .tools.jq, .tools.cosign, .tools.aws_cli][];
        type == "string" and length <= 200)
    ' "$ARTIFACT_DIR/pr-run.json" >/dev/null 2>&1; then
  jq '{
    resource_change_count,
    create_count,
    update_count,
    delete_count,
    replacement_count
  }' "$ARTIFACT_DIR/plan-summary.json" >"$EVIDENCE_DIR/plan-summary.json"
  jq '{
    validation_mode,
    status,
    policy_gate_exit_code,
    plan_test_exit_code,
    control_count,
    check_count,
    passed_count,
    denied_count,
    controls: [.controls[] | {
      package,
      check_count,
      passed_count,
      denials: [(.denials // [])[] | .[0:300]]
    }],
    denials: [.denials[] | {
      package: .package[0:100],
      message: .message[0:300]
    }]
  }' "$ARTIFACT_DIR/policy-results.json" >"$EVIDENCE_DIR/policy-results.json"
  jq \
    --arg conclusion "${SOURCE_RUN_CONCLUSION:-unknown}" \
    --arg artifact_status "validated" '
      {
        repository,
        head_sha,
        merge_sha,
        head_ref,
        event_name,
        ref,
        run_id,
        run_attempt,
        pull_request_number,
        outcomes,
        tools,
        source_run_conclusion: $conclusion,
        artifact_status: $artifact_status
      }
    ' "$ARTIFACT_DIR/pr-run.json" >"$EVIDENCE_DIR/pr-run.json"
else
  artifact_valid=false
  printf '{"status":"unavailable"}\n' >"$EVIDENCE_DIR/plan-summary.json"
  printf '{"validation_mode":"offline_pr","status":"failed","tool_error":true,"check_count":0,"denied_count":0,"denials":[],"controls":[]}\n' \
    >"$EVIDENCE_DIR/policy-results.json"
  jq -n \
    --arg repository "${SOURCE_REPOSITORY:-unknown}" \
    --arg head_sha "${SOURCE_HEAD_SHA:-unknown}" \
    --arg merge_sha "${SOURCE_MERGE_SHA:-unknown}" \
    --arg run_id "${SOURCE_RUN_ID:-unknown}" \
    --arg run_attempt "${SOURCE_RUN_ATTEMPT:-unknown}" \
    --arg pr_number "${SOURCE_PR_NUMBER:-unknown}" \
    --arg conclusion "${SOURCE_RUN_CONCLUSION:-unknown}" \
    '{
      repository: $repository,
      head_sha: $head_sha,
      merge_sha: $merge_sha,
      event_name: "pull_request",
      run_id: $run_id,
      run_attempt: $run_attempt,
      pull_request_number: $pr_number,
      outcomes: {
        plan: "unavailable",
        policy_check: "unavailable",
        policy_gate_passed: false,
        apply: "skipped"
      },
      tools: {
        terraform: "unavailable",
        conftest: "unavailable",
        jq: (env.JQ_VERSION // "unavailable"),
        cosign: "not used in untrusted PR job",
        aws_cli: "not used in untrusted PR job"
      },
      source_run_conclusion: $conclusion,
      artifact_status: "missing_or_invalid"
    }' >"$EVIDENCE_DIR/pr-run.json"
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "artifact_valid=$artifact_valid" >>"$GITHUB_OUTPUT"
fi
