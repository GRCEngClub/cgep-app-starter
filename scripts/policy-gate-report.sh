#!/usr/bin/env bash
set -uo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <terraform-plan.json> <evidence-directory>" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PLAN_JSON="$1"
EVIDENCE_DIR="$2"
REPORT="$EVIDENCE_DIR/policy-results.json"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if ! mkdir -p "$EVIDENCE_DIR"; then
  echo "Cannot create evidence directory: $EVIDENCE_DIR" >&2
  exit 2
fi
if ! command -v jq >/dev/null; then
  echo "jq is required to create policy results" >&2
  exit 2
fi

mode="${POLICY_GATE_MODE:-full}"
required_controls=6
required_checks=7
case "$mode" in
  full)
    expected_controls=6
    expected_checks=7
    expected_namespaces='["cgep.gap01","cgep.gap02","cgep.gap03","cgep.gap04","cgep.gap05","cgep.gap07"]'
    ;;
  offline_pr)
    expected_controls=1
    expected_checks=1
    expected_namespaces='["cgep.gap04"]'
    ;;
  *)
    echo "Unsupported POLICY_GATE_MODE: $mode" >&2
    exit 2
    ;;
esac
found_controls="$(find "$ROOT_DIR/policies" -maxdepth 1 -type f -name 'gap-*.rego' | wc -l | tr -d '[:space:]')"
found_checks="$(awk '/^[[:space:]]*deny contains/ { count++ } END { print count + 0 }' "$ROOT_DIR"/policies/gap-*.rego)"
gate_exit=2
plan_exit=2
results_valid=false

if [[ "$found_controls" == "$required_controls" &&
  "$found_checks" == "$required_checks" &&
  -s "$PLAN_JSON" ]] &&
  command -v conftest >/dev/null &&
  [[ -f "$ROOT_DIR/scripts/policy-gate.sh" ]]; then
  if [[ "$mode" == "offline_pr" ]]; then
    gate_command=(bash "$ROOT_DIR/scripts/policy-gate.sh")
    policy_path="$ROOT_DIR/policies/gap-04-s3-versioning.rego"
  else
    gate_command=(bash "$ROOT_DIR/scripts/policy-gate.sh" "$PLAN_JSON")
    policy_path="$ROOT_DIR/policies"
  fi
  if "${gate_command[@]}" >"$TMP_DIR/policy-gate.log" 2>&1; then
    gate_exit=0
  else
    gate_exit=$?
  fi

  if conftest test --all-namespaces --output json --policy "$policy_path" "$PLAN_JSON" \
    >"$TMP_DIR/conftest-results.json" 2>"$TMP_DIR/conftest-error.log"; then
    plan_exit=0
  else
    plan_exit=$?
  fi

  if jq -e \
    --argjson expected_controls "$expected_controls" \
    --argjson expected_checks "$expected_checks" \
    --argjson expected_namespaces "$expected_namespaces" '
      if type != "array" or length != $expected_controls then
        false
      else
        (map(.namespace) | unique | length == $expected_controls) and
        (map(.namespace) | sort) == ($expected_namespaces | sort) and
        all(.[]; (.namespace | type == "string") and
          (.successes | type == "number") and
          ((.failures // []) | type == "array") and
          ((.exceptions // []) | type == "array")) and
        ([.[] | .successes + ((.failures // []) | length)] | add // 0) == $expected_checks and
        ([.[] | ((.exceptions // []) | length)] | add // 0) == 0
      end
    ' "$TMP_DIR/conftest-results.json" >/dev/null 2>&1; then
    results_valid=true
  fi
fi

if [[ "$results_valid" == true ]]; then
  jq '[
    .[] | {
      package: .namespace,
      check_count: (.successes + ((.failures // []) | length)),
      passed_count: .successes,
      denials: [(.failures // [])[] | (.msg // "Policy denied without a message")]
    }
  ]' "$TMP_DIR/conftest-results.json" >"$TMP_DIR/controls.json"
  check_count="$(jq '[.[].check_count] | add // 0' "$TMP_DIR/controls.json")"
  passed_count="$(jq '[.[].passed_count] | add // 0' "$TMP_DIR/controls.json")"
  denied_count="$(jq '[.[].denials | length] | add // 0' "$TMP_DIR/controls.json")"
  status="failed"
  if [[ "$gate_exit" -eq 0 && "$plan_exit" -eq 0 ]]; then
    status="passed"
  fi
  jq -n \
    --arg validation_mode "$mode" \
    --arg status "$status" \
    --argjson gate_exit_code "$gate_exit" \
    --argjson plan_test_exit_code "$plan_exit" \
    --argjson control_count "$expected_controls" \
    --argjson check_count "$check_count" \
    --argjson passed_count "$passed_count" \
    --argjson denied_count "$denied_count" \
    --slurpfile controls "$TMP_DIR/controls.json" \
    '{
      validation_mode: $validation_mode,
      status: $status,
      policy_gate_exit_code: $gate_exit_code,
      plan_test_exit_code: $plan_test_exit_code,
      control_count: $control_count,
      check_count: $check_count,
      passed_count: $passed_count,
      denied_count: $denied_count,
      controls: $controls[0],
      denials: [$controls[0][] | . as $control | .denials[]? | {package: $control.package, message: .}]
    }' >"$REPORT"
else
  jq -n \
    --arg validation_mode "$mode" \
    --argjson gate_exit_code "$gate_exit" \
    --argjson plan_test_exit_code "$plan_exit" \
    --argjson control_count "$expected_controls" \
    --argjson check_count "$expected_checks" \
    '{
      validation_mode: $validation_mode,
      status: "failed",
      policy_gate_exit_code: $gate_exit_code,
      plan_test_exit_code: $plan_test_exit_code,
      control_count: $control_count,
      check_count: 0,
      passed_count: 0,
      denied_count: 0,
      tool_error: true,
      controls: [],
      denials: []
    }' >"$REPORT"
  echo "Policy results missing or incomplete; wrote a fail-closed report to $REPORT" >&2
  exit 1
fi

if [[ "$status" == "passed" ]]; then
  echo "Policy gate passed: $check_count checks across $expected_controls controls"
  exit 0
fi

echo "Policy gate failed: $check_count checks, $denied_count denials; see sanitized results in $REPORT" >&2
exit 1
