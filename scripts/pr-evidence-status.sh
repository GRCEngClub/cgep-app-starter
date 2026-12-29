#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <pending|success|failure> <description>" >&2
  exit 2
fi

state="$1"
description="$2"
if [[ "$state" != "pending" && "$state" != "success" && "$state" != "failure" ]]; then
  echo "Invalid commit status state: $state" >&2
  exit 2
fi
if [[ ! "${PR_HEAD_SHA:-}" =~ ^[[:xdigit:]]{40}$ ]]; then
  echo "PR_HEAD_SHA must be a 40-character commit SHA" >&2
  exit 2
fi
if [[ -z "${GH_TOKEN:-}" || -z "${GITHUB_API_URL:-}" ||
  -z "${GITHUB_REPOSITORY:-}" || -z "${GITHUB_SERVER_URL:-}" ||
  -z "${GITHUB_RUN_ID:-}" ]]; then
  echo "GitHub token, repository, API URL, server URL, and run ID are required" >&2
  exit 2
fi
if ! command -v curl >/dev/null || ! command -v jq >/dev/null; then
  echo "curl and jq are required to publish the PR evidence status" >&2
  exit 2
fi

payload="$(jq -n \
  --arg state "$state" \
  --arg description "$description" \
  --arg context "pr-evidence-collector" \
  --arg target_url "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID" \
  '{state: $state, description: $description, context: $context, target_url: $target_url}')"

curl --fail --silent --show-error --output /dev/null \
  --request POST \
  --header "Authorization: Bearer $GH_TOKEN" \
  --header "Accept: application/vnd.github+json" \
  --header "X-GitHub-Api-Version: 2022-11-28" \
  --data "$payload" \
  "$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/statuses/$PR_HEAD_SHA"
