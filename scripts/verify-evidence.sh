#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 <evidence-directory> [cosign-certificate-identity]" >&2
  exit 2
fi

EVIDENCE_DIR="$(cd "$1" && pwd)"
IDENTITY="${2:-${COSIGN_IDENTITY:-}}"
ISSUER="${COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"
MANIFEST="$EVIDENCE_DIR/SHA256SUMS"
BUNDLE="$EVIDENCE_DIR/SHA256SUMS.bundle.json"

[[ -f "$MANIFEST" ]] || { echo "Missing SHA256SUMS manifest" >&2; exit 1; }
[[ -f "$BUNDLE" ]] || { echo "Missing Cosign signature bundle" >&2; exit 1; }
[[ -n "$IDENTITY" ]] || { echo "Set COSIGN_IDENTITY or pass the expected certificate identity" >&2; exit 2; }
command -v cosign >/dev/null || { echo "cosign is required" >&2; exit 2; }

(
  cd "$EVIDENCE_DIR"
  shasum -a 256 -c SHA256SUMS
  cosign verify-blob \
    --bundle "$BUNDLE" \
    --certificate-identity "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER" \
    "$MANIFEST"
)
echo "PASS: evidence hashes and keyless signature are valid"
