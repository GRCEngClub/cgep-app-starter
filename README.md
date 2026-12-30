# CGE-P Capstone — Acme Health Intake

This derivative preserves the starter patient-intake workload and adds a HIPAA Security Rule-mapped Terraform baseline, six tested Rego policies, a GitHub Actions evidence pipeline, and an OSCAL component. See [WRITEUP.md](WRITEUP.md) for design choices, control coverage, trade-offs, and remaining gaps.

## Grader verification

1. **Terraform:** Run `terraform -chdir=terraform fmt -check -recursive`. The successful trusted-main workflow's Plan step also runs `init`, `validate`, and a full plan with GitHub OIDC credentials.
2. **Policies:** Run `make policy-test` and `opa test ./policies`. The suite covers GAP-01 through GAP-05 and GAP-07; each policy declares severity/remediation metadata and cites its HIPAA control in deny messages. PR checks evaluate GAP-04 against the offline plan and test the others with fixtures; trusted-main checks the full saved plan.
3. **OSCAL:** The component references the project-maintained HIPAA crosswalk at `oscal/catalogs/hipaa-security-rule.json`; it is not an official HIPAA catalog. With Trestle 3.11.0, validate it in a temporary workspace:

   ```bash
   tmp="$(mktemp -d)"
   trap 'rm -rf "$tmp"' EXIT
   trestle init --local --trestle-root "$tmp"
   mkdir -p "$tmp/component-definitions/acme-health-intake"
   cp oscal/components/acme-health-intake.json \
     "$tmp/component-definitions/acme-health-intake/component-definition.json"
   trestle validate \
     --file component-definitions/acme-health-intake/component-definition.json \
     --trestle-root "$tmp"
   ```

4. **Workflow and PRs:** Review the [Actions history](https://github.com/TNew18/cgep-app-starter/actions/workflows/grc-gate.yml), [green PR #1](https://github.com/TNew18/cgep-app-starter/pull/1), and [GAP-04-blocked PR #2](https://github.com/TNew18/cgep-app-starter/pull/2). A successful trusted-main run must pass Plan, Policy, Apply, API verification, Sign, and Upload.
5. **Vault evidence:** Use the successful run’s summary and version receipt for the bucket, prefix, and exact object version IDs. Set `VAULT`, `PREFIX`, and the four version variables from those records, then download each exact version:

   ```bash
   aws s3api get-object --bucket "$VAULT" --key "$PREFIX/evidence.tar.gz" \
     --version-id "$ARCHIVE_VERSION" evidence.tar.gz
   aws s3api get-object --bucket "$VAULT" --key "$PREFIX/evidence.tar.gz.sha256" \
     --version-id "$CHECKSUM_VERSION" evidence.tar.gz.sha256
   aws s3api get-object --bucket "$VAULT" --key "$PREFIX/evidence.tar.gz.sigstore.json" \
     --version-id "$SIGNATURE_VERSION" evidence.tar.gz.sigstore.json
   aws s3api get-object --bucket "$VAULT" --key "$PREFIX/version-receipt.json" \
     --version-id "$RECEIPT_VERSION" version-receipt.json
   ```

   Then verify the checksum and signature:

   ```bash
   shasum -a 256 -c evidence.tar.gz.sha256
   cosign verify-blob \
     --bundle evidence.tar.gz.sigstore.json \
     --certificate-identity \
       "https://github.com/TNew18/cgep-app-starter/.github/workflows/grc-gate.yml@refs/heads/main" \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
     evidence.tar.gz
   ```

   Check retention on each exact object version; expect `GOVERNANCE` and a future retain-until date. New uploads receive the bucket’s 60-day default:

   ```bash
   aws s3api get-object-retention --bucket "$VAULT" \
     --key "$PREFIX/evidence.tar.gz" --version-id "$ARCHIVE_VERSION"
   ```

   Repeat for the checksum, signature bundle, and receipt versions. The vault is private and requires authorized AWS access. The OSCAL component links each implementation statement to exact, version-pinned archive, checksum, and signature-bundle URLs from run #53. That run predates the current policy-metadata and OSCAL traceability edits, so it is evidence of the deployed configuration and tests captured then, not the current source revision. Trestle validates OSCAL structure but does not retrieve or verify those linked objects; use the commands above. For grading, review the newest successful trusted-main run after these changes are merged.

Never upload Terraform state, raw plans, credentials, request bodies, or patient data.
