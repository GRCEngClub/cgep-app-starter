<p align="center">
  <img src="./assets/acme-health.png" alt="Acme Health" width="400">
</p>

# HIPAA risk-reduction plan and results

HIPAA is the primary framework for this patient-intake workload because it stores and transmits protected health information (PHI). The controls below are engineering safeguards mapped to selected HIPAA Security Rule provisions; a customer-managed key, object versioning, and private networking are not, by themselves, evidence of HIPAA compliance. This work does not establish that Acme Health is compliant: the full administrative, physical, and technical safeguard program, risk analysis, policies, workforce controls, business associate arrangements, and operating evidence are outside this repository.

## Scope and prioritization

I prioritized risks that could expose PHI, permit unauthorized access, or make recovery from accidental overwrite harder: customer-controlled encryption (GAP-01/02), transport protection (GAP-03), recoverability (GAP-04), workload network isolation (GAP-05), and least privilege (GAP-07). GAP-06 and GAP-08 are tracked separately rather than represented as solved. The selected controls are an initial risk-reduction baseline, not a compliance determination.

The Terraform changes and Rego policies below are present in source. The six policies passed synthetic positive and negative tests and also passed against the previously reviewed Terraform plan. That plan changed the existing intake resources in place, added the safeguards, and showed **0 destroys**; it did not include the later smoke-test correction described below. On 2026-12-29, `make test AWS_PROFILE=cgep-labs` returned HTTP 500 on the first DynamoDB-only request. Lambda logs identified missing `kms:Decrypt` permission for the table CMK. A narrowly scoped permission and matching key-policy statement are now in source, but a fresh plan could not be created because the remote Terraform state reports an existing `OperationTypeApply` lock. The correction is **not applied**, and neither write path is claimed as currently smoke-tested. Resume only after confirming the lock owner is no longer applying, reviewing a fresh plan, and then rerunning both smoke cases.

## Gap-by-gap implementation and proof plan

| Gap / HIPAA mapping | Change in this repository | Test | Evidence to collect / status |
|---|---|---|---|
| **01 — S3 customer-managed encryption** · Core · § 164.312(a)(2)(iv) | `terraform/kms.tf` defines a customer-managed KMS key with rotation. `terraform/hardening.tf` configures uploads default encryption to SSE-KMS with that key and S3 Bucket Keys. | `policies/gap-01-s3-kms.rego` requires SSE-KMS and the configured key; `make policy-test` proves SSE-S3 is rejected. After apply, upload a disposable object and inspect its encryption metadata. | Collect the bucket encryption configuration and `head-object` output showing the expected KMS key ID. **Configured; live evidence pending.** |
| **02 — DynamoDB customer-managed encryption** · Core · § 164.312(a)(2)(iv) | `aws_dynamodb_table.intake` references the customer-managed key. | `policies/gap-02-dynamodb-kms.rego` requires table encryption and the same key; synthetic test proves disabled encryption is rejected. | Collect `describe-table` output showing SSE enabled and the expected KMS key ARN. **Configured; live evidence pending.** |
| **03 — TLS-only S3 access** · Core · § 164.312(e)(1) | `terraform/hardening.tf` adds an explicit bucket-policy Deny for `aws:SecureTransport = false` on both the bucket and all objects. | `policies/gap-03-s3-tls.rego` parses the policy and requires both actual bucket ARNs; synthetic test proves a missing TLS deny is rejected. After apply, a controlled HTTP (not HTTPS) object request must be denied, while the normal HTTPS application write succeeds. | Save the parsed bucket policy and sanitized denied-request result. **Configured; live evidence pending.** |
| **04 — Recoverable uploads** · Core · § 164.308(a)(7) | `terraform/hardening.tf` enables uploads bucket versioning. | `policies/gap-04-s3-versioning.rego` requires status `Enabled`; synthetic test proves `Suspended` is rejected. After apply, write two versions to one disposable test key, list versions, and restore/read the prior version. | Save the versioning status, version IDs, and a restore-test record. **Versioning configured; recovery procedure not yet exercised.** |
| **05 — Lambda private networking** · Build · § 164.312(e)(1) | `aws_lambda_function.intake` is attached to both existing private subnets and a no-ingress security group. `terraform/hardening.tf` adds a private route table, S3 and DynamoDB gateway endpoints, endpoint routes, and HTTPS-only prefix-list egress rules. The Lambda VPC execution policy is attached. | `policies/gap-05-lambda-private-network.rego` (the sixth policy, added after the initial five passed) checks the Lambda subnets, VPC relationship, gateway endpoints, route-table associations, and closed security group. After apply, verify the Lambda VPC/subnet IDs and endpoint routes; submit one request without an attachment and one with an attachment to exercise both DynamoDB and S3 writes. | Save sanitized Lambda VPC configuration, route-table and endpoint descriptions, and both successful smoke-test responses. **Configured; live connectivity and writes pending.** |
| **06 — Concurrency, failure handling, tracing** · Deferred · no direct HIPAA ID in the starter mapping | No change is claimed here. Reserved concurrency, asynchronous failure handling, and tracing remain separate work. | Future tests should verify concurrency limits, emitted traces, and asynchronous failure routing. A Lambda async DLQ does **not** capture synchronous API Gateway request failures. | Record the selected concurrency limit, tracing evidence, and separate API Gateway synchronous-error monitoring design if implemented. **Residual risk / deferred.** |
| **07 — Least-privilege Lambda data access** · Core · § 164.312(a)(1) | `aws_iam_role_policy.lambda_inline` contains only DynamoDB `PutItem` and S3 `PutObject` under `uploads/*`. A separate `aws_iam_role_policy.lambda_kms` grants only `kms:Decrypt` on the PHI key through DynamoDB, scoped to the table encryption context; the CMK policy mirrors that restriction. The S3 key policy separately permits `GenerateDataKey` through S3 for the uploads bucket context. | `policies/gap-07-least-privilege.rego` checks the exact data actions/resource ARNs and the scoped KMS decrypt permission. Synthetic regressions reject wildcard DynamoDB and KMS actions. After apply, inspect the role/key policies and exercise both writes. | First live test exposed missing DynamoDB KMS decrypt authorization. **Source fix configured; apply and both live write checks pending state-lock resolution.** |
| **08 — API audit logging and throttling** · Partial · § 164.312(b) | No logging or throttling change is claimed. The HTTP API remains without access logging or configured route/stage throttling. Native AWS WAF association is not available for this API type; a CloudFront/WAF front end would be a separate architecture change. | If implemented, test sanitized access-log delivery and throttling behavior. Review whether logs capture PHI before enabling broad request/response logging. | Record log destination, retention, redaction, and rate-limit test. WAF/front-door design remains open. **Residual risk / not implemented.** |

**First working guardrail example — GAP-04:** uploads versioning is explicitly `Enabled` in Terraform, and the GAP-04 policy passes the compliant plan and rejects a `Suspended` versioning plan. After apply, the actual-version/restore test remains required before claiming recovery evidence.

## Evidence vault and audit trail

These are separate from the workload stores and use a separate rotating evidence KMS key:

| Control | Change | Test and evidence | Status |
|---|---|---|---|
| Evidence retention | `terraform/evidence-vault.tf` creates a private, versioned, SSE-KMS bucket with Object Lock enabled and a default 60-day `GOVERNANCE` retention rule. A bucket policy denies routine object/version deletion and governance bypass; only account root is excepted. `aws_kms_key.evidence` has rotation enabled and `prevent_destroy` so Terraform cannot remove it during review. | After apply, run `make audit-test` to check the Object Lock default. Collect `get-object-lock-configuration` output and confirm bucket public-access blocks, encryption key, and versioning. | **Configured; live retention evidence pending.** Governance bypass by root is an explicit privileged trade-off; Object Lock does not preserve a deleted KMS key, so the evidence key is protected separately. |
| CloudTrail delivery | `terraform/cloudtrail.tf` creates a distinct private, versioned, SSE-KMS log bucket and a source-ARN-scoped delivery policy before the trail. The multi-region trail includes global service events, read/write management events, logging, and log-file validation. | After apply, `make audit-test` checks `get-trail-status` and confirms that at least one log object arrived. Collect the trail settings, delivery status, bucket policy, and a sanitized delivered object key. | **Configured; delivery evidence pending.** Management events alone do not record every patient-data read/write in DynamoDB or S3; they are not application/data-event audit coverage. |

## CI identity, signed evidence, and OSCAL traceability

The single `grc-gate.yml` workflow runs for pull requests to `main`, trusted `pull_request_target` collector events, and pushes to `main`. PR jobs make a credentialless offline Terraform plan and check GAP-04 against that plan; they have neither AWS credentials nor `id-token: write`, and Apply is explicitly skipped. The required `pull-request-check` fails closed if planning, policy evaluation, or evidence artifact creation fails. A separate `pull_request_target` job, defined in this same workflow, uses trusted `main` code and waits for the matching PR run to complete. It downloads only that run's bounded artifact, validates and sanitizes it without checking out or executing PR code, then signs and uploads the record under the PR-specific prefix. The collector posts the `pr-evidence-collector` status to the PR head SHA, so branch protection can require successful evidence upload as well as the policy check. A push to protected `main` re-plans the merged SHA, saves one plan, exports that exact plan to private runner-temporary JSON, and runs the full Rego suite, compliant fixture, synthetic regressions, and Conftest policy set against it. Only a successful policy gate can apply `tfplan`, on the same runner; the workflow then verifies the API. Trusted main runs preserve sanitized evidence after policy/apply failures, while the final decision keeps any earlier failure red.

The signed archive contains only a sanitized `manifest.json`, normalized policy results and safe plan action counts, plus the reviewed configuration-only evidence files when capture succeeds. PR records also retain the source run/attempt, PR number, source and merge SHAs, tool versions, and explicit skipped-apply outcome. It excludes state, raw plans, credentials, request bodies, and unreviewed runner files. Cosign keyless-signs the archive using the pinned installer and release, following [Sigstore's Cosign installation instructions](https://docs.sigstore.dev/cosign/system_config/installation/). The archive checksum, signature bundle, and version receipt are uploaded to `main/<run-id>/<attempt>/` or `pr/<source-run-id>/<attempt>/` in the private vault. Each artifact's exact S3 version ID is recorded in the receipt; the receipt's own version ID is emitted in the corresponding Actions run summary because a receipt cannot contain its own version ID. Upload or signing failures fail the workflow, and successful upload never masks a policy denial or failed/skipped apply.

`terraform/oidc-trust.tf` defines three separate roles: a main-branch deployment role, a main evidence writer restricted to `main/*`, and a PR evidence writer restricted to `pr/*`. The main roles trust the configured ID-bound subject for `refs/heads/main`; the PR writer trusts only the repository's `pr-evidence` GitHub environment subject. All use audience `sts.amazonaws.com`. Protect `main` against unreviewed changes and require both `pull-request-check` and `pr-evidence-collector` before merging. Create the `pr-evidence` environment in repository settings. To bootstrap the roles from a trusted sandbox AWS session:

```bash
gh api repos/OWNER/REPO --jq '"owner_id=\(.owner.id) repository_id=\(.id)"'
terraform -chdir=terraform init -input=false
terraform -chdir=terraform plan -input=false \
  -target=aws_iam_role.github_actions \
  -target=aws_iam_role.github_evidence_main \
  -target=aws_iam_role_policy.github_evidence_main \
  -target=aws_iam_role.github_evidence_pr \
  -target=aws_iam_role_policy.github_evidence_pr \
  -var='github_repository=OWNER/REPO' \
  -var='github_owner_id=OWNER_ID' \
  -var='github_repository_id=REPOSITORY_ID' \
  -out=oidc-bootstrap.tfplan
terraform -chdir=terraform show oidc-bootstrap.tfplan
terraform -chdir=terraform apply -input=false oidc-bootstrap.tfplan
gh variable set AWS_ROLE_ARN --repo OWNER/REPO --body "$(terraform -chdir=terraform output -raw github_actions_role_arn)"
gh variable set AWS_EVIDENCE_MAIN_ROLE_ARN --repo OWNER/REPO --body "$(terraform -chdir=terraform output -raw github_evidence_main_role_arn)"
gh variable set AWS_EVIDENCE_PR_ROLE_ARN --repo OWNER/REPO --body "$(terraform -chdir=terraform output -raw github_evidence_pr_role_arn)"
gh variable set AWS_REGION --repo OWNER/REPO --body us-east-1
gh variable set VAULT --repo OWNER/REPO --body "$(terraform -chdir=terraform output -raw evidence_bucket)"
gh variable set OIDC_OWNER_ID --repo OWNER/REPO --body OWNER_ID
gh variable set OIDC_REPOSITORY_ID --repo OWNER/REPO --body REPOSITORY_ID
```

Review the targeted plan before applying; the roles depend on the already-created evidence bucket and KMS key. Set the role ARNs, vault bucket, Region, and OIDC IDs as the repository variables shown above. The deployment role has **no workload/backend AWS permission policy attached by this repository**: attach a separately reviewed least-privilege policy for the Terraform backend/state lock and required deployment actions. It is never given to PR jobs. The two writer roles are provisioned here with `s3:PutObject` limited to their respective prefixes and narrowly scoped KMS data-key permission. The collector alone receives OIDC permission, on `pull_request_target` and inside the protected `pr-evidence` environment; it runs trusted `main` code only and never executes PR-controlled code.

The component at `oscal/components/acme-health-intake.json` cites four implemented requirements from the project-maintained HIPAA crosswalk catalog and traces them to GAP-01/02/03/04/05/07 and the corresponding policies. `oscal/profiles/cge-p-minimum.json` selects those controls. Status properties explicitly distinguish configured source from live-verified operation. The local crosswalk is not an official HIPAA OSCAL catalog, and the component is not a compliance attestation.

## Verification and evidence handling

- Run `make policy-test` for the six Rego controls. It executes Rego unit tests, evaluates a checked-in synthetic plan fixture, and verifies each policy rejects a representative regression. To evaluate an actual saved plan, create it once, export that same binary plan to JSON, and pass the JSON to `make policy-test PLAN_JSON=terraform/plan.json`; apply the binary plan only after the gate passes. These tests are not a substitute for reviewing the plan.
- After applying the reviewed KMS permission fix, rerun `make test` to verify both a DynamoDB-only request and a request that writes an attachment at `uploads/<submission-id>.bin` with SSE-KMS using the expected CMK and a non-empty S3 version ID. The most recent live run failed before the first DynamoDB write because `kms:Decrypt` was denied; the source fix is pending apply. Run `make audit-test` after CloudTrail has had time to deliver its first log object.
- Before any apply, confirm the expected AWS account, `us-east-1` Region, S3 backend bucket/key, and Terraform workspace. Review the human-readable plan for the existing application resources and expected in-place changes/additions; stop if it proposes a second stack or unexpected destruction/replacement.
- Plans can contain plaintext sensitive values. Do not commit, upload, or publish binary/JSON plans or raw Terraform state. `plan.json`, `*.tfplan`, and state artifacts are ignored; keep plan inspection local and redact any evidence before sharing.
- After deployment, collect the evidence listed above in the approved evidence location, with identifiers or patient data redacted. Keep evidence of planned configuration separate from evidence of live resource configuration and successful operation.

## Explicit residual risks

This repository does not implement a HIPAA compliance program or prove that the configured resources have been deployed. Live account/Region settings, KMS key custody/recovery/rotation, object-version restoration, endpoint routing, CloudTrail delivery, and end-to-end writes still need verification. The 60-day GOVERNANCE mode permits a privileged root principal to bypass retention; COMPLIANCE mode would prevent early deletion but was not selected for this sandbox. Retention does not protect data if its KMS key is unavailable. The API route remains unauthenticated (`authorization_type = "NONE"`) and publicly reachable over HTTPS; TLS protects transport but does not provide caller identity or authorization. Gaps 06 and 08 remain open, including synchronous API Gateway failures that a Lambda asynchronous DLQ would not capture. Management-event CloudTrail does not capture each patient record/object access. Versioning alone is not a tested backup/restore strategy, and the CloudTrail log bucket has no lifecycle/retention policy in this change.

# Capstone Assessment

**Organization:** Acme Health  
**Environment:** AWS  
**Prepared by:** Taylor Newman  
**Department:** GRC Engineering  

---