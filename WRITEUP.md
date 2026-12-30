<p align="center">
  <img src="./assets/acme-health.png" alt="Acme Health" width="400">
</p>

# HIPAA risk-reduction plan and results

I chose HIPAA as the main framework because this patient-intake workload stores and sends protected health information (PHI). This project implements a few technical safeguards mapped to selected HIPAA Security Rule provisions. It does not make Acme Health HIPAA compliant. The broader program—including risk analysis, administrative and physical safeguards, workforce policies, business associate arrangements, and ongoing evidence—is outside the scope of this repository.

## Design decisions and prioritization

I focused first on the following Gaps: 
- (GAP-01/02) Encryption;
- (GAP-03) Protecting data in transit; 
- (GAP-04) Recovery from accidental overwrites; 
- (GAP-05) Network isolation;
- and (GAP-07) Least-privilege access

GAP-06 and GAP-08 are still open; and will be addressed in the following sprints.

The six implemented policies passed their synthetic positive and negative tests, as well as checks against a Terraform plan. On 2026-12-30, `make policy-test` passed 32 tests and 7 regression checks, and `opa test ./policies` passed all 32 tests. On 2026-12-29, the live smoke test got an HTTP 500 on its first DynamoDB-only request because the table's KMS key was missing a `kms:Decrypt` permission. I added a narrowly scoped IAM permission and matching key-policy statement. I also corrected the CloudTrail key policy after the first apply exposed missing KMS permissions for the bucket key. The approved changes are now applied. I imported the matching DynamoDB endpoint and Lambda security group that already existed outside Terraform rather than trying to recreate them. The GitHub deployment role now has its plan-scoped inline policy attached, and the post-apply Terraform plan reports no changes. On 2026-12-30, both synthetic API smoke-test cases passed: a DynamoDB-only submission and a submission with an SSE-KMS S3 attachment. CloudTrail is logging, but its first log delivery has not been observed.

## Control coverage and proof plan

| Gap / HIPAA mapping | Change in this repository | Test | Evidence to collect / status |
|---|---|---|---|
| **01 — S3 customer-managed encryption** · Core · § 164.312(a)(2)(iv) | `terraform/kms.tf` creates a rotating customer-managed KMS key. `terraform/hardening.tf` uses it for default SSE-KMS encryption on uploads and enables S3 Bucket Keys. | `policies/gap-01-s3-kms.rego` requires SSE-KMS with the configured key. `make policy-test` confirms the policy rejects SSE-S3. After apply, upload a disposable object and inspect its encryption metadata. | Check the bucket encryption settings and `head-object` output for the expected key ID. **Configured; live check still needed.** |
| **02 — DynamoDB customer-managed encryption** · Core · § 164.312(a)(2)(iv) | `aws_dynamodb_table.intake` uses the customer-managed key. | `policies/gap-02-dynamodb-kms.rego` requires table encryption with that key and rejects disabled encryption in its synthetic test. | Check `describe-table` for SSE enabled with the expected KMS key ARN. **Configured; live check still needed.** |
| **03 — TLS-only S3 access** · Core · § 164.312(e)(1) | `terraform/hardening.tf` denies requests with `aws:SecureTransport = false` to the bucket and its objects. | `policies/gap-03-s3-tls.rego` checks the policy against both bucket ARNs and rejects a missing TLS deny. After apply, test that an HTTP request is denied and the normal HTTPS write succeeds. | Save the bucket policy and a sanitized result from the denied request. **Configured; live check still needed.** |
| **04 — Recoverable uploads** · Core · § 164.308(a)(7) | `terraform/hardening.tf` enables versioning on the uploads bucket. | `policies/gap-04-s3-versioning.rego` requires `Enabled` and rejects `Suspended`. After apply, write two versions to a disposable key, list them, and restore/read the earlier version. | Save the versioning status, version IDs, and restore-test result. **Versioning is configured; I haven't tested recovery yet.** |
| **05 — Lambda private networking** · Build · § 164.312(e)(1) | `aws_lambda_function.intake` uses the two existing private subnets and a security group with no inbound access. `terraform/hardening.tf` adds a private route table, S3 and DynamoDB gateway endpoints, endpoint routes, HTTPS-only egress rules, and the Lambda VPC execution policy. | `policies/gap-05-lambda-private-network.rego` checks the Lambda subnets and VPC, gateway endpoints, route-table associations, and security group. It was the sixth policy added after the first five passed. The API smoke tests passed for both DynamoDB and S3 writes through the Lambda. | Save sanitized VPC, route-table, and endpoint details plus both successful test results. **Live API smoke tests passed; CloudTrail evidence is still pending.** |
| **06 — Concurrency, failure handling, tracing** · Deferred · no direct HIPAA ID in the starter mapping | I haven't added reserved concurrency, asynchronous failure handling, or tracing. | If implemented, test the concurrency limit, traces, and asynchronous failure routing. A Lambda async DLQ does **not** capture synchronous API Gateway failures. | Record the concurrency setting, trace results, and how synchronous API Gateway errors are monitored. **Not implemented.** |
| **07 — Least-privilege Lambda data access** · Core · § 164.312(a)(1) | `aws_iam_role_policy.lambda_inline` allows DynamoDB `PutItem` and S3 `PutObject` under `uploads/*`. The separate KMS policy allows `kms:Decrypt` through DynamoDB, scoped to the table encryption context; the key policy has the matching restriction. The S3 key policy allows `GenerateDataKey` through S3 for this bucket. | `policies/gap-07-least-privilege.rego` checks the actions, resource ARNs, and scoped KMS permission. Synthetic tests reject wildcard DynamoDB and KMS actions. Both live smoke-test paths were exercised with synthetic data. | The first live test found the missing DynamoDB KMS permission. **Fix applied; DynamoDB and S3 smoke tests now pass.** |
| **08 — API audit logging and throttling** · Partial · § 164.312(b) | I haven't added access logging or route/stage throttling. This HTTP API type doesn't support a direct AWS WAF association; adding CloudFront/WAF would require a separate architecture change. | If I implement this, test that redacted access logs arrive and throttling works. Check carefully that logs don't capture PHI. | Record the log destination, retention, redaction checks, and rate-limit test. WAF/front-door design is still open. **Not implemented.** |

**A working guardrail example — GAP-04:** Terraform sets uploads versioning to `Enabled`, and the GAP-04 policy accepts the compliant plan and rejects a plan with versioning `Suspended`. I still need to apply it and test restoring an earlier object version before I can say recovery works in AWS.

## Evidence vault and audit trail

The evidence vault and CloudTrail logs are separate from the application data. The vault also has its own rotating KMS key.

| Control | Change | Test and evidence | Status |
|---|---|---|---|
| Evidence retention | `terraform/evidence-vault.tf` creates a private, versioned, SSE-KMS bucket with Object Lock and default 60-day `GOVERNANCE` retention. The bucket policy blocks routine object/version deletion and governance bypass, except for account root. The separate evidence KMS key has rotation enabled and `prevent_destroy`. | After apply, run `make audit-test` and check `get-object-lock-configuration`, public access settings, encryption, and versioning. | **Configured; live check still needed.** Root can bypass GOVERNANCE retention. Object Lock also can't recover data if the KMS key is lost. |
| CloudTrail delivery | `terraform/cloudtrail.tf` creates a separate private, versioned, SSE-KMS log bucket and a delivery policy scoped to the trail. The multi-region trail records global service events and read/write management events, and enables log-file validation. | After apply, run `make audit-test` to check the trail status and confirm that a log object arrived. Save the trail settings, delivery status, bucket policy, and a sanitized object key. | **Configured; delivery check still needed.** Management events don't show every read/write to patient data in DynamoDB or S3, so they aren't a replacement for data-event or application audit logs. |

## CI identity, signed evidence, and OSCAL traceability

The `grc-gate.yml` workflow handles pull requests, trusted `pull_request_target` collector events, and pushes to `main`.

On a pull request, the workflow creates an offline Terraform plan and runs tests, a compliant fixture, and regression cases for the six implemented policies: GAP-01 through GAP-05 and GAP-07. It also checks GAP-04 against the PR plan. The offline plan doesn't include some AWS-computed values, so the other five policies are tested against the fixture and regression cases rather than that plan. GAP-06 and GAP-08 aren't implemented. PR jobs have no AWS credentials or `id-token: write`, and they skip Apply. The required `pull-request-check` fails if planning, policy tests, the GAP-04 plan check, or evidence artifact creation fails.

A separate `pull_request_target` job uses trusted `main` code and waits for the matching PR run. It downloads only that run's bounded artifact, checks and sanitizes it without checking out or running PR code, then signs and uploads the record under the PR prefix. It posts the `pr-evidence-collector` status to the PR head SHA, so branch protection can require both the policy check and evidence upload.

After a merge, a push to protected `main` creates a new plan for the merged commit. The workflow saves that plan, exports that same plan to temporary JSON, and runs the full Rego suite, compliant fixture, regressions, and Conftest checks against it. Apply can run only if the policy gate passes, and it uses the saved plan on the same runner. The workflow then verifies the API. Trusted main runs keep sanitized evidence if policy or Apply fails, while preserving the failed run status.

The signed archive contains a sanitized `manifest.json`, policy results, safe plan action counts, and reviewed configuration-only evidence when available. PR records also include the source run and attempt, PR number, source and merge SHAs, tool versions, and the fact that Apply was skipped. The archive leaves out Terraform state, raw plans, credentials, request bodies, and unreviewed runner files.

Cosign keyless-signs the archive using the pinned installer and release, following [Sigstore's Cosign installation instructions](https://docs.sigstore.dev/cosign/system_config/installation/). The workflow uploads the archive, checksum, signature bundle, and version receipt to `main/<run-id>/<attempt>/` or `pr/<source-run-id>/<attempt>/` in the private vault. The receipt records the S3 version IDs for the uploaded files. Since the receipt can't include its own version ID, the workflow prints that ID in the matching Actions run summary. A signing or upload failure fails the workflow; a successful upload doesn't turn a failed policy check or Apply into a pass.

`terraform/oidc-trust.tf` creates three roles: one for deployments from `main`, one that writes evidence under `main/*`, and one that writes under `pr/*`. The main roles trust the configured subject for `refs/heads/main`; the PR writer trusts only this repository's `pr-evidence` GitHub environment. All three use the `sts.amazonaws.com` audience.

For the gate, protect `main` and require both `pull-request-check` and `pr-evidence-collector` before merging. Create the `pr-evidence` environment in repository settings. To create the OIDC roles from a trusted AWS session:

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

Review the targeted plan before applying. These roles depend on the evidence bucket and KMS key already existing. Then set the role ARNs, vault name, Region, and OIDC IDs as repository variables.

`terraform/github-actions-deployment-policy.tf` defines an inline policy limited to the Terraform state and lock file plus the operations in the current reviewed plan. It does not grant workload-resource deletion; `s3:DeleteObject` is limited to the state lock. Terraform validation and the fresh post-apply plan passed, and IAM Access Analyzer reported zero findings for this identity policy. I applied it with the privileged `cgep-labs` profile; the GitHub deployment role now has the policy attached. Changes to this permission policy still require a privileged apply because the role cannot modify its own policy. PR jobs do not get AWS credentials. The two evidence writers can only write to their assigned S3 prefixes and have narrowly scoped KMS data-key access. Only the collector gets OIDC permission for `pull_request_target`, and it runs trusted `main` code inside the protected `pr-evidence` environment—not code from the PR.

`oscal/components/acme-health-intake.json` cites four implemented requirements from the project's HIPAA crosswalk and traces them to GAP-01/02/03/04/05/07 and their policies. `oscal/profiles/cge-p-minimum.json` selects those controls. The status properties distinguish what is configured in source from what has been verified live. I validated the component with Trestle 3.11.0 in a temporary Trestle workspace, and it passed model validation. This is a project-maintained crosswalk, not an official HIPAA OSCAL catalog, and the component is not a compliance attestation.

## Verification and evidence handling

- Run `make policy-test` to run the six Rego policies' unit tests, the checked-in synthetic plan, and regression cases. To test a real plan, export the JSON from the same saved binary plan and run `make policy-test PLAN_JSON=terraform/plan.json`. Review the plan before applying it; passing policy tests doesn't replace that review.
- `bash test/intake.sh` passed both a DynamoDB-only request and an upload to `uploads/<submission-id>.bin` using the expected SSE-KMS key and a non-empty S3 version ID. The first run failed because `kms:Decrypt` was denied; the fix is now applied. `test/audit-evidence.sh` now requires a non-empty object under the CloudTrail log prefix, so it won't mistake an empty S3 folder marker for a delivered log. Run it again after CloudTrail delivers its first log object; logging is enabled, but no delivery time is recorded yet.
- Before applying anything, check the AWS account, `us-east-1` Region, S3 backend bucket/key, and Terraform workspace. Read the plan and make sure it updates the existing application instead of creating a second stack or unexpectedly destroying/replacing resources.
- Terraform plans can contain sensitive values in plaintext. Keep binary/JSON plans and state files local; don't commit or upload them. The repository ignores `plan.json`, `*.tfplan`, and state artifacts. Redact evidence before sharing it.
- After deployment, collect the evidence listed above in the approved location. Redact identifiers and patient data, and keep plan evidence separate from proof of the live configuration and successful tests.

## Trade-offs made

- **Object Lock:** I configured 60-day GOVERNANCE retention, not COMPLIANCE retention. Account root can bypass GOVERNANCE mode. The evidence KMS key has `prevent_destroy`, but losing the key would still make retained evidence unreadable.
- **PR policy checks:** PR jobs don't get AWS credentials. They test all six implemented policies with fixtures and regression cases, but only GAP-04 is evaluated against the offline PR plan because that plan lacks some AWS-computed values. The trusted `main` run evaluates the full policy set against its saved plan.
- **Live deployment:** I applied the reviewed changes with the privileged `cgep-labs` profile, imported the existing endpoint and security group into Terraform state, and confirmed the post-apply plan has no changes. The GitHub deployment role now has its scoped permissions, and both application smoke-test paths passed with synthetic data. CloudTrail logging is enabled, but first delivery remains unverified. PR #1's pull-request check passed, but `trusted-main` and `pr-evidence-collector` were skipped; there is still no trusted-main run, signed bundle, or S3 receipt. I won't add broad permissions just to get a green run.
- **API architecture:** I kept the existing public HTTP API instead of migrating it or adding CloudFront. That leaves access logging and throttling unimplemented, and this API type can't be associated directly with WAF.
- **Evidence contents:** The signed bundle omits raw plans, state, credentials, request bodies, and unreviewed runner files. That limits exposure, but the bundle alone can't prove the live service is configured or working correctly.

## What I did not get to and residual risks

I haven't verified the deployed configuration end to end. I still need to check the live account and Region, KMS key recovery, object-version restore, VPC endpoints, CloudTrail delivery, and both application write paths. The API is still public and unauthenticated (`authorization_type = "NONE"`); HTTPS protects traffic in transit but doesn't identify or authorize callers. GAP-06 and GAP-08 are open. CloudTrail management events don't record every patient-data read or write, versioning hasn't been tested as a restore plan, and the CloudTrail bucket has no lifecycle/retention policy in this change. These safeguards don't make the repository or Acme Health HIPAA compliant.

## What I would do with another sprint

If I had another sprint, I'd start with **GAP-08**, then take on **GAP-06**. The API is public and doesn't authenticate callers, so I think logging and abuse controls are the more urgent next step. Concurrency limits, tracing, and failure handling would follow to make the workload easier to operate and troubleshoot.

### Sprint 1 — GAP-08: API audit logging and abuse controls

- Add API Gateway access logs with a clear retention period, encryption, and limited access. Log request ID, route, status, and latency only—never bodies, tokens, or PHI.
- Choose throttling limits based on workload capacity and a load test. Add alerts for API 5xx responses and integration latency.
- Decide whether to put CloudFront/WAF in front of this HTTP API or move to API Gateway REST API. If I add a front door, I'll also need to prevent callers from bypassing it and reaching the API directly.
- Add a GAP-08 policy and test log redaction, retention, throttling, alert delivery, and any WAF/origin restrictions. Keep sanitized configuration and test results.

### Sprint 2 — GAP-06: concurrency, failure handling, and tracing

- Set reserved concurrency based on measured Lambda and downstream capacity. Test that extra requests are throttled without overwhelming DynamoDB or S3.
- Enable sampled X-Ray tracing and check that traces don't contain PHI or sensitive request details.
- Use a DLQ only for asynchronous Lambda invocations and test recovery. API Gateway calls this handler synchronously, so the Lambda async DLQ won't catch those failures; monitor API 5xx responses and integration errors separately.
- Add a GAP-06 policy and keep sanitized plan, tracing, failure-path, and alert-test evidence.
