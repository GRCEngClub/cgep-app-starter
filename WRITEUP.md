<p align="center">
  <img src="./assets/acme-health.png" alt="Acme Health" width="400">
</p>

# HIPAA risk-reduction plan and results

I chose HIPAA as the main framework because this patient-intake workload stores and sends protected health information (PHI). This project implements a few technical safeguards mapped to selected HIPAA Security Rule provisions. It does not make Acme Health HIPAA compliant. The broader program—including risk analysis, administrative and physical safeguards, workforce policies, business associate arrangements, and ongoing evidence—is outside the scope of this repository.

## Design decisions and prioritization

My main design choices are:

- **Primary framework: HIPAA Security Rule.** The intake workload handles PHI, so I mapped the safeguards I implemented to selected HIPAA Security Rule provisions. This is a risk-reduction project, not a claim of HIPAA compliance.
- **AWS Region: `us-east-1`.** Keeping the workload and evidence infrastructure in one Region reduces setup and operational complexity for this capstone.
- **Object Lock: 60-day GOVERNANCE mode.** It protects evidence from routine deletion while allowing account root to bypass retention if necessary. I chose it over COMPLIANCE mode to avoid an irreversible retention commitment during the project.
- **Apply timing: automatically after merge to `main`.** A push to `main` runs Plan and Policy first; Apply uses the saved plan only when both pass. I chose not to add a second, post-merge manual approval gate; the review boundary is before merge.
- **AWS accounts: one account.** The workload, evidence vault, and CloudTrail share an account, with separate buckets, keys, and scoped roles. A separate evidence account would isolate evidence better, but adds cross-account setup that I deferred for the 30-day capstone.
- **Terraform vs. policy: use both for addressed gaps.** Terraform configures the AWS safeguards for GAP-01/02/03/04/05/07, and Rego rejects plans that violate those requirements. I have no policy-only gap; GAP-06 and GAP-08 remain deferred in both Terraform and policy.

I focused first on the following Gaps: 
- (GAP-01/02) Encryption;
- (GAP-03) Protecting data in transit; 
- (GAP-04) Recovery from accidental overwrites; 
- (GAP-05) Network isolation;
- and (GAP-07) Least-privilege access

GAP-06 and GAP-08 are still open; and will be addressed in the following sprints.

The six implemented policies passed their synthetic positive and negative tests, as well as checks against a Terraform plan. Every policy declares severity and actionable remediation metadata, and each deny message cites its mapped HIPAA control ID; tests guard those citations. Trusted-main run #53 passed the then-current 32 tests and 7 regression checks. After adding control-citation assertions, local `make policy-test` passes 37 tests and all 7 regression checks, and `opa test ./policies` passes all 37 tests. On 2026-12-29, the first live smoke test got an HTTP 500 because the table's KMS key was missing a `kms:Decrypt` permission. I added a narrowly scoped IAM permission and matching key-policy statement. I also corrected the CloudTrail key policy after the first apply exposed missing KMS permissions for the bucket key. I imported the DynamoDB endpoint and Lambda security group that already existed rather than trying to recreate them.

The first trusted-main attempts exposed missing read calls in Terraform refresh. I added only scoped read actions to the deployment role, then applied the reviewed inline-policy updates from the privileged `cgep-labs` profile. The post-apply Terraform plan reports no changes. Trusted-main run [#50](https://github.com/TNew18/cgep-app-starter/actions/runs/52783090647), on commit `2d032ee43db41faff4443fd7f57bd9797fd29852`, passed Plan, Policy, Apply, API verification, evidence capture, Sign, and Upload. Both synthetic API requests succeeded. The smoke test does not read stored records or attachment contents: the Lambda returns success only after its synchronous DynamoDB write and optional S3 upload complete. `make audit-test` also confirmed the evidence bucket's retention and that CloudTrail delivered a log.

## Control coverage and proof plan

| Gap / HIPAA mapping | Change in this repository | Test | Evidence to collect / status |
|---|---|---|---|
| **01 — S3 customer-managed encryption** · Core · § 164.312(a)(2)(iv) | `terraform/kms.tf` creates a rotating customer-managed KMS key. `terraform/hardening.tf` uses it for default SSE-KMS encryption on uploads and enables S3 Bucket Keys. | `policies/gap-01-s3-kms.rego` requires SSE-KMS with the configured key. `make policy-test` confirms the policy rejects SSE-S3. | Run #53's signed configuration evidence shows the uploads bucket uses SSE-KMS with the PHI key. **Verified live.** |
| **02 — DynamoDB customer-managed encryption** · Core · § 164.312(a)(2)(iv) | `aws_dynamodb_table.intake` uses the customer-managed key. | `policies/gap-02-dynamodb-kms.rego` requires table encryption with that key and rejects disabled encryption in its synthetic test. | The smoke test and run #53's captured configuration show SSE enabled with the expected KMS key ARN. **Verified live.** |
| **03 — TLS-only S3 access** · Core · § 164.312(e)(1) | `terraform/hardening.tf` denies requests with `aws:SecureTransport = false` to the bucket and its objects. | `policies/gap-03-s3-tls.rego` checks the policy against both bucket ARNs and rejects a missing TLS deny. | Run #53 captured the live bucket policy. I haven't sent a deliberate non-TLS request to test the deny. **Policy verified; negative request test remains.** |
| **04 — Recoverable uploads** · Core · § 164.308(a)(7) | `terraform/hardening.tf` enables versioning on the uploads bucket. | `policies/gap-04-s3-versioning.rego` requires `Enabled` and rejects `Suspended`. | Run #53's captured configuration shows versioning enabled. I haven't tested restoring an earlier object version. **Configured and verified; recovery test remains.** |
| **05 — Lambda private networking** · Build · § 164.312(e)(1) | `aws_lambda_function.intake` uses the two existing private subnets and a security group with no inbound access. `terraform/hardening.tf` adds a private route table, S3 and DynamoDB gateway endpoints, endpoint routes, HTTPS-only egress rules, and the Lambda VPC execution policy. | `policies/gap-05-lambda-private-network.rego` checks the Lambda subnets and VPC, gateway endpoints, route-table associations, and security group. It was the sixth policy added after the first five passed. The live smoke test passed both the DynamoDB-only and S3 attachment requests. | Run #53 captured the Lambda's active VPC configuration, and both API write paths succeeded. **Verified live.** |
| **06 — Concurrency, failure handling, tracing** · Deferred · no direct HIPAA ID in the starter mapping | I haven't added reserved concurrency, asynchronous failure handling, or tracing. | If implemented, test the concurrency limit, traces, and asynchronous failure routing. A Lambda async DLQ does **not** capture synchronous API Gateway failures. | Record the concurrency setting, trace results, and how synchronous API Gateway errors are monitored. **Not implemented.** |
| **07 — Least-privilege Lambda data access** · Core · § 164.312(a)(1) | `aws_iam_role_policy.lambda_inline` allows DynamoDB `PutItem` and S3 `PutObject` under `uploads/*`. The separate KMS policy allows `kms:Decrypt` through DynamoDB, scoped to the table encryption context; the key policy has the matching restriction. The S3 key policy allows `GenerateDataKey` through S3 for this bucket. | `policies/gap-07-least-privilege.rego` checks the actions, resource ARNs, and scoped KMS permission. Synthetic tests reject wildcard DynamoDB and KMS actions. The post-apply smoke test checks successful API responses without giving CI read access to table items or uploaded files. | The first live test found the missing DynamoDB KMS permission. **Fix applied; run #53 evidence does not include IAM API readback or a denied-action test.** |
| **08 — API audit logging and throttling** · Partial · § 164.312(b) | I haven't added access logging or route/stage throttling. This HTTP API type doesn't support a direct AWS WAF association; adding CloudFront/WAF would require a separate architecture change. | If I implement this, test that redacted access logs arrive and throttling works. Check carefully that logs don't capture PHI. | Record the log destination, retention, redaction checks, and rate-limit test. WAF/front-door design is still open. **Not implemented.** |

**A working guardrail example — GAP-04:** Terraform sets uploads versioning to `Enabled`, and the GAP-04 policy accepts the compliant plan and rejects a plan with versioning `Suspended`. The live bucket reports versioning enabled, but I still need to test restoring an earlier object version before I can say recovery works in AWS.

## Evidence vault and audit trail

The evidence vault and CloudTrail logs are separate from the application data. The vault also has its own rotating KMS key.

| Control | Change | Test and evidence | Status |
|---|---|---|---|
| Evidence retention | `terraform/evidence-vault.tf` creates a private, versioned, SSE-KMS bucket with Object Lock and default 60-day `GOVERNANCE` retention. The bucket policy blocks routine object/version deletion and governance bypass, except for account root. The separate evidence KMS key has rotation enabled and `prevent_destroy`. | `make audit-test` passed. I also checked Object Lock retention on the exact archive, checksum, signature bundle, and receipt versions from run #53. | **Verified live: 60-day GOVERNANCE retention is active on all four uploaded versions.** Root can bypass GOVERNANCE retention. Object Lock also can't recover data if the KMS key is lost. |
| CloudTrail delivery | `terraform/cloudtrail.tf` creates a separate private, versioned, SSE-KMS log bucket and a delivery policy scoped to the trail. The multi-region trail records global service events and read/write management events, and enables log-file validation. | `make audit-test` passed, and run #50 captured an active trail with a successful delivery time. | **Verified live; a CloudTrail log object was delivered.** Management events don't show every read/write to patient data in DynamoDB or S3, so they aren't a replacement for data-event or application audit logs. |

## CI identity, signed evidence, and OSCAL traceability

<details>
<summary>Expand CI, evidence, and OSCAL details</summary>

The `grc-gate.yml` workflow handles pull requests, trusted `pull_request_target` collector events, and pushes to `main`.

**Pull requests:** The workflow creates an offline Terraform plan and tests all six implemented policies with fixtures and regression cases; GAP-04 is also checked against the offline plan. Since that plan lacks some AWS-computed values, the other policies are not treated as full plan checks on PRs. PR jobs have no AWS credentials or `id-token: write` and cannot Apply. A separate collector uses trusted `main` code to validate and sanitize the PR artifact, then signs and uploads it under the PR prefix; it never runs PR code. It posts `pr-evidence-collector` to the PR head SHA so branch protection can require both checks.

**Merged changes:** A push to `main` creates and saves a fresh plan for that commit. The workflow runs the full policy suite against that plan, and Apply uses the same saved plan only when the policy gate passes. It then verifies the API, captures sanitized configuration evidence, signs the bundle with Cosign, and uploads it. Signing or upload failure fails the run; successful evidence upload cannot turn a failed policy gate or Apply into a pass.

Trusted-main run [#53](https://github.com/TNew18/cgep-app-starter/actions/runs/52784787128) on commit `03e9d8b878acf0abdf20d3db10b5b3e5f59c3ce9` passed Plan, Policy, Apply, API verification, evidence capture, Sign, and Upload. I downloaded the exact archive, checksum, signature bundle, and receipt versions from `main/52784787128/1/`; the SHA-256 matched, Cosign verified against the workflow's main-branch identity and GitHub OIDC issuer, and each version had active 60-day GOVERNANCE retention. The API smoke test confirmed both synchronous write paths without giving CI read access to patient records or attachments.

The signed archive contains a sanitized manifest, policy results, plan action counts, and reviewed configuration-only evidence. It excludes Terraform state, raw plans, credentials, request bodies, patient data, and unreviewed runner files. The run summary and version receipt identify the S3 object keys and version IDs.

`terraform/oidc-trust.tf` separates deployment, main-evidence, and PR-evidence roles. The main roles trust `refs/heads/main`; the PR evidence writer trusts only the protected `pr-evidence` GitHub environment. The deployment role is limited to the Terraform state/lock and reviewed operations; the evidence writers are scoped to their assigned prefixes and KMS access. PR jobs receive no AWS credentials.

The OSCAL component and profile trace selected HIPAA controls to the project-maintained crosswalk. Each implemented statement now has Terraform resource-address props and version-specific HTTPS links to the run #53 archive, checksum, and Cosign bundle in the private S3 vault. The run #53 evidence predates the current policy-metadata and OSCAL traceability edits; it supports the deployed configuration and tests captured at that time, not those later source changes. Access requires AWS authorization. Trestle 3.11.0 validates the component's OSCAL structure but does not retrieve the linked objects or verify their signatures; follow the verification steps above. Remaining test gaps, including version restore, non-TLS denial, and IAM readback/denied access, are stated in the component. This crosswalk is not an official HIPAA catalog, and the component is not a compliance attestation.

## Verification and evidence handling

- Run `make policy-test` to run the six Rego policies' unit tests, the checked-in synthetic plan, and regression cases. To test a real plan, export the JSON from the same saved binary plan and run `make policy-test PLAN_JSON=terraform/plan.json`. Review the plan before applying it; passing policy tests doesn't replace that review.
- `bash test/intake.sh` passed both synthetic requests in run #53. It checks the HTTP response, returned submission ID, status, and DynamoDB encryption configuration. Because the handler completes its synchronous `PutItem` and optional `PutObject` before returning success, the test confirms both write paths completed; it does not independently read stored records or attachments. The earlier KMS denial was fixed. `make audit-test` passed: the evidence vault has the 60-day GOVERNANCE default and CloudTrail delivered a non-empty log object.
- Before applying anything, check the AWS account, `us-east-1` Region, S3 backend bucket/key, and Terraform workspace. Read the plan and make sure it updates the existing application instead of creating a second stack or unexpectedly destroying/replacing resources.
- Terraform plans can contain sensitive values in plaintext. Keep binary/JSON plans and state files local; don't commit or upload them. The repository ignores `plan.json`, `*.tfplan`, and state artifacts. Redact evidence before sharing it.
- Run #53's signed evidence bundle contains the sanitized plan summary, policy results, and reviewed configuration-only evidence. It excludes Terraform state, raw plans, credentials, request bodies, and patient data.

</details>

## Trade-offs made

- **Object Lock:** I configured 60-day GOVERNANCE retention, not COMPLIANCE retention. Account root can bypass GOVERNANCE mode. The evidence KMS key has `prevent_destroy`, but losing the key would still make retained evidence unreadable.
- **PR policy checks:** PR jobs don't get AWS credentials. They test all six implemented policies with fixtures and regression cases, but only GAP-04 is evaluated against the offline PR plan because that plan lacks some AWS-computed values. The trusted `main` run evaluates the full policy set against its saved plan.
- **Live deployment:** I applied the reviewed changes with the privileged `cgep-labs` profile, imported the existing endpoint and security group into Terraform state, and confirmed the post-apply plan has no changes. The GitHub deployment role has scoped refresh permissions, but it does not get `dynamodb:GetItem` or `s3:GetObject` access to patient data. Run #50 completed the full trusted-main gate, and I verified its SHA-256, Cosign signature, receipt, and Object Lock retention. The smoke test proves the synchronous writes returned successfully; it does not independently read back stored data. I won't add broad permissions just to make a test green.
- **API architecture:** I kept the existing public HTTP API instead of migrating it or adding CloudFront. That leaves access logging and throttling unimplemented, and this API type can't be associated directly with WAF.
- **Evidence contents:** The signed bundle omits raw plans, state, credentials, request bodies, and unreviewed runner files. That limits exposure, but the bundle alone can't prove the live service is configured or working correctly.

## What I did not get to and residual risks

The live configuration and evidence pipeline have been checked, but I haven't tested recovering a KMS key or restoring an earlier upload version, and I haven't sent a deliberate non-TLS request to test the bucket's deny rule. The API is still public and unauthenticated (`authorization_type = "NONE"`); HTTPS protects traffic in transit but doesn't identify or authorize callers. GAP-06 and GAP-08 are open. CloudTrail management events don't record every patient-data read or write, and the CloudTrail bucket has no lifecycle/retention policy in this change. These safeguards don't make the repository or Acme Health HIPAA compliant.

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
