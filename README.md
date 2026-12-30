# cgep-app-starter

> Patient Intake API for "Acme Health". The deliberately-flawed workload your **CGE-P capstone** wraps with GRC controls.

## What this is

A minimal AWS workload: VPC, Lambda, API Gateway, DynamoDB, S3. It ingests patient intake submissions over HTTPS. Think of it as a system you have just inherited from an engineering team and been asked to make audit-defensible.

This repository ships **non-compliant on purpose**. Your job in the capstone is not to rewrite this app. Your job is to wrap it with the four CGE-P layers (Terraform GRC baseline, Rego policies, GitHub Actions evidence pipeline, OSCAL component) so the same workload becomes audit-defensible against HIPAA, SOC 2, and CMMC L2.

## The deploy gate

If you cannot deploy this starter, you cannot pass the capstone. Real GRC engineers inherit working systems. Step zero is making the system run.

```bash
git clone https://github.com/GRCEngClub/cgep-app-starter
cd cgep-app-starter

# Confirm you're authenticated to the right account:
make creds AWS_PROFILE=<your-sandbox-profile>

make deploy AWS_PROFILE=<your-sandbox-profile>
make test    AWS_PROFILE=<your-sandbox-profile>
```

> **AWS SSO note:** if your profile is SSO-based, Terraform's AWS provider can fail to read it directly with `failed to find SSO session section`. The Makefile's `eval $(aws configure export-credentials)` pattern handles this. If you're running `terraform` commands by hand, do the same export first.

Expected output of `make test`:

```json
{
    "submission_id": "f1e3...",
    "status": "received"
}
```

When you're done exploring: `make destroy`.

## What you build on top

Fork the repo into your own `cgep-capstone` and add:

1. **Layer 1 — GRC baseline (Terraform).** KMS keys, an S3 evidence vault with Object Lock, a CloudTrail trail. Bring this starter's data stores under your CMK.
2. **Layer 2 — OPA policy suite (Rego).** Five or more policies that catch the named gaps in [GAPS.md](GAPS.md). Each policy maps to at least one control from the framework you choose.
3. **Layer 3 — GitHub Actions pipeline.** Plan → Conftest gate → apply → Cosign sign → upload to vault.
4. **Layer 4 — OSCAL component.** A `component-definition.json` describing how your governed system implements its controls.

Full brief: `docs/labs/07_01_capstone_brief.md` in the course content repo.

## Framework mapping is required

Your capstone must declare a primary framework: **HIPAA Security Rule**, **SOC 2 Trust Services Criteria**, or **CMMC Level 2**. Every policy carries at least one control ID from your chosen framework. Your OSCAL component's `control-implementations` reference your framework's catalog.

A starter mapping is in [FRAMEWORKS.md](FRAMEWORKS.md). It is not the only valid mapping. You're expected to defend yours.

## Cost

Roughly $0 if destroyed within an hour. Lambda + API Gateway + DynamoDB + S3 are all pay-per-use, and an empty deployment generates no traffic. CloudTrail (which you add) costs cents.
# CGE-P Capstone — Acme Health Intake API

This fork preserves the patient-intake workload and adds a HIPAA-mapped Terraform baseline, six Rego guardrails, GitHub OIDC trust, signed evidence capture, and OSCAL artifacts. Infrastructure is **configured in source, not claimed deployed**; consult [WRITEUP.md](WRITEUP.md) for gap status, residual risks, and live-evidence steps.

## Grader verification

1. Run `terraform fmt -check -recursive` and `terraform validate` from `terraform/` after initialization.
2. Run `make policy-test` to execute Rego tests and synthetic regressions. To check a Terraform saved plan, export it to JSON and run `make policy-test PLAN_JSON=terraform/plan.json`.
3. Review the OSCAL traceability chain: [HIPAA catalog](oscal/catalogs/hipaa-security-rule.json), [minimum profile](oscal/profiles/cge-p-minimum.json), and [component definition](oscal/components/acme-health-intake.json).
4. Review [the CGE-P workflow](.github/workflows/grc-gate.yml). Pull requests run a credentialless offline Terraform plan, the unit/fixture/regression suite for all six implemented policies (GAP-01 through GAP-05 and GAP-07), and a Conftest check of GAP-04 against that offline plan. GAP-06 and GAP-08 are deferred. A trusted `pull_request_target` collector waits for the run, sanitizes its artifact without executing PR code, then signs and uploads the evidence. It posts a separate `pr-evidence-collector` commit status to the PR head SHA; require both it and `pull-request-check` on `main`. Pushes to protected `main` re-plan the merged SHA, run all six policies against that plan, apply the same saved plan only after the gate passes, verify the API, sign evidence with Cosign, and upload versioned artifacts. Bootstrap the GitHub OIDC roles from a trusted AWS session as described in [WRITEUP.md](WRITEUP.md). Configure repository variables `AWS_ROLE_ARN`, `AWS_EVIDENCE_MAIN_ROLE_ARN`, `AWS_EVIDENCE_PR_ROLE_ARN`, `AWS_REGION`, `VAULT`, `OIDC_OWNER_ID`, and `OIDC_REPOSITORY_ID`; attach a separately reviewed least-privilege deployment policy to `AWS_ROLE_ARN`.
5. After an approved deployment, capture and verify configuration-only evidence with `scripts/capture-evidence.sh` and `scripts/verify-evidence.sh`. Do not upload Terraform state, plan files, or patient data.

To validate and then apply one local saved plan (after Terraform is initialized and AWS credentials are configured):

```bash
umask 077
export TF_VAR_github_repository=OWNER/REPO
export TF_VAR_github_owner_id=OWNER_ID
export TF_VAR_github_repository_id=REPOSITORY_ID
terraform -chdir=terraform plan -input=false -out=tfplan
terraform -chdir=terraform show -json tfplan > terraform/plan.json
make policy-test PLAN_JSON=terraform/plan.json
# After reviewing the plan and a passing gate:
terraform -chdir=terraform apply -input=false tfplan
```

The repository's Terraform backend is configured in [terraform/backend.tf](terraform/backend.tf). Confirm its account, Region, key, and workspace before any apply. The local HIPAA OSCAL catalog is a project crosswalk, not an official OSCAL publication or a compliance certification.
│   ├── outputs.tf
