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

1. **Terraform:** Run `terraform -chdir=terraform fmt -check -recursive`. The workflow's successful **Plan** step also runs `init`, `validate`, and a credentialless offline plan.

2. **Policies:** Run `make policy-test`. It tests all six implemented policies with unit tests, a compliant fixture, and regression cases. In PRs, only GAP-04 is evaluated against the offline Terraform plan; the other policies are tested against fixtures. For a reviewed saved plan, export its JSON and run `make policy-test PLAN_JSON=terraform/plan.json`.
3. **OSCAL:** Follow the traceability chain through the [HIPAA crosswalk](oscal/catalogs/hipaa-security-rule.json), [profile](oscal/profiles/cge-p-minimum.json), and [component](oscal/components/acme-health-intake.json). The crosswalk is project-maintained, not an official HIPAA catalog; see [WRITEUP.md](WRITEUP.md) for validation status.
4. **Workflow and PRs:** Review [grc-gate.yml](.github/workflows/grc-gate.yml). Confirm `pull-request-check` passed and `pr-evidence-collector` actually ran and passed; a skipped or neutral collector is not evidence. Require both checks on `main`. Confirm the repo history contains a merged green PR and a separate PR blocked specifically by GAP-04.
5. **Live evidence:** After an approved deployment, use `scripts/capture-evidence.sh` and `scripts/verify-evidence.sh`. Check the Actions run summary for the prefix and receipt version, then verify the signed bundle in S3. Never upload Terraform state, raw plans, credentials, or patient data. Current implementation and live-verification gaps are documented in [WRITEUP.md](WRITEUP.md).
