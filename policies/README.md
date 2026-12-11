# Policy-as-Code

This policy suite evaluates AWS Terraform plans against the SOC 2 Trust Services Criteria. Each policy addresses a specific compliance gap and prevents proposed infrastructure changes that violate its defined security requirements.

## Policy Library

- **S3 Encryption at Rest**
  - File: `s3_encryption.rego`
  - Control: CC6.1
  - Gap: GAP-01
  - Severity: High
  - Remediation: Configure SSE-KMS using the workload customer-managed KMS key.

- **DynamoDB Encryption at Rest**
  - File: `dynamodb_encryption.rego`
  - Control: CC6.1
  - Gap: GAP-02
  - Severity: High
  - Remediation: Enable server-side encryption using the workload customer-managed KMS key.

- **S3 Transmission Security**
  - File: `s3_tls.rego`
  - Control: CC6.7
  - Gap: GAP-03
  - Severity: High
  - Remediation: Configure the uploads bucket policy to deny insecure transport.

- **Lambda Network Boundary**
  - File: `lambda_vpc.rego`
  - Control: CC6.6
  - Gap: GAP-05
  - Severity: High
  - Remediation: Attach Lambda to the designated private subnets and dedicated security group.

- **Lambda Least Privilege**
  - File: `lambda_iam.rego`
  - Control: CC6.3
  - Gap: GAP-07
  - Severity: High
  - Remediation: Restore the approved Lambda execution role permissions.

## Testing and Enforcement

- `opa check policies/` — Validate policy syntax.
- `opa test -v policies/` — Execute policy unit tests.
- `bash scripts/policy-gate.sh --workspace terraform` — Evaluate the saved Terraform plan using Conftest.

The gate returns a nonzero exit code when evaluation fails and generates a JSON report under `evidence/capstone/`.

## Verification Results

- Unit tests: 15/15 passed.
- Compliant plan: All five policies passed.
- Noncompliant plan: GAP-01 detected and plan rejected by the gate.
- Restored compliant plan: All five policies passed.

## Scope Limitations

- Required unresolved plan values may cause policy rejection.
- IAM validation covers the approved inline policy, not all effective permissions.
- VPC validation checks network placement, not routing or firewall effectiveness.
- S3 encryption validation checks default encryption, not individual object encryption overrides.

These policies validate specific technical requirements and do not establish comprehensive SOC 2 compliance.