# Acme Health — Patient Intake API Compliance Architecture

## 1. Executive Summary

Acme Health's Patient Intake API is operational but has several security and compliance deficiencies. This initiative aims to make the system audit-defensible within 30 days while minimizing disruption to engineering operations.

SOC 2 Trust Services Criteria (TSC) will serve as the primary compliance framework, supporting enterprise customer assurance requirements. The proposed solution will strengthen security controls, automate compliance checks, and produce verifiable evidence of control implementation.

## 2. Scope and Control Coverage

The initial scope addresses five identified security deficiencies involving data protection, network security, and access management.

| Gap | SOC 2 | Planned remediation |
|---|---|---|
| GAP-01 | CC6.1 | Encrypt S3 uploads using customer-managed encryption keys. |
| GAP-02 | CC6.1 | Encrypt DynamoDB submissions using customer-managed encryption keys. |
| GAP-03 | CC6.7 | Require encrypted connections to the S3 uploads bucket. |
| GAP-05 | CC6.6 | Place the Lambda function within the existing private network. |
| GAP-07 | CC6.3 | Restrict application permissions to those necessary for operation. |

Each remediation will be implemented through Terraform and supported by automated policy checks to prevent noncompliant infrastructure changes.

## 3. Proposed Solution

The solution consists of four integrated layers:

- **Infrastructure:** Terraform will implement security controls, encryption, audit logging, and protected evidence storage.
- **Policy enforcement:** OPA and Conftest will evaluate proposed infrastructure changes against defined compliance requirements before deployment.
- **Deployment and evidence:** GitHub Actions will automate compliance checks, deployment, evidence signing, and evidence preservation.
- **Compliance documentation:** OSCAL will connect compliance requirements to their technical implementations and supporting evidence.

Together, these layers will incorporate compliance into the existing engineering workflow rather than introduce a separate manual review process.

## 4. Design Decisions

| Decision | Selection and rationale |
|---|---|
| AWS region | Retain `us-east-1` for consistency with the existing workload. |
| Account architecture | Use a single AWS sandbox account to reduce implementation and administrative complexity. |
| Evidence protection | Use S3 Object Lock in GOVERNANCE mode to protect evidence while allowing authorized administrative intervention. |
| Evidence retention | Retain evidence for 60 days to support verification and review. |
| Deployment approval | Deploy automatically following an approved, policy-compliant merge. |
| Control documentation | Use NIST SP 800-53 as the underlying OSCAL catalog, with explicit SOC 2 mappings. |

## 5. Success Criteria

The initiative will be considered successful when:

- The secured application remains functional.
- Automated compliance checks detect and block noncompliant changes.
- Compliant changes deploy successfully through the automated pipeline.
- Generated evidence can be independently verified for authenticity, integrity, and retention.
- Compliance documentation accurately connects implemented controls to supporting evidence.

## 6. Limitations and Residual Risks

S3 workload versioning, additional Lambda resilience and monitoring capabilities, and enhanced API protection are deferred to a subsequent implementation phase.

The single-account architecture provides less separation between the application and its compliance evidence. GOVERNANCE retention permits authorized bypass, while automatic deployment increases reliance on effective policy enforcement.

These limitations are proposed for stakeholder review and risk acceptance. The initial scope supports the 30-day delivery objective without claiming comprehensive SOC 2 compliance. All testing will use synthetic patient data.