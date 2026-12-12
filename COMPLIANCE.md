# Compliance map: HIPAA Security Rule

How each HIPAA Security Rule standard this system claims is met: in code, in policy, and
in evidence. Machine-readable version: `oscal/components/acme-health-intake.json`
(trestle-validated; same content as `oscal/component-definitions/acme-health-intake/`).

**Primary framework:** HIPAA Security Rule, 45 CFR Part 164 Subpart C. Guidance: NIST
SP 800-66 Rev. 2. Secondary mapping: NIST SP 800-53 Rev. 5.

**Evidence for every row:** signed bundle of main run `49022216453`,
`s3://acme-health-intake-evidence-vault-f2492a66/runs/49022216453/`
(`scripts/verify-evidence.sh 49022216453` → `CHAIN INTACT`). Every later run on `main`
produces the same kind of bundle.

| HIPAA | Standard | Status | Terraform (what does it) | Policy gate (what keeps it) | Gap | 800-53 |
|---|---|---|---|---|---|---|
| 164.312(a)(2)(iv) | Encryption and decryption | Implemented | `aws_kms_key.phi` (rotation); SSE-KMS on uploads, vault, trail; DynamoDB SSE with CMK; CMK on DLQ and all log groups | `hipaa_312a2iv_s3_cmk`, `hipaa_312a2iv_dynamodb_cmk` | 01, 02 | SC-28, SC-12 |
| 164.312(e)(1) | Transmission security | Implemented | TLS-only bucket policies; Lambda `vpc_config` in private subnets; S3 + DynamoDB gateway endpoints; security group (HTTPS to endpoints only); `aws_default_network_acl.main` | `hipaa_312e1_s3_tls_only`, `hipaa_312e1_lambda_in_vpc` | 03, 05 | SC-8, SC-7 |
| 164.308(a)(7) | Contingency plan | Implemented | Versioning on uploads and vault; DynamoDB point-in-time recovery | `hipaa_308a7_s3_versioning` | 04 | CP-9 |
| 164.312(a)(1) | Access control | Implemented | Least-privilege Lambda role (`aws_iam_policy_document.lambda_inline`); pipeline roles split plan / deploy (`bootstrap/oidc.tf`); account S3 public-access block (`bootstrap/account.tf`) | `hipaa_312a1_iam_least_privilege` | 07 | AC-6, AC-3 |
| 164.312(b) | Audit controls | Implemented | CloudTrail (multi-region, log file validation, CMK, data events on uploads, vault, state); API access logs; VPC flow logs; Lambda logs; all 365 days; API throttling; **HIPAA tripwire** (`aws_cloudwatch_event_rule.hipaa_tripwire` → CMK-encrypted SNS → email) | `hipaa_312b_api_logging_throttling` | 08 | AU-2, AU-12, AU-9 |
| 164.312(c)(1) | Integrity | Implemented | Evidence vault with Object Lock (GOVERNANCE, 90 days) and break-glass policy; Cosign signing; CloudTrail log file validation | Pipeline: evidence signed on every run | – | SI-7, AU-9, AU-10 |
| 164.312(d) | Person or entity authentication | **Partial** | GitHub OIDC, no stored keys in GitHub | – | – | IA-2, IA-5 |
| 164.308(a)(1) | Security management process | **Partial** | Required policy gate on every change; HIPAA tripwire for out-of-band changes (activity review, 164.308(a)(1)(ii)(D)); reserved concurrency + DLQ | Branch protection: `grc-gate` required, no bypass | 06 | CA-7, CM-3, SI-4 |
| 164.316(b)(2)(i) | Documentation: time limit | **Partial** | Object Lock 90 days; logs 365 days | – | – | AU-11 |

## Why three are partial

- **164.312(d):** the administrator still uses a long-lived IAM user access key with
  AdministratorAccess. Next: IAM Identity Center with MFA.
- **164.308(a)(1):** X-Ray tracing is off (RA-001); the DLQ only covers asynchronous
  invocations, and API Gateway calls the Lambda synchronously.
- **164.316(b)(2)(i):** HIPAA requires 6 years for required documentation; the sandbox
  vault keeps evidence 90 days. Production: COMPLIANCE mode, 6 years, separate account.

## Accepted risks

See `RISK-ACCEPTANCES.md`: RA-001 (X-Ray), RA-002 (S3 server access logging on uploads,
vault and state buckets; CloudTrail data events instead), RA-003 (access logging on the
CloudTrail bucket). All Low, reviewed by 2027-03-12; their scanner ignores expire that day.

## Scan history

| Scan | Scope | Result |
|---|---|---|
| Prowler IaC, unmodified starter | Code | 16 failed (8 High), 77 passed |
| Prowler IaC, hardened | Code | 4 failed (Low), 100 passed |
| Prowler IaC, with acceptances | Code | 0 failed, 100 passed |
| Prowler `hipaa_aws`, live, us-east-2 | Deployed account | 29 FAIL, 107 PASS |
| Same, after network ACL + account public-access block | Deployed account | 27 FAIL, 105 PASS, no new failures |

The remaining live findings are account-level (admin user, IAM password policy, CIS
CloudWatch alarms), already accepted (RA-002, RA-003), by design (data events on the
three PHI/evidence/state buckets, not every bucket), or resources from earlier labs that
are not part of this system. See `WRITEUP.md`.
