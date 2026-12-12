# Risk Acceptances

Findings this system knowingly carries, and why. An accepted finding is not a closed
one: each entry names its compensating controls, an owner, and a date it gets looked at
again. Primary framework: **HIPAA Security Rule**.

**Source.** Prowler 5.43.0 IaC scan (`prowler iac`, Trivy 0.76.0 underneath) of the
hardened Terraform, 2026-12-12: 4 failed (all Low), 100 passed. Baseline scan of the
unmodified starter, same day: 16 failed (8 High, 4 Medium, 4 Low), 77 passed.

**How acceptances are enforced.** Each accepted finding has an inline ignore comment
directly above the resource, with an expiry date equal to the review date, for example
`#trivy:ignore:AWS-0066:exp:2027-03-12`. Trivy drops ignored findings from the report,
so the scan shows them as neither failed nor muted; this file is the record. When the
date passes, the finding comes back as FAIL on its own and the gate blocks until the
acceptance is reviewed and renewed, or the finding is fixed.

**Scoring.** Impact from the scanner severity (critical 5, high 4, medium 3, low 2).
Likelihood is analyst judgment, with the reason written down. Rating = likelihood × impact.

**Approval.** Single-maintainer sandbox: the owner is also the approver. In production
the security officer (HIPAA 164.308(a)(2)) signs each entry.

| ID | Check | Severity | Resource | Rating | Owner | Accepted | Review by |
|---|---|---|---|---|---|---|---|
| RA-001 | AWS-0066 Lambda without X-Ray tracing | Low | `aws_lambda_function.intake` | 1 × 2 = 2 | @moniquecarter | 2026-12-12 | 2027-03-12 |
| RA-002 | AWS-0089 S3 server access logging off | Low | `aws_s3_bucket.uploads`, `aws_s3_bucket.vault`, `aws_s3_bucket.state` (bootstrap) | 1 × 2 = 2 | @moniquecarter | 2026-12-12 | 2027-03-12 |
| RA-003 | AWS-0089 / AWS-0163 access logging off on the CloudTrail bucket | Low | `aws_s3_bucket.trail` | 1 × 2 = 2 | @moniquecarter | 2026-12-12 | 2027-03-12 |

---

## RA-001: Lambda without X-Ray tracing

**Finding.** The intake Lambda has no active X-Ray tracing (part of GAP-06).

**Why it isn't fixed.** The Lambda runs in private subnets with no route to the
internet (GAP-05). Sending traces would need an X-Ray interface endpoint, which bills
per hour per availability zone. Turning tracing on without the endpoint would pass the
scan, but no trace would ever arrive: a control on paper only, so it was not done.

**Compensating controls.**
- API Gateway access logs: one record per request with request ID, time, source IP,
  route, status and latency (GAP-08).
- Lambda logs in an encrypted log group, kept 365 days.
- VPC flow logs for every network interface, including the Lambda's.
- Reserved concurrency and a dead-letter queue (the rest of GAP-06).

**Residual risk.** Slower diagnosis of latency or failures across services. No effect on
confidentiality or integrity of PHI. Likelihood 1: the function makes two calls.

**Exit criteria.** Add the X-Ray interface endpoint when the workload gains more
services or a latency objective that needs tracing.

**Mappings.** HIPAA 164.312(b) · NIST 800-53 AU-12, SI-4

---

## RA-002: S3 server access logging off on the uploads and evidence vault buckets

**Finding.** The uploads bucket and the evidence vault have no S3 server access logging
(Trivy AWS-0089). The vault and the Terraform state bucket (`bootstrap/`) were added to this
acceptance on 2026-12-12.

**Why it isn't fixed: covered by a stronger control.** Access to all three buckets is recorded by
CloudTrail **data events** for every object read and write
(`hardening-cloudtrail.tf`). Data events carry the caller's IAM identity, are encrypted
with Acme's key, and are protected by log file validation. S3 server access logs are
best-effort, have no reliable identity, and AWS does not allow a customer-managed key on
their target bucket. The scanner only recognizes the S3 setting, so it keeps reporting
the finding: a scanner limitation, not an open risk.

**Compensating controls.** CloudTrail data events (above); bucket policy denying non-TLS
requests (GAP-03); public-access block; versioning (GAP-04).

**Residual risk.** None beyond the trail's own limits (delivery within minutes, not
real time). Object names contain a random `submission_id`, not patient data.

**Exit criteria.** Re-evaluate if CloudTrail data events are ever reduced or removed.

**Mappings.** HIPAA 164.312(b), 164.308(a)(1)(ii)(D) · NIST 800-53 AU-2, AU-12

---

## RA-003: Access logging off on the CloudTrail bucket

**Finding.** The bucket that stores the CloudTrail log files has no S3 server access
logging (Trivy AWS-0089, AWS-0163).

**Why it isn't fixed.** Logging the log bucket moves the gap to another bucket. AWS
requires that bucket to use SSE-S3, not a customer-managed key, which would trade two
Low findings for a new High one (AWS-0132) plus another AWS-0089 on the new bucket.

**Compensating controls.**
- CloudTrail log file validation: hourly signed digest files make any change to,
  or deletion of, a log file detectable (`aws cloudtrail validate-logs`).
- Bucket policy: only Acme's trail may write, only under `AWSLogs/<account>/`; no
  request without TLS.
- Versioning, public-access block, encryption with Acme's key.
- The same events are also delivered to an encrypted CloudWatch log group.

**Residual risk.** Reads of the log files themselves are not individually recorded.
Likelihood 1: no workload identity has access to the bucket.

**Exit criteria.** Move the trail to a separate log-archive account with Object Lock
when Acme moves beyond a single account.

**Mappings.** HIPAA 164.312(b), 164.312(c)(1) · NIST 800-53 AU-9, AU-10

---

## History

| Date | Change |
|---|---|
| 2026-12-12 | RA-001 to RA-003 accepted after hardening the starter (16 → 4 Low findings). |
