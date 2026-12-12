# Acme Health: GRC Engineering Capstone Write-up

## Primary framework

The primary framework for this system is the **HIPAA Security Rule (45 CFR Part 164,
Subpart C)**. The intake API collects ePHI from patients before their first visit, so
HIPAA is not a choice Acme makes; it is the obligation the system already carries, and
every gap in `GAPS.md` is a Security Rule failure first (encryption, transmission
security, access control, audit controls, contingency). SOC 2 would describe the same
controls through an attestation Acme might want later, and CMMC Level 2 only matters for
a federal pilot that does not exist yet; both can be mapped onto the HIPAA controls
built here, not the other way round.

Every Rego policy cites a HIPAA section in its metadata and deny message, and the OSCAL
component's `control-implementation.source` points at a HIPAA catalog. NIST does not
publish an official OSCAL catalog for HIPAA, so `oscal/catalogs/hipaa-security-rule/`
is a minimal catalog of the 9 standards this system claims, citing 45 CFR 164 and
NIST SP 800-66 Rev. 2 (the implementation guidance `FRAMEWORKS.md` recommends).
NIST SP 800-53 Rev. 5 appears only as a secondary mapping in OSCAL props.

## Control coverage

All 8 starter gaps are closed in Terraform. Seven are also enforced by a Rego policy, so
a change that reintroduces them is blocked before apply.

| Gap | HIPAA control | Closed in Terraform | Enforced by policy |
|---|---|---|---|
| GAP-01 S3 without CMK | 164.312(a)(2)(iv) | `aws_kms_key.phi` (rotation on) + SSE-KMS with bucket key on every bucket | `hipaa_312a2iv_s3_cmk` |
| GAP-02 DynamoDB without CMK | 164.312(a)(2)(iv) | `server_side_encryption` with the same key; plus point-in-time recovery | `hipaa_312a2iv_dynamodb_cmk` |
| GAP-03 no TLS-only rule | 164.312(e)(1) | Bucket policy denies `aws:SecureTransport = false` on every bucket | `hipaa_312e1_s3_tls_only` |
| GAP-04 no versioning | 164.308(a)(7) | Versioning on uploads, vault, trail and state buckets | `hipaa_308a7_s3_versioning` |
| GAP-05 Lambda outside VPC | 164.312(e)(1) | Lambda in private subnets with no internet route; S3 and DynamoDB gateway endpoints; security group with HTTPS egress to the endpoints only | `hipaa_312e1_lambda_in_vpc` |
| GAP-06 no concurrency limit, DLQ, tracing | 164.308(a)(1) | Reserved concurrency 5; encrypted SQS dead-letter queue. X-Ray accepted as RA-001 | Terraform only (see below) |
| GAP-07 `s3:*`, `dynamodb:*` | 164.312(a)(1) | Lambda role limited to `dynamodb:PutItem`, `s3:PutObject` on `uploads/*`, `sqs:SendMessage`, and the key only via S3, DynamoDB and SQS | `hipaa_312a1_iam_least_privilege` |
| GAP-08 no API logs, no throttling | 164.312(b) | JSON access logs (no request body, so no PHI in logs) to a CMK-encrypted log group, 365 days; throttling 10 rps, burst 20 | `hipaa_312b_api_logging_throttling` |

The baseline adds what the brief requires around the workload: a multi-region CloudTrail
with log file validation, CMK encryption, CloudWatch delivery and S3 data events on the
uploads bucket, the evidence vault and the Terraform state bucket; VPC flow logs; and the
Object Lock evidence vault. `COMPLIANCE.md` maps each HIPAA control to its resources,
policies and evidence.

## Design decisions

**Hardened before the first deploy.** The brief's Step 0 says to deploy the starter as
is. A Prowler IaC scan of the unmodified starter found 16 failed checks, 8 of them High,
on a workload that handles PHI. Deploying something known to be non-compliant would have
contradicted the control I was building, so the unhardened starter was never deployed.
The deploy gate was met on the hardened version: 51 resources, smoke test
`status: received`. The scan history is the record: 16 failed / 77 passed on the starter,
4 Low after hardening, 0 after three documented acceptances.

**Region: us-east-2.** Before any deploy I ran `aws iam simulate-principal-policy` for
the actions the Terraform needs. The account's AWS Organizations SCP denies every region
except us-east-2, so the starter's default of us-east-1 would have failed halfway
through an apply. I treat the SCP as an inherited data-residency control: PHI cannot be
created outside one region, even by mistake.

**Object Lock: GOVERNANCE, 90 days.** COMPLIANCE mode is the stronger tamper-resistance
claim (nobody, not even root, can delete before retention ends). For a 30-day sandbox I
chose GOVERNANCE, because a mistaken object can be removed and the account can be torn
down after grading. I narrowed the gap with the bucket policy: only the named break-glass
admin user and the account root may bypass retention or delete the bucket; the pipeline
roles can write evidence but never bypass, and every attempt is a CloudTrail data event.
Retention is 90 days, not the course example's 1 day, because the grader checks that
retention is still active after a 5-7 business day review. In production: COMPLIANCE
mode with 6-year retention (164.316(b)(2)(i)).

**Apply on merge, behind a mandatory gate.** Pull requests run plan and the HIPAA policy
gate with a read-only role and never apply. A push to `main` runs the same gate and
applies only if it passed, then smoke-tests the live API. Branch protection makes
`grc-gate` a required check with no bypass, including for admins: my first red PR
showed the rule only applied to non-admins until I changed it. I chose automatic apply
over a manual approval step because the gate is the approval: a human reviewing a plan
adds less than seven policies that never get tired, and "without slowing engineering
down" is in the CTO's brief.

**Two pipeline roles, outside the pipeline's reach.** GitHub OIDC replaces stored AWS
keys. The plan role (pull requests only) has ReadOnlyAccess, which does not include
`kms:Decrypt`, so it cannot read PHI. The deploy role (main only) has PowerUserAccess
plus IAM limited to roles named `acme-health-intake-*`, and an explicit deny on changing
either pipeline role. Both roles, the OIDC trust and the state bucket live in
`bootstrap/`, applied by hand: the pipeline cannot change its own permissions.

**Single account.** The brief allows it for 30 days. The cost is that a compromise of
this account could reach the vault; Object Lock and the break-glass policy limit what
such a compromise could rewrite. In production the vault belongs in a separate evidence
account.

**Terraform vs policy split.** Every gap is closed in Terraform, because the system
should be correct whether or not a check runs. Policy is the second line: it keeps a gap
from coming back. GAP-06 is Terraform-only: reserved concurrency and a DLQ are
availability settings whose right values depend on load, and a policy that demands
"some number" adds little; it is documented instead. Two policy design choices matter:

- **Fail closed.** On a fresh plan, a `jsonencode()` policy that references resources
  not yet created is unknown, so no policy can read it. The TLS-only and IAM policies
  deny when they cannot verify, rather than pass. To keep my own code verifiable, I
  rewrote the 3 IAM and 3 bucket policies as `aws_iam_policy_document`, whose
  statements are constants in the plan (`terraform plan`: no changes).
- **Real gaps, not tags.** Each policy has passing and failing fixtures built from the
  starter's actual mistakes (29 tests). The red PR reintroduced GAP-07 exactly as the
  starter had it, and the gate named the control:
  `[HIPAA 164.312(a)(1)] ... allows wildcard action "s3:*" (GAP-07)`.

**Accepted risks** are in `RISK-ACCEPTANCES.md`, each with compensating controls, owner,
review date, and an inline scanner ignore that expires on that date, so the finding
returns on its own: RA-001 X-Ray (would need a paid VPC endpoint; turning tracing on
without it would pass the scan while no trace ever arrived), RA-002 S3 server access
logging on the uploads, vault and state buckets (CloudTrail data events are the stronger
control), RA-003 access logging on the CloudTrail bucket (log-of-logs recursion; log file
validation instead).

## How the pipeline produces evidence

Every run of `.github/workflows/grc-gate.yml`, green or red:

1. `opa test ./policies` (29 tests) and `trestle validate` on the OSCAL files
2. `terraform plan` against the shared S3 state; output goes into the evidence bundle,
   the public log shows only the summary line, and the AWS account ID is masked
3. `scripts/policy-gate.sh`: Conftest runs all seven HIPAA policies on `plan.json`;
   a missing plan is a failure
4. On `main` only, and only if step 3 passed: `terraform apply`, then a smoke test
   against the live API
5. `scripts/capture-evidence.sh`: the evidence (manifest with every step's outcome,
   plan, gate results, apply summary, smoke test, tool versions) is bundled, hashed
   with SHA-256, signed keyless with Cosign using the workflow's GitHub OIDC identity
   (recorded in the public Sigstore transparency log), and uploaded to
   `s3://acme-health-intake-evidence-vault-f2492a66/runs/<run_id>/`, where Object Lock
   retains it on arrival

Runs an assessor can follow:

| Run | What it shows |
|---|---|
| `49022053595` (PR #4) | First green PR: gate passed, nothing applied, evidence signed |
| `49022216453` (main, after PR #4) | Full chain: gate, apply, smoke test, sign, vault. `scripts/verify-evidence.sh 49022216453` printed `CHAIN INTACT`. The OSCAL evidence links point here |
| `49023226566` (PR #5, red) | GAP-07 reintroduced; the policy gate failed, apply was skipped, the failed run's evidence was still signed and stored; "Merging is blocked" |
| `49030162736` (main, after PR #7) | A fix found by a live scan, deployed by the pipeline, smoke test passed |

`scripts/verify-evidence.sh <run_id>` runs the three checks: SHA-256 recompute, Cosign
signature against Sigstore with the identity pinned to this repository's `grc-gate.yml`
(stricter than the lab's `.*`), and Object Lock retention still active.

## How violations are detected

The gate stops a non-compliant change before it is deployed, but only for changes that
go through the pipeline. Someone with console or CLI access can still weaken a control
directly. `terraform/detection.tf` closes that path with an active HIPAA tripwire
(164.308(a)(1)(ii)(D) information system activity review, 164.312(b) audit controls):

- An **EventBridge rule** watches the CloudTrail event stream for calls that weaken a
  PHI or audit control: encryption, bucket policy, ACL, public-access block, versioning
  or Object Lock changes on the uploads, vault, CloudTrail and state buckets; disabling,
  scheduling deletion of, or changing the policy of the PHI key; stopping, deleting or
  reconfiguring the trail.
- Changes made by the **deploy role are excluded**: they already passed the policy gate
  and are in the signed evidence. Anything else touching these controls is drift or
  tampering by definition, so the rule does not alert on routine deploys.
- The alert goes to a **CMK-encrypted SNS topic** and from there by email within about
  a minute, naming the API call, the bucket, the caller and the source IP. The address
  is a GitHub secret (`ALERT_EMAIL`), not in the repo.
- **Tested 2026-12-12:** a harmless out-of-band call (re-applying the same
  public-access block to the uploads bucket as the admin user) produced the alert
  email within minutes. The pipeline deploy just before it (main run `49038169163`)
  changed the PHI key's policy, one of the watched events, and did not match: the
  rule's CloudWatch metrics show exactly 1 matched event, 1 delivery, 0 failures.

Same idea as a KQL tripwire on the Azure Activity Log, built from AWS-native parts and
deployed by the same governed pipeline.

## Trade-offs and what I'd do with another sprint

**Code compliant is not the same as account compliant.** After the pipeline was green I
ran Prowler's HIPAA framework against the live account (`prowler aws --compliance
hipaa_aws -f us-east-2`): 29 FAIL, 107 PASS. Two were real gaps that no IaC scan could
see: the starter VPC's default network ACL allowed every port both ways, and the account
had no S3 public-access block. I fixed both; the network ACL went through the pipeline
and the smoke test proved the Lambda still worked with stateless rules (HTTPS out,
ephemeral replies in). The rescan showed 27 FAIL with no new failures. The rest are
account-level (below) or leftovers from earlier labs. Next sprint: run this live scan on
a schedule and gate on new findings, the way drift detection works.

**Scanners have blind spots.** The baseline Prowler IaC scan missed GAP-03 and GAP-05
entirely and caught only parts of GAP-06, 07 and 08. That is the argument for owning
the policies instead of relying on an off-the-shelf scanner.

**One key for all PHI.** A single CMK keeps the key policy simple and every use visible
in one place; separate keys per data store would limit the blast radius of a key policy
mistake at about $1 per key per month. I'd split them when a second team gets access.

**The DLQ has limited effect.** API Gateway invokes the Lambda synchronously, so errors
return to the caller and the DLQ only catches asynchronous invocations. It is there for
correctness if the invocation model changes, not as a reliability claim.

**Admin access.** The pipeline uses short-lived OIDC credentials, but I still deploy the
bootstrap with a long-lived IAM user access key, and that user has AdministratorAccess
(a Critical finding in the live scan). Next: IAM Identity Center with MFA and a
permission set, then remove the access keys. OSCAL marks 164.312(d) as partial for this
reason.

## What I didn't get to

- **X-Ray tracing** (RA-001) and **WAF**: AWS WAF does not support API Gateway HTTP APIs;
  throttling is the substitute.
- **Separate evidence account and COMPLIANCE mode** with 6-year retention.
- **IAM Identity Center** for human access (above).
- **Account-level findings from the live scan**: IAM password policy (6 checks, only
  relevant for console users), CIS CloudWatch alarms for network changes, failed logins
  and root use (6 checks), and CloudTrail data events on every bucket rather than the
  three that hold PHI, evidence and state.
- **Cleanup of earlier lab resources** in the same account, which account for several
  live-scan findings and are not part of this system.
- **Workflow actions on Node 24**: every action is pinned to a full commit SHA (with
  the release tag in a comment), and no `${{ }}` value is interpolated into a shell
  script; all of them reach the script as environment variables. The pinned majors
  (`checkout@v4`, `configure-aws-credentials@v4`, `setup-terraform@v3`) still target
  the deprecated Node 20; moving to the next majors is a version bump plus a re-pin.
- **Remediation, not just detection**: the tripwire alerts a human; it does not revert.
  Next: re-run the pipeline on alert so `main` is re-applied over the drift.
- **Deployed-state tests** (`terraform test` or post-deploy assertions beyond the smoke
  test), and the Checkov findings on S3 lifecycle rules and event notifications.
