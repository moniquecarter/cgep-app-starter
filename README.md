https://github.com/user-attachments/assets/43eeff00-be4a-4aeb-8b50-4a4b6fb79e9b

# Acme Health intake API: HIPAA-governed

CGE-P capstone. A fork of [`cgep-app-starter`](https://github.com/GRCEngClub/cgep-app-starter)
(the patient intake API: API Gateway, Lambda, DynamoDB, S3), hardened before its first
deploy and wrapped in a pipeline that proves, on every change, that it still meets the
**HIPAA Security Rule**.

| | |
|---|---|
| Framework | HIPAA Security Rule (45 CFR 164 Subpart C) |
| Region | us-east-2 (the only region the account's SCP allows) |
| Reasoning | [`WRITEUP.md`](WRITEUP.md) |
| Control map | [`COMPLIANCE.md`](COMPLIANCE.md) · [`oscal/`](oscal/) |
| Accepted risks | [`RISK-ACCEPTANCES.md`](RISK-ACCEPTANCES.md) |
| Starter docs | [`WORKLOAD.md`](WORKLOAD.md) · [`GAPS.md`](GAPS.md) · [`FRAMEWORKS.md`](FRAMEWORKS.md) |

## Layout

| Path | What |
|---|---|
| `terraform/` | The starter's workload with its 8 gaps closed in place, plus KMS, CloudTrail, the Object Lock evidence vault, a network ACL and the HIPAA tripwire (`detection.tf`: EventBridge → SNS → email). State in S3. |
| `bootstrap/` | Applied once by hand: state bucket, GitHub OIDC, the plan and deploy roles, account S3 public-access block. Outside the pipeline on purpose. |
| `policies/` | 7 HIPAA Rego policies, one per gap, with tests in `policies/tests/` |
| `scripts/` | `policy-gate.sh`, `capture-evidence.sh`, `verify-evidence.sh` |
| `.github/workflows/grc-gate.yml` | Plan → policy check → apply (main only) → sign → upload |
| `oscal/` | Trestle workspace: HIPAA catalog, profile, component definition. Checklist copy at `oscal/components/acme-health-intake.json` |

## Verify

**Without AWS access** (from the repo root):

```bash
opa test ./policies -v                      # 29 tests pass
(cd oscal && trestle validate -a)           # 4 x VALID
```

**The gate in history:**

- Green PR: [#4](https://github.com/moniquecarter/cgep-app-starter/pull/4), merged
- Red PR: [#5](https://github.com/moniquecarter/cgep-app-starter/pull/5) reintroduces
  GAP-07 (`s3:*`); the HIPAA policy gate fails and merging is blocked, for admins too

**Signed evidence** (needs read access to the vault, see below):

```bash
export AWS_DEFAULT_REGION=us-east-2
bash scripts/verify-evidence.sh 49022216453 --vault acme-health-intake-evidence-vault-f2492a66
```

Expected last line: `CHAIN INTACT for run 49022216453`. The script recomputes the
SHA-256, verifies the Cosign signature against the public Sigstore log (identity pinned
to this repository's `grc-gate.yml`) and checks that Object Lock retention is active.
Any later run ID from the Actions tab works the same way.

**Vault access.** The vault is private: bundles contain the Terraform plan, which holds
account details. Contact the repo owner for time-limited read-only access, or for a
live walkthrough of the verification.

## Deploying

Changes go through a pull request; the pipeline applies on merge to `main`. Applies
belong to the pipeline, not to a laptop.

## License

[MIT](LICENSE), as the starter.
