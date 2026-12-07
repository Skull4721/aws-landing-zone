# aws-landing-zone

[![CI](https://github.com/Skull4721/aws-landing-zone/actions/workflows/ci.yml/badge.svg)](https://github.com/Skull4721/aws-landing-zone/actions/workflows/ci.yml)

A secure-by-default AWS account baseline in Terraform. It sets up the security and governance layer a cloud engineer puts in place **before** anyone deploys applications: identity guardrails, an audit trail nobody can quietly turn off, threat detection, configuration compliance, cost alerts and a locked-down network.

Everything is split into small, tested modules, wired together by a `dev` and a `prod` root module with different settings.

## The problem

A new AWS account is open by default: no audit trail beyond 90 days of event history, no MFA requirement, no alerting when someone uses the root user, no budget, and a default VPC with public subnets in every region. Teams usually fix this after something goes wrong. This repo makes the fixes repeatable: one `terraform apply` gives an account the baseline, and CI checks the code against security policy on every change.

## What gets deployed

| Module | What it sets up |
|---|---|
| [`baseline-iam`](modules/baseline-iam) | Password policy (14+ chars), MFA-enforcement group, MFA-only break-glass admin role, read-only auditor role, IAM Access Analyzer |
| [`logging`](modules/logging) | Multi-region CloudTrail with log file validation, KMS-encrypted versioned S3 log bucket (lifecycle to Glacier, TLS-only and SSE-KMS-only policy, access logging, public access blocked), CloudWatch Logs integration, CIS metric filters + alarms |
| [`detection`](modules/detection) | GuardDuty, Security Hub with AWS Foundational Security Best Practices, AWS Config recorder + delivery channel + managed rules, high-severity GuardDuty findings to SNS |
| [`account-guardrails`](modules/account-guardrails) | Account-level S3 public access block, EBS encryption by default, monthly budget with 80% / 100% / forecast emails, default VPC guidance |
| [`network`](modules/network) | VPC with public/private subnets in 2 AZs, optional NAT gateway (off by default), free S3 gateway endpoint, flow logs to encrypted CloudWatch Logs, default security group with no rules |
| [`alerting`](modules/alerting) | KMS-encrypted SNS topic for security alerts that only this account's CloudWatch alarms and EventBridge can publish to |

## Architecture

```mermaid
flowchart LR
    subgraph Account["AWS account (one per environment)"]
        direction LR
        subgraph IAM["baseline-iam"]
            PP[Password policy]
            MFA[MFA-enforced group]
            BG[Break-glass role<br/>MFA required]
            AUD[Auditor role<br/>MFA required]
            AA[IAM Access Analyzer]
        end

        subgraph LOG["logging"]
            CT[CloudTrail<br/>multi-region + validation]
            KMS[(KMS key<br/>rotation on)]
            S3[(Log bucket<br/>SSE-KMS, versioned,<br/>Glacier lifecycle)]
            S3A[(Access log bucket)]
            CWL[CloudWatch Logs<br/>/aws/cloudtrail]
            MF[CIS metric filters<br/>+ alarms]
        end

        subgraph DET["detection"]
            GD[GuardDuty]
            SH[Security Hub<br/>FSBP standard]
            CFG[AWS Config<br/>recorder + rules]
            EB[EventBridge rule<br/>severity >= 7]
        end

        subgraph NET["network"]
            VPC[VPC 2 AZs<br/>public + private]
            NAT[NAT gateway<br/>optional]
            FL[Flow logs]
        end

        subgraph GR["account-guardrails"]
            PAB[S3 account<br/>public access block]
            EBS[EBS encryption<br/>by default]
            BUD[Budget<br/>80% / 100%]
        end

        SNS[[alerting: encrypted<br/>SNS topic]]
    end

    CT --> S3
    CT --> CWL --> MF --> SNS
    S3 -- server access logs --> S3A
    KMS -. encrypts .-> S3 & CWL & FL
    CFG --> S3
    CFG --> SH
    GD --> SH
    GD --> EB --> SNS
    VPC --> FL --> KMS
    SNS --> Email((Security email))
    BUD --> Email2((Billing email))
```

How data flows: every API call in every region lands in CloudTrail, which writes encrypted, validated log files to S3 and streams the same events to CloudWatch Logs. Metric filters watch that stream for the CIS events and fire alarms into the encrypted SNS topic. GuardDuty and Config feed Security Hub; high-severity GuardDuty findings also go to the same SNS topic through EventBridge.

## Controls and why they matter

CIS references below are the ones AWS Security Hub lists for each control in its [CloudWatch controls documentation](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html). Other rows map to the general themes of the CIS AWS Foundations Benchmark and the identity, detection, infrastructure and data protection areas of the AWS Well-Architected Security pillar, without claiming a specific control number.

| Control | AWS service | Why it matters | Reference |
|---|---|---|---|
| Password policy: 14+ characters, all character classes, 24 remembered | IAM | Weak or reused passwords are the easiest way into a console | CIS IAM section; WA identity management |
| MFA-enforcement group (deny all but MFA setup until signed in with MFA) | IAM | A stolen password alone is not enough to do anything | CIS IAM section; WA identity management |
| Break-glass admin role that requires recent MFA, 1 h sessions | IAM / STS | Emergency access without standing admin users; every use is logged and alerted | WA identity management |
| Auditor role with `SecurityAudit` + `ViewOnlyAccess` | IAM | Auditors can review configuration without reading data | WA identity management (least privilege) |
| IAM Access Analyzer | IAM Access Analyzer | Finds buckets, keys and roles shared outside the account | WA identity management |
| Multi-region CloudTrail with log file validation and SSE-KMS | CloudTrail, KMS | Complete, tamper-evident audit trail, including regions nobody uses | CIS logging section; WA detection |
| Log bucket: versioning, TLS-only, SSE-KMS-only uploads, public access blocked, access logging, deletion denied in prod | S3 | Audit logs are evidence; they must not leak or disappear | CIS logging section; WA data protection |
| Lifecycle to Glacier, then expiry | S3 | Keeps long retention affordable | WA cost-aware security |
| Alarm: root user usage | CloudWatch Logs + Alarms | Root has no permission limits; any use should be explained | Security Hub CloudWatch.1 (CIS v1.2.0 3.3, v1.4.0 4.3) |
| Alarm: console sign-in without MFA | CloudWatch Logs + Alarms | Shows users who bypass the MFA policy | Security Hub CloudWatch.3 (CIS v1.2.0 3.2) |
| Alarm: IAM policy changes | CloudWatch Logs + Alarms | Privilege escalation usually starts with a policy change | Security Hub CloudWatch.4 (CIS v1.2.0 3.4, v1.4.0 4.4) |
| Alarm: CloudTrail configuration changes | CloudWatch Logs + Alarms | Attackers stop logging first | Security Hub CloudWatch.5 (CIS v1.2.0 3.5, v1.4.0 4.5) |
| Alarm: security group changes | CloudWatch Logs + Alarms | Catches someone opening a port to the internet | Security Hub CloudWatch.10 (CIS v1.2.0 3.10, v1.4.0 4.10) |
| GuardDuty, high-severity findings to SNS | GuardDuty, EventBridge | Managed threat detection on CloudTrail, VPC flow and DNS logs | WA detection |
| Security Hub with AWS Foundational Security Best Practices | Security Hub | Continuous scoring of hundreds of best-practice checks in one place | WA detection |
| Config rules: public S3 read, root MFA, encrypted volumes, restricted SSH, CloudTrail validation | AWS Config | Detects drift after deployment, not only at review time | WA detection / infrastructure protection |
| S3 account-level public access block | S3 | One switch that stops every bucket from becoming public | CIS storage section; WA data protection |
| EBS encryption by default | EC2 / EBS | New volumes and snapshots are encrypted without anyone remembering to | CIS storage section; WA data protection |
| Monthly budget with alerts at 80% and 100% (+ forecast) | AWS Budgets | Runaway cost (or a cryptominer) is noticed in days, not at month end | WA cost optimization |
| Default security group with no rules | VPC | Resources launched without a security group get no network access | CIS networking section; WA infrastructure protection |
| VPC flow logs to KMS-encrypted log group | VPC, CloudWatch Logs | Network evidence for investigations | CIS logging section; WA detection |
| Private subnets with no NAT by default; S3 gateway endpoint | VPC | No internet path unless one is chosen; S3 traffic stays private | WA infrastructure protection |

## Monthly cost estimate (approximate)

Prices are list prices for US East as published on the AWS pricing pages when this was written. Usage numbers are assumptions for a quiet personal account, not measurements. Check the pricing pages and your bill.

| Item | Price used | Dev assumption | Dev / month | Prod / month |
|---|---|---|---|---|
| KMS customer managed keys (2) | $1 per key-month; first 20,000 requests free | S3 Bucket Keys keep requests in the free tier | ~$2.00 | ~$2.00 |
| CloudTrail (first trail, management events) | First copy of management events free | One trail | $0 | $0 |
| CloudWatch Logs ingest + storage | $0.50/GB ingest, 5 GB/month free | < 1 GB of CloudTrail + flow logs | ~$0 | ~$0-1 |
| CloudWatch alarms (5) | $0.10 per alarm; 10 free | Within free tier | $0 | $0 |
| AWS Config | $0.003 per configuration item, $0.001 per rule evaluation | ~300 items, ~1,000 evaluations | ~$2 | ~$2-5 |
| Security Hub (FSBP) | $0.001 per check (first tier), 30-day free trial | ~1,000-2,000 checks | ~$1-2 | ~$2-4 |
| GuardDuty | $4 per million CloudTrail events, $1/GB flow/DNS logs, 30-day free trial | < 100k events, little traffic | < $1 | ~$1-2 |
| AWS Budgets | Budget alerts are free | One budget | $0 | $0 |
| S3 log storage | Small | < 1 GB | < $0.10 | < $1 |
| NAT gateway | $0.045/hour + $0.045/GB processed (AWS example price) | Off in dev | $0 | ~$33 + data |
| Public IPv4 for the NAT gateway | $0.005/hour | Off in dev | $0 | ~$3.65 |
| **Total** | | | **~$5-8** | **~$45-55** |

The NAT gateway is the only large item, which is why it is off in dev. KMS charges an extra $1 per key-month for the first two automatic rotations (after the first year). GuardDuty and Security Hub are free for the first 30 days in a new region.

Pricing sources: [KMS](https://aws.amazon.com/kms/pricing/), [CloudTrail](https://aws.amazon.com/cloudtrail/pricing/), [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/), [Config](https://aws.amazon.com/config/pricing/), [Security Hub](https://aws.amazon.com/security-hub/cspm/pricing/), [GuardDuty](https://aws.amazon.com/guardduty/pricing/), [Budgets](https://aws.amazon.com/aws-cost-management/aws-budgets/pricing/), [VPC](https://aws.amazon.com/vpc/pricing/).

## Try it without an AWS account (under 5 minutes)

Nothing below talks to AWS or needs credentials.

**Mac / Linux**

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest --cov                    # 52 policy and unit tests
python -m policy_checks .        # prints 0 findings for this repo

# If you have Terraform >= 1.11 installed:
cd modules/logging && terraform init && terraform test
```

**Windows (PowerShell)**

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pytest --cov
python -m policy_checks .

# With Terraform >= 1.11 installed (winget install Hashicorp.Terraform):
cd modules\logging; terraform init; terraform test
```

To see a policy check fail, change `block_public_acls = true` to `false` in `modules/logging/main.tf` and run `python -m policy_checks .` again.

## Deploy to a personal AWS account

> **Warning.** This creates real, billed resources. Set a budget alert **before** anything else (step 4 does that), deploy `dev` only, and run the teardown steps when you are done. Never use the root user for this: create an admin user or IAM Identity Center user with MFA first. Account-level settings (password policy, EBS default encryption, S3 account public access block, GuardDuty, Security Hub) are shared by everything in the account, so use an account that runs nothing else, and deploy each environment into its **own** account.

1. **Prerequisites**: Terraform >= 1.11, AWS CLI v2, credentials for an admin identity with MFA (`aws sts get-caller-identity` should work).

2. **Create the state bucket** (once per account; pick a unique name):

   ```bash
   BUCKET=tfstate-<your-account-id>-us-east-1
   aws s3api create-bucket --bucket "$BUCKET" --region us-east-1
   aws s3api put-bucket-versioning --bucket "$BUCKET" --versioning-configuration Status=Enabled
   aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
     BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
   ```

3. **Configure the environment**:

   ```bash
   cd environments/dev
   cp backend.hcl.example backend.hcl            # set bucket to $BUCKET
   cp terraform.tfvars.example terraform.tfvars  # set your email addresses
   terraform init -backend-config=backend.hcl
   ```

4. **Budget first**, so you are warned about cost before the rest exists:

   ```bash
   terraform apply -target=module.account_guardrails
   ```

5. **Everything else**:

   ```bash
   terraform plan -out=tfplan
   terraform apply tfplan
   ```

6. **Confirm the SNS email subscription** from the message AWS sends. Alarms are not delivered until you do.

7. **Use it**: add your IAM users to the `lz-dev-mfa-enforced` group, assume `lz-dev-security-auditor` with MFA for read-only reviews, and look at the Security Hub score after a few hours.

## Teardown

```bash
cd environments/dev
terraform destroy
```

- Dev sets `force_destroy = true` on the log buckets, so they are emptied and deleted.
- Prod does not: its log buckets keep their objects and a bucket policy denies log deletion (except to the break-glass role). Deleting a prod baseline is meant to be slow and deliberate.
- KMS keys are scheduled for deletion (7 days in dev, 30 in prod), not deleted at once.
- Destroy turns off GuardDuty, Security Hub and the Config recorder.
- Delete the state bucket last (empty all object versions first), and check the Billing console the next day.

## How the code is tested

| Layer | Tool | What it checks | Where it runs |
|---|---|---|---|
| Formatting | `terraform fmt -check` | Canonical HCL style | CI |
| Syntax and types | `terraform validate` on both environments | Every module wired correctly against the real AWS provider schema | CI |
| Behaviour | `terraform test` with `mock_provider "aws"` and `command = plan` (6 modules, 41 runs) | Security properties: log bucket blocks public access, trail is multi-region with validation, password length >= 14, NAT off by default, alarms point at SNS, input validation rejects bad values | CI |
| Lint | tflint + AWS ruleset | Unused declarations, naming, documented variables, invalid AWS values | CI |
| Security scan | checkov | Hundreds of built-in AWS checks; intentional skips are inline with a reason | CI and local |
| Repo policy | pytest + python-hcl2 (`policy_checks/`) | Every bucket has encryption, a full public access block and versioning; no 0.0.0.0/0 or ::/0 on port 22; KMS rotation; log groups encrypted with retention; no IAM access keys; every checkov skip has a reason; every module has a README and described, typed variables; reference integrity (undeclared vars/locals/resources, unused declarations, module inputs and outputs wired); dev/prod settings | CI and local |

The `policy_checks` package is plain Python: pure functions that take parsed HCL and return findings. Its unit tests use small HCL fixtures for each edge case (port ranges, `-1` protocol, IPv6, partial public access blocks, controls attached to the wrong bucket).

## Project layout

```text
modules/                  Terraform modules: account-guardrails, alerting, baseline-iam, detection, logging, network
environments/             dev and prod root configurations that use the modules
policy_checks/            Python static checks that read the Terraform code (HCL)
tests/                    pytest tests for the policy checks and the repo itself
.github/workflows/ci.yml  fmt, validate, terraform test, tflint, checkov and policy checks
```

## Design decisions and trade-offs

- **Small modules, root modules per environment.** Each module can be reused or tested alone. Environments differ only in arguments, which the pytest suite checks (dev: no NAT, force-destroy; prod: NAT, 365-day retention, deletion protection).
- **S3 backend with `use_lockfile = true`.** Terraform 1.11+ locks state with an S3 object, so no DynamoDB table is needed. The backend is a partial configuration so no account details are committed.
- **Customer managed KMS keys** for logs and SNS. CloudWatch alarms and EventBridge cannot publish to a topic using the AWS managed SNS key, and a customer key lets CloudTrail, CloudWatch Logs and Config share one audited key with a narrow policy.
- **"Deny non-KMS uploads" instead of "deny uploads without an encryption header".** The strict version breaks AWS services that rely on default bucket encryption. Default SSE-KMS already encrypts header-less uploads, so nothing lands unencrypted. CloudTrail digest files, which AWS writes with SSE-S3, are excluded by path.
- **Auditor role uses `SecurityAudit` + `ViewOnlyAccess`, not `ReadOnlyAccess`.** ReadOnlyAccess can read S3 objects and other data; an auditor does not need that.
- **Config uses a dedicated IAM role**, not the service-linked role, so `apply` does not fail in accounts where the service-linked role already exists.
- **Single NAT gateway when enabled.** About a third of the cost of one per AZ; the trade-off is that private subnets lose egress if that AZ fails. Per-AZ NAT is listed under later ideas.
- **Native Terraform tests use mocks and `plan` only**, so they run in CI without credentials. They check what Terraform will send to AWS, not what AWS does with it.

## Limitations

- **Not applied to a real AWS account.** Nothing has been deployed with `terraform apply`. Every push runs `terraform fmt`, `validate`, `terraform test` (mocked provider), tflint, checkov and the Python policy checks in CI, and all of them pass.
- **Single account, single region for regional services.** CloudTrail covers all regions, but GuardDuty, Security Hub, Config and EBS default encryption are only enabled in the deployment region. A multi-account setup would use AWS Organizations with delegated administrators, an organization trail, SCPs and a separate log archive account.
- Mocked tests cannot catch IAM policy mistakes that only AWS would reject at apply time.
- Default VPCs are documented, not deleted.
- The CIS alarm set is the five most important monitoring checks, not the full list (unauthorized API calls, NACL, route table, gateway and VPC changes are not included).

## Ideas for later

- AWS Organizations version: organization trail, delegated admin for GuardDuty / Security Hub / Config, SCPs that deny leaving the org or disabling CloudTrail.
- Remaining CIS monitoring alarms (CloudWatch.2, .6-.9, .11-.14), driven by the same map.
- S3 Object Lock (compliance mode) on the prod log bucket.
- Per-AZ NAT gateways as an option, and VPC interface endpoints for SSM.
- Cross-region replication of the log bucket.
- A `bootstrap/` stack that creates the state bucket with Terraform.

## License

MIT. See [LICENSE](LICENSE).
