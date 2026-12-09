# AWS SAA-C03 Local 1:1 Simulator — IAM, Accounts, Organizations & Governance

A self-contained, zero-cost local replica of the AWS services covered in Adrian Cantrill's **AWS Certified Solutions Architect Associate (SAA-C03)** *IAM, Accounts & AWS Organizations* section, complete with an AWS Management Console Web UI, a local `aws-sim` CLI, a live Policy Evaluation Trace Debugger, 7 Guided Demo Labs, and a 20-question Section Quiz.

## Quick Start

1. **Install dependencies** (already done if cloned/initialized):
   ```powershell
   npm install
   ```
2. **Start both the Backend API (`:3001`) and AWS Console Web UI (`:5173`)**:
   ```powershell
   npm run dev
   ```
   Open [http://localhost:5173](http://localhost:5173) in your browser.

3. **Run the local CLI** (shares live JSON state in `data/state.json`):
   ```powershell
   npm run cli -- sts get-caller-identity --trace
   npm run cli -- s3 ls --user alice --trace
   npm run cli -- iam attach-user-policy --user-name alice --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
   npm run cli -- ec2 run-instances --name web1 --role-arn arn:aws:iam::111111111111:role/AdminEscalationRole --user alice --trace
   ```

4. **Run the automated verification test suite & production build**:
   ```powershell
   npm test
   npm run build
   ```

## Lecture-to-Feature Mapping

| Lecture / Demo | Simulated Feature |
|---|---|
| IAM Identity Policies & Users/ARNs | Real JSON policy engine (Explicit Deny > Allow > Implicit Deny), Policy Variables (`${aws:username}`), Conditions (`aws:RequestedRegion`, `aws:MultiFactorAuthPresent`, `aws:SourceIp` CIDR), ARN Anatomy Playground |
| [DEMO] Simple Identity Permissions | `IAM` Console + `S3` test target + live Policy Trace Debugger + Lab 1 |
| IAM Groups & [DEMO] Permissions control | `IAM -> Groups`, policy inheritance, group-nesting rejection, Group-as-Principal rejection + Lab 2 |
| IAM Roles - The Tech / When to use Roles | Trust Policy vs Permissions Policy, STS `AssumeRole` (`ASIA...` temp creds), `sts:ExternalId`, EC2 IMDSv2 (`169.254.169.254`), Web Identity Federation |
| Service-linked Roles & PassRole | `iam:PassRole` checks on `ec2:RunInstances` & `lambda:CreateFunction`, immutable `/aws-service-role/...` SLRs exempt from SCPs + Lab 3 |
| AWS Organizations & [DEMO] | Multi-account OU hierarchy (max depth 5), `CreateAccount` auto-provisioning `OrganizationAccountAccessRole`, Switch Role, Consolidated Billing + Lab 4 |
| Service Control Policies (SCPs) & [DEMO] | `Root -> OU -> Account` intersection evaluator, `FullAWSAccess` traps, Member Root User enforcement, Management Account exemption + Lab 5 |
| CloudWatch Logs & CloudTrail / Org Trail [DEMO] | 90-day Management Event History, S3 Data Events on Trails, Organizational Trails delivering to S3 (`AWSLogs/...`) & CloudWatch Logs, Metric Filters (`{ $.errorCode = "AccessDenied" }`) & Alarms + Lab 6 |
| AWS Control Tower 101 | Landing Zone setup (Security OU: Log Archive & Audit, Sandbox OU), Account Factory, Preventive (SCP) / Detective (Config) / Proactive (CFN Hook) Guardrails + Lab 7 |
| IAM & Orgs Section Quiz | 20 SAA-C03 scenario questions with topic filtering & explanations |
