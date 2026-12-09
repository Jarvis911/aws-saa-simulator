import { AwsState, EvaluationTrace } from './types';

export interface LabStepStatus {
  id: string;
  title: string;
  instruction: string;
  targetPage: string;
  passed: boolean;
  detail: string;
}

export interface LabDefinition {
  id: string;
  title: string;
  lectureRef: string;
  description: string;
  steps: Array<{
    id: string;
    title: string;
    instruction: string;
    targetPage: string;
    check: (state: AwsState, traces: EvaluationTrace[]) => { passed: boolean; detail: string };
  }>;
}

export interface LabStatus {
  id: string;
  title: string;
  lectureRef: string;
  description: string;
  completedCount: number;
  totalCount: number;
  steps: LabStepStatus[];
}

export const LAB_DEFINITIONS: LabDefinition[] = [
  {
    id: 'lab-1-iam-identity',
    title: 'Lab 1: Simple Identity Permissions, ARNs & Explicit Deny',
    lectureRef: 'IAM Identity Policies, Users & ARNs, [DEMO] Simple Identity Permissions',
    description:
      'Practice creating IAM users, observing Implicit Deny, granting S3 permissions, and verifying Explicit Deny overrides Allow.',
    steps: [
      {
        id: 'l1-s1',
        title: 'Create a new IAM User (or inspect "alice")',
        instruction: 'Go to IAM -> Users and create an IAM user (e.g. "bob") or verify "alice" exists.',
        targetPage: 'iam',
        check: (state) => {
          const users = Object.values(state.accounts).flatMap((a) => Object.values(a.iam.users));
          const custom = users.filter((u) => u.userName !== 'alice');
          return custom.length > 0
            ? { passed: true, detail: `Created IAM user(s): ${custom.map((u) => u.userName).join(', ')}` }
            : { passed: false, detail: 'Create at least one new IAM user in IAM -> Users (while signed in as Root or an Admin).' };
        },
      },
      {
        id: 'l1-s2',
        title: 'Observe Implicit Deny as an unprivileged IAM User',
        instruction: 'Switch your active identity to an IAM user with no S3 permissions and try listing S3 buckets.',
        targetPage: 'services',
        check: (_state, traces) => {
          const hit = traces.find(
            (t) => t.requestContext.principalType === 'iam-user' && t.service === 's3' && t.decision === 'IMPLICIT_DENY'
          );
          return hit
            ? { passed: true, detail: `Observed Implicit Deny for ${hit.requestContext.userName} on ${hit.action}.` }
            : { passed: false, detail: 'Switch to an unprivileged IAM user and attempt S3 ListBuckets.' };
        },
      },
      {
        id: 'l1-s3',
        title: 'Grant S3 Read permission & verify Allow',
        instruction: 'Switch back to Root/Admin, attach AmazonS3ReadOnlyAccess (or an inline policy) to your user, then switch back and list S3 buckets.',
        targetPage: 'iam',
        check: (_state, traces) => {
          const hit = traces.find(
            (t) => t.requestContext.principalType === 'iam-user' && t.service === 's3' && t.decision === 'ALLOW'
          );
          return hit
            ? { passed: true, detail: `IAM user ${hit.requestContext.userName} succeeded on ${hit.action}!` }
            : { passed: false, detail: 'Attach an S3 policy to the IAM user and succeed on an S3 operation.' };
        },
      },
      {
        id: 'l1-s4',
        title: 'Test Explicit Deny overriding Allow',
        instruction: 'Add an inline Deny statement (or test in Policy Simulator) for an action that is also Allowed, and observe EXPLICIT_DENY.',
        targetPage: 'iam',
        check: (_state, traces) => {
          const hit = traces.find(
            (t) => t.decision === 'EXPLICIT_DENY' && t.deniedByLayer === 'IDENTITY'
          );
          return hit
            ? { passed: true, detail: `Verified Explicit Deny overriding Allow on ${hit.action}.` }
            : { passed: false, detail: 'Trigger an Explicit Deny in Identity Policy (via inline policy or action).' };
        },
      },
    ],
  },
  {
    id: 'lab-2-iam-groups',
    title: 'Lab 2: Permissions Control using IAM Groups',
    lectureRef: 'IAM Groups & [DEMO] Permissions control using IAM Groups',
    description:
      'Use IAM Groups to manage permissions at scale, and verify AWS group constraints (no nesting, cannot be a Principal).',
    steps: [
      {
        id: 'l2-s1',
        title: 'Create an IAM Group & attach a managed policy',
        instruction: 'In IAM -> Groups, create a group (e.g. "Devs" or "S3Admins") and attach a managed policy like AmazonS3FullAccess.',
        targetPage: 'iam',
        check: (state) => {
          const groups = Object.values(state.accounts).flatMap((a) => Object.values(a.iam.groups));
          const withPol = groups.find((g) => g.attachedPolicyArns.length > 0 || Object.keys(g.inlinePolicies).length > 0);
          return withPol
            ? { passed: true, detail: `Group "${withPol.groupName}" has ${withPol.attachedPolicyArns.length} managed policy(s).` }
            : { passed: false, detail: 'Create a group and attach at least one policy to it.' };
        },
      },
      {
        id: 'l2-s2',
        title: 'Add an IAM User to the Group',
        instruction: 'Add an IAM user to your group and test that they inherit the group permissions in the Policy Trace.',
        targetPage: 'iam',
        check: (state) => {
          const users = Object.values(state.accounts).flatMap((a) => Object.values(a.iam.users));
          const member = users.find((u) => u.groupNames.length > 0);
          return member
            ? { passed: true, detail: `User "${member.userName}" belongs to group(s): ${member.groupNames.join(', ')}.` }
            : { passed: false, detail: 'Add at least one IAM user to an IAM group.' };
        },
      },
    ],
  },
  {
    id: 'lab-3-roles-passrole-slr',
    title: 'Lab 3: IAM Roles, STS AssumeRole, PassRole & Service-Linked Roles',
    lectureRef: 'IAM Roles - The Tech, When to use IAM Roles, Service-linked Roles & PassRole',
    description:
      'Assume an IAM Role with STS temporary credentials, hit & resolve an iam:PassRole check on EC2/Lambda, and create a Service-Linked Role.',
    steps: [
      {
        id: 'l3-s1',
        title: 'Assume an IAM Role via STS',
        instruction: 'Use the Top Nav Identity Switcher ("Switch Role") or IAM -> Roles -> Assume Role to obtain ASIA... STS credentials.',
        targetPage: 'iam',
        check: (state) => {
          const count = Object.keys(state.stsSessions).length;
          return count > 0
            ? { passed: true, detail: `Active STS assumed-role session(s): ${count}.` }
            : { passed: false, detail: 'Assume any IAM role via STS AssumeRole.' };
        },
      },
      {
        id: 'l3-s2',
        title: 'Trigger or pass an iam:PassRole check',
        instruction: 'In Services -> EC2 (or Lambda), launch an instance/function WITH an IAM Role attached (try with an IAM user lacking iam:PassRole first!).',
        targetPage: 'services',
        check: (_state, traces) => {
          const hit = traces.find((t) => Boolean(t.passRoleTrace));
          return hit
            ? {
                passed: true,
                detail: `Triggered iam:PassRole check (${hit.passRoleTrace!.decision}) during ${hit.service}:${hit.operation}.`,
              }
            : { passed: false, detail: 'Launch an EC2 instance or create a Lambda function with an IAM Role attached.' };
        },
      },
      {
        id: 'l3-s3',
        title: 'Create a Service-Linked Role',
        instruction: 'In IAM -> Roles, create a Service-Linked Role (e.g. for autoscaling.amazonaws.com) and inspect its immutable policies.',
        targetPage: 'iam',
        check: (state) => {
          const slrs = Object.values(state.accounts).flatMap((a) =>
            Object.values(a.iam.roles).filter((r) => r.isServiceLinkedRole)
          );
          return slrs.length > 0
            ? { passed: true, detail: `Service-Linked Role created: ${slrs[0].roleName}.` }
            : { passed: false, detail: 'Create a Service-Linked Role in IAM -> Roles.' };
        },
      },
    ],
  },
  {
    id: 'lab-4-orgs',
    title: 'Lab 4: AWS Organizations & Multi-Account Switching',
    lectureRef: 'AWS Organizations & [DEMO] AWS Organizations',
    description:
      'Build a multi-account AWS Organization with OUs, provision a member account, and switch roles into OrganizationAccountAccessRole.',
    steps: [
      {
        id: 'l4-s1',
        title: 'Create an AWS Organization (All Features)',
        instruction: 'Go to AWS Organizations and create an Organization (or use the Multi-Account Org preset).',
        targetPage: 'organizations',
        check: (state) =>
          state.organization
            ? { passed: true, detail: `Organization ${state.organization.id} active (${state.organization.featureSet}).` }
            : { passed: false, detail: 'Create an AWS Organization.' },
      },
      {
        id: 'l4-s2',
        title: 'Create at least one Organizational Unit (OU)',
        instruction: 'Create an OU such as "Production" or "Development" under Root.',
        targetPage: 'organizations',
        check: (state) => {
          const count = state.organization ? Object.keys(state.organization.ous).length : 0;
          return count > 0
            ? { passed: true, detail: `${count} OU(s) exist in the Organization.` }
            : { passed: false, detail: 'Create an Organizational Unit.' };
        },
      },
      {
        id: 'l4-s3',
        title: 'Provision a Member Account & Switch Role into it',
        instruction: 'Create a Member Account in Organizations, then click "Switch Role (Admin)" to assume OrganizationAccountAccessRole.',
        targetPage: 'organizations',
        check: (state) => {
          const acctCount = Object.keys(state.accounts).length;
          const crossSess = Object.values(state.stsSessions).find(
            (s) => s.sourceAccountId !== s.accountId
          );
          if (acctCount < 2) {
            return { passed: false, detail: 'Create at least one Member Account first.' };
          }
          if (!crossSess) {
            return { passed: false, detail: 'Member account exists — now click "Switch Role" to assume OrganizationAccountAccessRole!' };
          }
          return { passed: true, detail: `Switched into Member Account ${crossSess.accountId} as ${crossSess.roleName}.` };
        },
      },
    ],
  },
  {
    id: 'lab-5-scps',
    title: 'Lab 5: Service Control Policies (SCPs)',
    lectureRef: 'Service Control Policies (SCPs) & [DEMO] Using Service Control Policies',
    description:
      'Enable SCPs, attach a Deny-Region SCP to an OU, verify it blocks even the Member Account Root User while leaving the Management Account exempt.',
    steps: [
      {
        id: 'l5-s1',
        title: 'Enable SCPs on the Organization Root',
        instruction: 'In Organizations -> Policies, enable Service Control Policies.',
        targetPage: 'organizations',
        check: (state) =>
          state.organization?.root.scpEnabled
            ? { passed: true, detail: 'SCPs are enabled on Root.' }
            : { passed: false, detail: 'Enable Service Control Policies in Organizations.' },
      },
      {
        id: 'l5-s2',
        title: 'Create & Attach a custom SCP to an OU or Account',
        instruction: 'Create an SCP (e.g. DenyRegionsOutsideUSEast1) and attach it to a non-management OU or Member Account.',
        targetPage: 'organizations',
        check: (state) => {
          const org = state.organization;
          if (!org) return { passed: false, detail: 'Create an Organization first.' };
          const customScps = Object.values(org.scps).filter((s) => !s.awsManaged);
          const attached = customScps.find((s) =>
            Object.values(org.scpAttachments).some((ids) => ids.includes(s.id))
          );
          return attached
            ? { passed: true, detail: `Custom SCP "${attached.name}" is attached.` }
            : { passed: false, detail: 'Create and attach a custom SCP to an OU or member account.' };
        },
      },
      {
        id: 'l5-s3',
        title: 'Verify SCP blocks a Member Account (even Root User!)',
        instruction: 'Switch to a Member Account Root User, change Region (e.g. eu-west-1) or perform the denied action, and inspect the SCP block in Policy Trace.',
        targetPage: 'services',
        check: (_state, traces) => {
          const hit = traces.find((t) => t.deniedByLayer === 'SCP');
          return hit
            ? { passed: true, detail: `SCP blocked ${hit.action} in account ${hit.requestContext.accountId} (${hit.requestContext.principalType}).` }
            : { passed: false, detail: 'Trigger an SCP denial in a member account.' };
        },
      },
    ],
  },
  {
    id: 'lab-6-cloudtrail-cwlogs',
    title: 'Lab 6: CloudWatch Logs & Implementing an Organizational Trail',
    lectureRef: 'CloudWatch Logs, CloudTrail & [DEMO] Implementing an Organizational Trail',
    description:
      'Create an Organizational CloudTrail delivering logs to S3 and CloudWatch Logs, then build a Metric Filter + Alarm for AccessDenied events.',
    steps: [
      {
        id: 'l6-s1',
        title: 'Create an Organizational Trail in Management Account',
        instruction: 'In CloudTrail -> Trails (as Management Account), create a Trail with "Enable for all accounts in organization" and select an S3 bucket + CloudWatch Log Group.',
        targetPage: 'cloudtrail',
        check: (state) => {
          const orgTrail = Object.values(state.accounts).flatMap((a) =>
            Object.values(a.cloudTrailTrails).filter((t) => t.isOrganizationTrail)
          );
          return orgTrail.length > 0
            ? { passed: true, detail: `Organizational Trail "${orgTrail[0].name}" active.` }
            : { passed: false, detail: 'Create an Organizational Trail from the Management Account.' };
        },
      },
      {
        id: 'l6-s2',
        title: 'Create a CloudWatch Logs Metric Filter & Alarm',
        instruction: 'In CloudWatch Logs, select the Trail log group and add a Metric Filter (e.g. { $.errorCode = "AccessDenied" }) with an Alarm.',
        targetPage: 'logs',
        check: (state) => {
          const mfs = Object.values(state.accounts).flatMap((a) =>
            Object.values(a.cwLogGroups).flatMap((lg) => lg.metricFilters)
          );
          return mfs.length > 0
            ? { passed: true, detail: `Metric Filter "${mfs[0].filterName}" (${mfs[0].filterPattern}) configured.` }
            : { passed: false, detail: 'Create a Metric Filter in CloudWatch Logs.' };
        },
      },
      {
        id: 'l6-s3',
        title: 'Trigger the Alarm via an AccessDenied event',
        instruction: 'Cause an AccessDenied API call in any account and verify your CloudWatch Alarm enters ALARM state.',
        targetPage: 'logs',
        check: (state) => {
          const alarms = Object.values(state.accounts).flatMap((a) => Object.values(a.cwAlarms));
          const triggered = alarms.find((al) => al.state === 'ALARM');
          return triggered
            ? { passed: true, detail: `Alarm "${triggered.alarmName}" is in ALARM state (value: ${triggered.currentValue})!` }
            : { passed: false, detail: 'Trigger a matching log event so a CloudWatch Alarm reaches ALARM state.' };
        },
      },
    ],
  },
  {
    id: 'lab-7-control-tower',
    title: 'Lab 7: AWS Control Tower 101',
    lectureRef: 'AWS Control Tower 101',
    description:
      'Deploy a Control Tower Landing Zone, vend an account with Account Factory, enable guardrails, and remediate a Detective compliance finding.',
    steps: [
      {
        id: 'l7-s1',
        title: 'Set up the Control Tower Landing Zone',
        instruction: 'Open AWS Control Tower and click "Set up Landing Zone" to provision Security OU, Log Archive, Audit, Sandbox OU, and Baseline CloudTrail.',
        targetPage: 'controltower',
        check: (state) =>
          state.controlTower.isDeployed
            ? { passed: true, detail: `Landing Zone v${state.controlTower.landingZoneVersion} deployed.` }
            : { passed: false, detail: 'Deploy the Control Tower Landing Zone.' },
      },
      {
        id: 'l7-s2',
        title: 'Vend a new account via Account Factory',
        instruction: 'Use Control Tower Account Factory to create a new governed account inside Sandbox OU.',
        targetPage: 'controltower',
        check: (state) => {
          const ct = state.controlTower;
          if (!ct.isDeployed) return { passed: false, detail: 'Deploy Landing Zone first.' };
          const vended = Object.values(state.accounts).filter(
            (a) =>
              a.id !== state.organization?.managementAccountId &&
              a.id !== ct.logArchiveAccountId &&
              a.id !== ct.auditAccountId
          );
          return vended.length > 0
            ? { passed: true, detail: `Vended account(s): ${vended.map((a) => a.name).join(', ')}.` }
            : { passed: false, detail: 'Vend an account via Account Factory.' };
        },
      },
      {
        id: 'l7-s3',
        title: 'Enable an Elective/Strongly-Recommended Guardrail & Run Scan',
        instruction: 'Enable at least one non-mandatory guardrail on Sandbox OU and run the Detective Compliance Scan.',
        targetPage: 'controltower',
        check: (state) => {
          const extra = state.controlTower.guardrails.find(
            (g) => g.guidance !== 'MANDATORY' && g.enabledOuIds.length > 0
          );
          return extra
            ? { passed: true, detail: `Enabled guardrail "${extra.id}".` }
            : { passed: false, detail: 'Enable a strongly-recommended or elective guardrail on an OU.' };
        },
      },
    ],
  },
];

export function evaluateLabs(state: AwsState): LabStatus[] {
  return LAB_DEFINITIONS.map((lab) => {
    const steps: LabStepStatus[] = lab.steps.map((s) => {
      const res = s.check(state, state.traces);
      return {
        id: s.id,
        title: s.title,
        instruction: s.instruction,
        targetPage: s.targetPage,
        passed: res.passed,
        detail: res.detail,
      };
    });
    return {
      id: lab.id,
      title: lab.title,
      lectureRef: lab.lectureRef,
      description: lab.description,
      completedCount: steps.filter((st) => st.passed).length,
      totalCount: steps.length,
      steps,
    };
  });
}
