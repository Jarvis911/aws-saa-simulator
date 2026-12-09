import { SCP_TEMPLATES } from '../awsManagedPolicies';
import { evaluatePolicy } from '../policyEvaluator';
import {
  AwsState,
  ComplianceFinding,
  ControlTowerGuardrail,
  RequestContext,
} from '../types';
import { handleCloudTrailOperation } from './cloudTrailService';
import { handleIamOperation, ServiceResult } from './iamService';
import { handleOrganizationsOperation } from './organizationsService';
import { handleS3Operation } from './s3Service';

export const DEFAULT_CONTROL_TOWER_GUARDRAILS: ControlTowerGuardrail[] = [
  {
    id: 'AWS-GR_DISALLOW_LEAVE_ORG',
    name: 'Disallow Member Accounts from Leaving Organization',
    description: 'Preventive SCP guardrail blocking organizations:LeaveOrganization in governed OUs.',
    category: 'PREVENTIVE',
    guidance: 'MANDATORY',
    enabledOuIds: [],
    scpTemplateKey: 'DenyLeaveOrganization',
  },
  {
    id: 'AWS-GR_RESTRICT_ROOT_USER',
    name: 'Disallow Actions as Root User',
    description: 'Preventive SCP guardrail blocking Root User API calls in governed member accounts.',
    category: 'PREVENTIVE',
    guidance: 'STRONGLY_RECOMMENDED',
    enabledOuIds: [],
    scpTemplateKey: 'DenyRootUserActions',
  },
  {
    id: 'AWS-GR_REGION_DENY',
    name: 'Deny Access Outside Governed Region (us-east-1)',
    description: 'Preventive SCP guardrail blocking regional APIs outside us-east-1.',
    category: 'PREVENTIVE',
    guidance: 'ELECTIVE',
    enabledOuIds: [],
    scpTemplateKey: 'DenyRegionOutsideUSEast1',
  },
  {
    id: 'AWS-GR_PROTECT_CLOUDTRAIL_AND_S3',
    name: 'Disallow Changes to CloudTrail & S3 Bucket Deletion',
    description: 'Preventive SCP guardrail blocking cloudtrail:StopLogging, cloudtrail:DeleteTrail, and s3:DeleteBucket.',
    category: 'PREVENTIVE',
    guidance: 'MANDATORY',
    enabledOuIds: [],
    scpTemplateKey: 'DenyS3DeleteBucket',
  },
  {
    id: 'AWS-GR_DETECT_ROOT_MFA',
    name: 'Detect Whether MFA is Enabled for the Root User',
    description: 'Detective AWS Config rule checking rootMfaEnabled across governed accounts.',
    category: 'DETECTION',
    guidance: 'STRONGLY_RECOMMENDED',
    enabledOuIds: [],
    checkKey: 'ROOT_MFA',
  },
  {
    id: 'AWS-GR_DETECT_S3_PUBLIC_BLOCK',
    name: 'Detect Whether S3 Public Access Block is Enabled',
    description: 'Detective AWS Config rule verifying every S3 bucket blocks public access.',
    category: 'DETECTION',
    guidance: 'STRONGLY_RECOMMENDED',
    enabledOuIds: [],
    checkKey: 'S3_PUBLIC_BLOCK',
  },
  {
    id: 'AWS-GR_DETECT_S3_ENCRYPTION',
    name: 'Detect Whether S3 Server-Side Encryption is Enabled',
    description: 'Detective AWS Config rule verifying default encryption on S3 buckets.',
    category: 'DETECTION',
    guidance: 'ELECTIVE',
    enabledOuIds: [],
    checkKey: 'S3_ENCRYPTION',
  },
  {
    id: 'AWS-GR_PROACTIVE_S3_ENCRYPTION',
    name: 'Proactively Require S3 Bucket Encryption in Templates',
    description: 'Proactive CloudFormation Hook blocking deployment if S3 EncryptionEnabled is false.',
    category: 'PROACTIVE',
    guidance: 'ELECTIVE',
    enabledOuIds: [],
    checkKey: 'PROACTIVE_S3_ENCRYPTION',
  },
  {
    id: 'AWS-GR_PROACTIVE_SMALL_EC2',
    name: 'Proactively Restrict EC2 Instance Types in Templates',
    description: 'Proactive CloudFormation Hook rejecting oversized EC2 instance types before provisioning.',
    category: 'PROACTIVE',
    guidance: 'ELECTIVE',
    enabledOuIds: [],
    checkKey: 'PROACTIVE_EC2_SIZE',
  },
];

export function runDetectiveScan(state: AwsState): ComplianceFinding[] {
  const ct = state.controlTower;
  const org = state.organization;
  if (!ct.isDeployed || !org) return [];

  const findings: ComplianceFinding[] = [];
  for (const gr of ct.guardrails) {
    if (gr.category !== 'DETECTION' || gr.enabledOuIds.length === 0) continue;
    for (const acct of Object.values(state.accounts)) {
      if (acct.id === org.managementAccountId) continue;
      if (!gr.enabledOuIds.includes(acct.parentId)) continue;

      if (gr.checkKey === 'ROOT_MFA') {
        findings.push({
          guardrailId: gr.id,
          guardrailName: gr.name,
          accountId: acct.id,
          accountName: acct.name,
          ouId: acct.parentId,
          status: acct.rootMfaEnabled ? 'COMPLIANT' : 'NON_COMPLIANT',
          detail: acct.rootMfaEnabled
            ? 'Root user MFA is enabled.'
            : 'Root user does NOT have MFA enabled!',
          remediationHint: acct.rootMfaEnabled
            ? undefined
            : `Switch to account ${acct.name} (${acct.id}) and enable Root MFA in IAM.`,
        });
      } else if (gr.checkKey === 'S3_PUBLIC_BLOCK') {
        const buckets = Object.values(acct.s3Buckets);
        const bad = buckets.filter((b) => !b.publicAccessBlocked);
        findings.push({
          guardrailId: gr.id,
          guardrailName: gr.name,
          accountId: acct.id,
          accountName: acct.name,
          ouId: acct.parentId,
          status: bad.length === 0 ? 'COMPLIANT' : 'NON_COMPLIANT',
          detail:
            bad.length === 0
              ? `All ${buckets.length} bucket(s) have Public Access Block enabled.`
              : `Bucket(s) missing Public Access Block: ${bad.map((b) => b.name).join(', ')}`,
          remediationHint:
            bad.length === 0 ? undefined : 'Enable PublicAccessBlocked on those S3 buckets.',
        });
      } else if (gr.checkKey === 'S3_ENCRYPTION') {
        const buckets = Object.values(acct.s3Buckets);
        const bad = buckets.filter((b) => !b.encryptionEnabled);
        findings.push({
          guardrailId: gr.id,
          guardrailName: gr.name,
          accountId: acct.id,
          accountName: acct.name,
          ouId: acct.parentId,
          status: bad.length === 0 ? 'COMPLIANT' : 'NON_COMPLIANT',
          detail:
            bad.length === 0
              ? `All ${buckets.length} bucket(s) have encryption enabled.`
              : `Unencrypted bucket(s): ${bad.map((b) => b.name).join(', ')}`,
        });
      }
    }
  }
  ct.complianceResults = findings;
  ct.lastScanAt = new Date().toISOString();
  return findings;
}

export function handleControlTowerOperation(
  state: AwsState,
  operation: string,
  params: Record<string, unknown>,
  ctx: RequestContext
): ServiceResult {
  const check = (action: string) =>
    evaluatePolicy(state, {
      service: 'controltower',
      operation,
      action,
      resource: '*',
      ctx,
    });

  switch (operation) {
    case 'GetControlTowerStatus': {
      const trace = check('controltower:GetLandingZone');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      return { ok: true, data: { ControlTower: state.controlTower }, trace };
    }

    case 'SetupLandingZone': {
      const trace = check('controltower:CreateLandingZone');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };

      if (state.controlTower.isDeployed) {
        return { ok: true, data: { ControlTower: state.controlTower, alreadyDeployed: true }, trace };
      }

      const homeRegion = String(params.HomeRegion || ctx.region || 'us-east-1');

      // 1. Ensure AWS Organization with ALL features & SCPs enabled
      if (!state.organization) {
        handleOrganizationsOperation(state, 'CreateOrganization', { FeatureSet: 'ALL' }, ctx);
      } else if (ctx.accountId !== state.organization.managementAccountId) {
        return {
          ok: false,
          errorCode: 'AccessDenied',
          error: `Control Tower must be deployed from the Management Account (${state.organization.managementAccountId}).`,
          trace,
        };
      }
      handleOrganizationsOperation(state, 'EnableAllFeatures', {}, ctx);
      handleOrganizationsOperation(state, 'EnablePolicyType', {}, ctx);
      const org = state.organization!;

      // 2. Create Security OU & Sandbox OU
      let securityOu = Object.values(org.ous).find((o) => o.name === 'Security');
      if (!securityOu) {
        const res = handleOrganizationsOperation(
          state,
          'CreateOrganizationalUnit',
          { Name: 'Security', ParentId: org.root.id },
          ctx
        );
        securityOu = (res.data as { OrganizationalUnit: typeof securityOu })?.OrganizationalUnit;
      }

      let sandboxOu = Object.values(org.ous).find((o) => o.name === 'Sandbox');
      if (!sandboxOu) {
        const res = handleOrganizationsOperation(
          state,
          'CreateOrganizationalUnit',
          { Name: 'Sandbox', ParentId: org.root.id },
          ctx
        );
        sandboxOu = (res.data as { OrganizationalUnit: typeof sandboxOu })?.OrganizationalUnit;
      }

      // 3. Provision Log Archive & Audit accounts in Security OU
      let logArchiveAcct = Object.values(state.accounts).find((a) => a.name === 'Log Archive');
      if (!logArchiveAcct) {
        const res = handleOrganizationsOperation(
          state,
          'CreateAccount',
          {
            AccountName: 'Log Archive',
            Email: `aws-log-archive+${Date.now()}@example.com`,
            ParentId: securityOu!.id,
            RoleName: 'AWSControlTowerExecution',
          },
          ctx
        );
        logArchiveAcct = (res.data as { Account: typeof logArchiveAcct })?.Account;
      }

      let auditAcct = Object.values(state.accounts).find((a) => a.name === 'Audit');
      if (!auditAcct) {
        const res = handleOrganizationsOperation(
          state,
          'CreateAccount',
          {
            AccountName: 'Audit',
            Email: `aws-audit+${Date.now()}@example.com`,
            ParentId: securityOu!.id,
            RoleName: 'AWSControlTowerExecution',
          },
          ctx
        );
        auditAcct = (res.data as { Account: typeof auditAcct })?.Account;
      }

      // 4. Create centralized log archive S3 bucket & Organizational CloudTrail
      const logBucketName = `aws-controltower-logs-${logArchiveAcct!.id}-${homeRegion}`;
      const logCtx: RequestContext = {
        accountId: logArchiveAcct!.id,
        principalType: 'root',
        principalArn: `arn:aws:iam::${logArchiveAcct!.id}:root`,
        region: homeRegion,
        sourceIp: '127.0.0.1',
        mfaAuthenticated: true,
      };
      if (!logArchiveAcct!.s3Buckets[logBucketName]) {
        handleS3Operation(state, 'CreateBucket', { Bucket: logBucketName }, logCtx);
      }

      const mgmtAcct = state.accounts[org.managementAccountId];
      if (!mgmtAcct.cloudTrailTrails['aws-controltower-BaselineCloudTrail']) {
        handleCloudTrailOperation(
          state,
          'CreateTrail',
          {
            Name: 'aws-controltower-BaselineCloudTrail',
            S3BucketName: logBucketName,
            IsOrganizationTrail: true,
            IsMultiRegionTrail: true,
            IncludeManagementEvents: true,
            IncludeS3DataEvents: false,
          },
          ctx
        );
      }

      // 5. Create AWSServiceRoleForControlTower service-linked role
      if (!mgmtAcct.iam.roles['AWSServiceRoleForControlTower']) {
        handleIamOperation(
          state,
          'CreateServiceLinkedRole',
          { AWSServiceName: 'controltower.amazonaws.com' },
          ctx
        );
      }

      // 6. Initialize Guardrails & enable mandatory ones on Security & Sandbox OUs
      const targetOus = [securityOu!.id, sandboxOu!.id];
      const guardrails = DEFAULT_CONTROL_TOWER_GUARDRAILS.map((g) => ({ ...g, enabledOuIds: [...g.enabledOuIds] }));

      for (const gr of guardrails) {
        if (gr.guidance === 'MANDATORY') {
          gr.enabledOuIds = [...targetOus];
          if (gr.category === 'PREVENTIVE' && gr.scpTemplateKey && SCP_TEMPLATES[gr.scpTemplateKey]) {
            const tpl = SCP_TEMPLATES[gr.scpTemplateKey];
            const scpRes = handleOrganizationsOperation(
              state,
              'CreatePolicy',
              {
                Name: `aws-guardrails-${gr.id}`,
                Description: gr.description,
                Content: tpl.document,
              },
              ctx
            );
            const createdScp = (scpRes.data as { Policy?: { id: string } })?.Policy;
            if (createdScp) {
              gr.scpId = createdScp.id;
              for (const ouId of targetOus) {
                handleOrganizationsOperation(
                  state,
                  'AttachPolicy',
                  { PolicyId: createdScp.id, TargetId: ouId },
                  ctx
                );
              }
            }
          }
        }
      }

      state.controlTower = {
        isDeployed: true,
        deployedAt: new Date().toISOString(),
        homeRegion,
        governedRegions: [homeRegion],
        securityOuId: securityOu!.id,
        sandboxOuId: sandboxOu!.id,
        logArchiveAccountId: logArchiveAcct!.id,
        auditAccountId: auditAcct!.id,
        landingZoneVersion: '3.3',
        guardrails,
        complianceResults: [],
      };
      runDetectiveScan(state);

      return { ok: true, data: { ControlTower: state.controlTower }, trace };
    }

    case 'VendAccount': {
      const trace = check('controltower:CreateManagedAccount');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      if (!state.controlTower.isDeployed || !state.organization) {
        return { ok: false, errorCode: 'PreconditionFailed', error: 'Deploy the Control Tower Landing Zone first.', trace };
      }
      const accountName = String(params.AccountName || '').trim();
      const email = String(params.Email || '').trim();
      const ouId = String(params.OuId || state.controlTower.sandboxOuId || state.organization.root.id);
      const res = handleOrganizationsOperation(
        state,
        'CreateAccount',
        {
          AccountName: accountName,
          Email: email,
          ParentId: ouId,
          RoleName: 'AWSControlTowerExecution',
        },
        ctx
      );
      if (!res.ok) return { ...res, trace };
      runDetectiveScan(state);
      return { ok: true, data: res.data, trace };
    }

    case 'ToggleGuardrail': {
      const trace = check('controltower:EnableControl');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      if (!state.controlTower.isDeployed || !state.organization) {
        return { ok: false, errorCode: 'PreconditionFailed', error: 'Landing Zone not deployed.', trace };
      }
      const guardrailId = String(params.GuardrailId || '');
      const ouId = String(params.OuId || state.controlTower.sandboxOuId || '');
      const enable = Boolean(params.Enable);

      const gr = state.controlTower.guardrails.find((g) => g.id === guardrailId);
      if (!gr) return { ok: false, errorCode: 'NotFound', error: `Guardrail ${guardrailId} not found.`, trace };
      if (gr.guidance === 'MANDATORY' && !enable) {
        return {
          ok: false,
          errorCode: 'ConstraintViolation',
          error: 'Mandatory Control Tower guardrails cannot be disabled.',
          trace,
        };
      }

      if (enable && !gr.enabledOuIds.includes(ouId)) {
        gr.enabledOuIds.push(ouId);
        if (gr.category === 'PREVENTIVE' && gr.scpTemplateKey) {
          if (!gr.scpId) {
            const tpl = SCP_TEMPLATES[gr.scpTemplateKey];
            const scpRes = handleOrganizationsOperation(
              state,
              'CreatePolicy',
              {
                Name: `aws-guardrails-${gr.id}`,
                Description: gr.description,
                Content: tpl.document,
              },
              ctx
            );
            gr.scpId = (scpRes.data as { Policy?: { id: string } })?.Policy?.id;
          }
          if (gr.scpId) {
            handleOrganizationsOperation(state, 'AttachPolicy', { PolicyId: gr.scpId, TargetId: ouId }, ctx);
          }
        }
      } else if (!enable && gr.enabledOuIds.includes(ouId)) {
        gr.enabledOuIds = gr.enabledOuIds.filter((id) => id !== ouId);
        if (gr.category === 'PREVENTIVE' && gr.scpId) {
          handleOrganizationsOperation(state, 'DetachPolicy', { PolicyId: gr.scpId, TargetId: ouId }, ctx);
        }
      }

      runDetectiveScan(state);
      return { ok: true, data: { Guardrail: gr, ComplianceResults: state.controlTower.complianceResults }, trace };
    }

    case 'RunComplianceScan': {
      const trace = check('controltower:ListEnabledControls');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const results = runDetectiveScan(state);
      return { ok: true, data: { ComplianceResults: results }, trace };
    }

    case 'TestProactiveCheck': {
      const trace = check('controltower:ListEnabledControls');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const ouId = String(params.OuId || state.controlTower.sandboxOuId || '');
      const resourceType = String(params.ResourceType || 'S3Bucket');
      const encryptionEnabled = Boolean(params.EncryptionEnabled);
      const instanceType = String(params.InstanceType || 't2.micro');

      const violations: string[] = [];
      const activeProactive = state.controlTower.guardrails.filter(
        (g) => g.category === 'PROACTIVE' && g.enabledOuIds.includes(ouId)
      );

      for (const gr of activeProactive) {
        if (gr.checkKey === 'PROACTIVE_S3_ENCRYPTION' && resourceType === 'S3Bucket' && !encryptionEnabled) {
          violations.push(`[${gr.id}] Blocked S3 bucket provisioning: EncryptionEnabled must be true.`);
        }
        if (
          gr.checkKey === 'PROACTIVE_EC2_SIZE' &&
          resourceType === 'EC2Instance' &&
          !['t2.micro', 't3.micro'].includes(instanceType)
        ) {
          violations.push(`[${gr.id}] Blocked EC2 provisioning: instanceType "${instanceType}" exceeds t2.micro/t3.micro.`);
        }
      }

      return {
        ok: true,
        data: {
          passed: violations.length === 0,
          evaluatedControls: activeProactive.map((g) => g.id),
          violations,
        },
        trace,
      };
    }

    default:
      return { ok: false, errorCode: 'UnsupportedOperation', error: `Unsupported Control Tower operation: ${operation}` };
  }
}
