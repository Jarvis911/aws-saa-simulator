import { FULL_AWS_ACCESS_SCP_ID, SCP_TEMPLATES } from '../awsManagedPolicies';
import { evaluatePolicy, evaluateScpHierarchy } from '../policyEvaluator';
import {
  AwsAccount,
  AwsState,
  Organization,
  OrganizationalUnit,
  PolicyDocument,
  RequestContext,
  ServiceControlPolicy,
} from '../types';
import { ServiceResult } from './iamService';

export function createEmptyAccount(
  id: string,
  name: string,
  email: string,
  parentId: string,
  joinedMethod: 'CREATED' | 'INVITED' = 'CREATED'
): AwsAccount {
  return {
    id,
    name,
    email,
    status: 'ACTIVE',
    parentId,
    joinedMethod,
    joinedTimestamp: new Date().toISOString(),
    rootMfaEnabled: false,
    iam: {
      users: {},
      groups: {},
      roles: {},
      customerPolicies: {},
    },
    s3Buckets: {},
    ec2Instances: {},
    lambdaFunctions: {},
    cloudTrailEvents: [],
    cloudTrailTrails: {},
    cwLogGroups: {},
    cwAlarms: {},
    monthlyUsage: {
      s3StorageGb: Math.round((Math.random() * 40 + 5) * 10) / 10,
      ec2Hours: Math.round(Math.random() * 200 + 20),
      lambdaInvocations: Math.round(Math.random() * 10000),
      cloudTrailEvents: 0,
      estimatedCostUsd: Math.round((Math.random() * 35 + 4) * 100) / 100,
    },
  };
}

function generateAccountId(state: AwsState): string {
  let candidate = '';
  do {
    candidate = String(Math.floor(100000000000 + Math.random() * 899999999999));
  } while (state.accounts[candidate]);
  return candidate;
}

function getOuDepth(org: Organization, parentId: string): number {
  let depth = 0;
  let cur = parentId;
  const seen = new Set<string>();
  while (cur && cur !== org.root.id && !seen.has(cur)) {
    seen.add(cur);
    const ou = org.ous[cur];
    if (!ou) break;
    depth += 1;
    cur = ou.parentId;
  }
  return depth;
}

function isDescendantOu(org: Organization, targetId: string, rootId: string): boolean {
  if (targetId === rootId) return true;
  if (org.ous[targetId]) return true;
  return false;
}

function makeFullAwsAccessScp(orgId: string, mgmtId: string): ServiceControlPolicy {
  return {
    id: FULL_AWS_ACCESS_SCP_ID,
    arn: `arn:aws:organizations::${mgmtId}:policy/${orgId}/service_control_policy/${FULL_AWS_ACCESS_SCP_ID}`,
    name: 'FullAWSAccess',
    description: 'Allows access to every operation (AWS-managed default SCP).',
    type: 'SERVICE_CONTROL_POLICY',
    awsManaged: true,
    document: {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }],
    },
  };
}

export function handleOrganizationsOperation(
  state: AwsState,
  operation: string,
  params: Record<string, unknown>,
  ctx: RequestContext
): ServiceResult {
  const check = (action: string, resource = '*') =>
    evaluatePolicy(state, {
      service: 'organizations',
      operation,
      action,
      resource,
      ctx,
      targetAccountId: ctx.accountId,
    });

  const requireMgmt = (org: Organization | null): ServiceResult | null => {
    if (!org) {
      return { ok: false, errorCode: 'AWSOrganizationsNotInUse', error: 'No AWS Organization exists yet.' };
    }
    if (ctx.accountId !== org.managementAccountId) {
      return {
        ok: false,
        errorCode: 'AccessDenied',
        error: `This Organizations operation can only be executed from the Management Account (${org.managementAccountId}).`,
      };
    }
    return null;
  };

  switch (operation) {
    case 'DescribeOrganization': {
      const trace = check('organizations:DescribeOrganization');
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!state.organization) {
        return { ok: false, errorCode: 'AWSOrganizationsNotInUse', error: 'No AWS Organization exists.', trace };
      }
      return { ok: true, data: { Organization: state.organization }, trace };
    }

    case 'CreateOrganization': {
      const featureSet = (params.FeatureSet === 'CONSOLIDATED_BILLING' ? 'CONSOLIDATED_BILLING' : 'ALL') as
        | 'ALL'
        | 'CONSOLIDATED_BILLING';
      const trace = check('organizations:CreateOrganization');
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (state.organization) {
        return {
          ok: false,
          errorCode: 'AlreadyInOrganization',
          error: `Account is already in Organization ${state.organization.id}.`,
          trace,
        };
      }
      const orgId = `o-${Math.random().toString(36).slice(2, 12)}`;
      const rootId = `r-${Math.random().toString(36).slice(2, 6)}`;
      const mgmtAcct = state.accounts[ctx.accountId];
      if (mgmtAcct) {
        mgmtAcct.parentId = rootId;
      }
      const fullScp = makeFullAwsAccessScp(orgId, ctx.accountId);
      state.organization = {
        id: orgId,
        arn: `arn:aws:organizations::${ctx.accountId}:organization/${orgId}`,
        managementAccountId: ctx.accountId,
        featureSet,
        root: {
          id: rootId,
          arn: `arn:aws:organizations::${ctx.accountId}:root/${orgId}/${rootId}`,
          name: 'Root',
          scpEnabled: false,
        },
        ous: {},
        scps: {
          [FULL_AWS_ACCESS_SCP_ID]: fullScp,
        },
        scpAttachments: {
          [rootId]: [FULL_AWS_ACCESS_SCP_ID],
          [ctx.accountId]: [FULL_AWS_ACCESS_SCP_ID],
        },
        pendingInvitations: [],
      };
      return { ok: true, data: { Organization: state.organization }, trace };
    }

    case 'EnableAllFeatures': {
      const trace = check('organizations:EnableAllFeatures');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      state.organization!.featureSet = 'ALL';
      return { ok: true, data: { Organization: state.organization }, trace };
    }

    case 'EnablePolicyType': {
      const trace = check('organizations:EnablePolicyType');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      if (state.organization!.featureSet !== 'ALL') {
        return {
          ok: false,
          errorCode: 'ConstraintViolation',
          error: 'Service Control Policies require the Organization to have All Features enabled.',
          trace,
        };
      }
      state.organization!.root.scpEnabled = true;
      return { ok: true, data: { Root: state.organization!.root }, trace };
    }

    case 'DisablePolicyType': {
      const trace = check('organizations:DisablePolicyType');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      state.organization!.root.scpEnabled = false;
      return { ok: true, data: { Root: state.organization!.root }, trace };
    }

    case 'ListAccounts': {
      const trace = check('organizations:ListAccounts');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      return { ok: true, data: { Accounts: Object.values(state.accounts) }, trace };
    }

    case 'CreateOrganizationalUnit': {
      const name = String(params.Name || '').trim();
      const parentId = String(params.ParentId || state.organization?.root.id || '');
      const trace = check('organizations:CreateOrganizationalUnit');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      const org = state.organization!;
      if (!name) return { ok: false, errorCode: 'ValidationError', error: 'OU Name is required.', trace };
      if (!isDescendantOu(org, parentId, org.root.id)) {
        return { ok: false, errorCode: 'ParentNotFound', error: `Parent ${parentId} not found.`, trace };
      }
      const depth = getOuDepth(org, parentId) + 1;
      if (depth > 5) {
        return {
          ok: false,
          errorCode: 'ConstraintViolation',
          error: 'AWS Organizations allows a maximum OU nesting depth of 5 levels under Root.',
          trace,
        };
      }
      const ouId = `ou-${Math.random().toString(36).slice(2, 6)}-${Math.random().toString(36).slice(2, 10)}`;
      const ou: OrganizationalUnit = {
        id: ouId,
        name,
        parentId,
        arn: `arn:aws:organizations::${org.managementAccountId}:ou/${org.id}/${ouId}`,
      };
      org.ous[ouId] = ou;
      // AWS automatically attaches FullAWSAccess to newly created OUs
      org.scpAttachments[ouId] = [FULL_AWS_ACCESS_SCP_ID];
      return { ok: true, data: { OrganizationalUnit: ou }, trace };
    }

    case 'DeleteOrganizationalUnit': {
      const ouId = String(params.OrganizationalUnitId || '');
      const trace = check('organizations:DeleteOrganizationalUnit');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      const org = state.organization!;
      const hasChildren =
        Object.values(org.ous).some((o) => o.parentId === ouId) ||
        Object.values(state.accounts).some((a) => a.parentId === ouId);
      if (hasChildren) {
        return {
          ok: false,
          errorCode: 'OrganizationalUnitNotEmpty',
          error: 'Cannot delete an OU that still contains child OUs or accounts.',
          trace,
        };
      }
      delete org.ous[ouId];
      delete org.scpAttachments[ouId];
      return { ok: true, data: { deleted: ouId }, trace };
    }

    case 'CreateAccount': {
      const accountName = String(params.AccountName || '').trim();
      const email = String(params.Email || '').trim();
      const parentId = String(params.ParentId || state.organization?.root.id || '');
      const roleName = String(params.RoleName || 'OrganizationAccountAccessRole');
      const trace = check('organizations:CreateAccount');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      const org = state.organization!;
      if (!accountName || !email) {
        return { ok: false, errorCode: 'ValidationError', error: 'AccountName and Email are required.', trace };
      }
      if (Object.values(state.accounts).some((a) => a.email.toLowerCase() === email.toLowerCase())) {
        return {
          ok: false,
          errorCode: 'EmailAlreadyExists',
          error: `An AWS account with email ${email} already exists.`,
          trace,
        };
      }
      const id = generateAccountId(state);
      const acct = createEmptyAccount(id, accountName, email, parentId || org.root.id, 'CREATED');
      // Provision OrganizationAccountAccessRole trusting the Management Account!
      acct.iam.roles[roleName] = {
        arn: `arn:aws:iam::${id}:role/${roleName}`,
        roleId: `AROA${Math.random().toString(36).slice(2, 14).toUpperCase()}`,
        roleName,
        path: '/',
        accountId: id,
        createdAt: new Date().toISOString(),
        description: `Cross-account admin role created by AWS Organizations trusting Management Account ${org.managementAccountId}`,
        assumeRolePolicyDocument: {
          Version: '2012-10-17',
          Statement: [
            {
              Effect: 'Allow',
              Principal: { AWS: `arn:aws:iam::${org.managementAccountId}:root` },
              Action: 'sts:AssumeRole',
            },
          ],
        },
        attachedPolicyArns: ['arn:aws:iam::aws:policy/AdministratorAccess'],
        inlinePolicies: {},
        maxSessionDuration: 3600,
        isServiceLinkedRole: false,
        tags: {},
      };
      state.accounts[id] = acct;
      org.scpAttachments[id] = [FULL_AWS_ACCESS_SCP_ID];
      return { ok: true, data: { Account: acct }, trace };
    }

    case 'MoveAccount': {
      const accountId = String(params.AccountId || '');
      const destinationParentId = String(params.DestinationParentId || '');
      const trace = check('organizations:MoveAccount');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      const org = state.organization!;
      const acct = state.accounts[accountId];
      if (!acct) return { ok: false, errorCode: 'AccountNotFound', error: `Account ${accountId} not found.`, trace };
      if (!isDescendantOu(org, destinationParentId, org.root.id)) {
        return { ok: false, errorCode: 'DestinationParentNotFound', error: `Destination ${destinationParentId} not found.`, trace };
      }
      acct.parentId = destinationParentId;
      return { ok: true, data: { Account: acct }, trace };
    }

    case 'LeaveOrganization': {
      const trace = check('organizations:LeaveOrganization');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      if (!state.organization) {
        return { ok: false, errorCode: 'AWSOrganizationsNotInUse', error: 'Not in an Organization.', trace };
      }
      if (ctx.accountId === state.organization.managementAccountId) {
        return {
          ok: false,
          errorCode: 'ConstraintViolation',
          error: 'The Management Account cannot leave the Organization.',
          trace,
        };
      }
      delete state.organization.scpAttachments[ctx.accountId];
      delete state.accounts[ctx.accountId];
      return { ok: true, data: { leftAccountId: ctx.accountId }, trace };
    }

    case 'ListPolicies': {
      const trace = check('organizations:ListPolicies');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      if (!state.organization) return { ok: false, errorCode: 'AWSOrganizationsNotInUse', error: 'No Organization.', trace };
      return { ok: true, data: { Policies: Object.values(state.organization.scps) }, trace };
    }

    case 'CreatePolicy': {
      const name = String(params.Name || '').trim();
      const description = String(params.Description || '');
      let document = params.Content as PolicyDocument | undefined;
      if (!document && params.TemplateKey && SCP_TEMPLATES[String(params.TemplateKey)]) {
        document = SCP_TEMPLATES[String(params.TemplateKey)].document;
      }
      const trace = check('organizations:CreatePolicy');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      const org = state.organization!;
      if (!name || !document?.Statement) {
        return { ok: false, errorCode: 'MalformedPolicyDocument', error: 'Name and valid policy JSON are required.', trace };
      }
      const id = `p-${Math.random().toString(36).slice(2, 10)}`;
      const scp: ServiceControlPolicy = {
        id,
        arn: `arn:aws:organizations::${org.managementAccountId}:policy/${org.id}/service_control_policy/${id}`,
        name,
        description,
        type: 'SERVICE_CONTROL_POLICY',
        awsManaged: false,
        document,
      };
      org.scps[id] = scp;
      return { ok: true, data: { Policy: scp }, trace };
    }

    case 'UpdatePolicy': {
      const policyId = String(params.PolicyId || '');
      const document = params.Content as PolicyDocument;
      const trace = check('organizations:UpdatePolicy');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      const scp = state.organization!.scps[policyId];
      if (!scp) return { ok: false, errorCode: 'PolicyNotFound', error: `SCP ${policyId} not found.`, trace };
      if (scp.awsManaged) {
        return { ok: false, errorCode: 'ConstraintViolation', error: 'Cannot modify AWS-managed SCP FullAWSAccess.', trace };
      }
      scp.document = document;
      if (params.Name) scp.name = String(params.Name);
      if (params.Description !== undefined) scp.description = String(params.Description);
      return { ok: true, data: { Policy: scp }, trace };
    }

    case 'DeletePolicy': {
      const policyId = String(params.PolicyId || '');
      const trace = check('organizations:DeletePolicy');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      const org = state.organization!;
      if (policyId === FULL_AWS_ACCESS_SCP_ID) {
        return { ok: false, errorCode: 'ConstraintViolation', error: 'Cannot delete FullAWSAccess.', trace };
      }
      const attachedAnywhere = Object.values(org.scpAttachments).some((ids) => ids.includes(policyId));
      if (attachedAnywhere) {
        return {
          ok: false,
          errorCode: 'PolicyInUse',
          error: 'Detach this SCP from all Roots, OUs, and Accounts before deleting it.',
          trace,
        };
      }
      delete org.scps[policyId];
      return { ok: true, data: { deleted: policyId }, trace };
    }

    case 'AttachPolicy': {
      const policyId = String(params.PolicyId || '');
      const targetId = String(params.TargetId || '');
      const trace = check('organizations:AttachPolicy');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      const org = state.organization!;
      if (!org.scps[policyId]) return { ok: false, errorCode: 'PolicyNotFound', error: `SCP ${policyId} not found.`, trace };
      const list = org.scpAttachments[targetId] ?? [];
      if (!list.includes(policyId)) {
        if (list.length >= 5) {
          return {
            ok: false,
            errorCode: 'ConstraintViolation',
            error: 'AWS allows a maximum of 5 SCPs attached to a single Root, OU, or Account.',
            trace,
          };
        }
        org.scpAttachments[targetId] = [...list, policyId];
      }
      return { ok: true, data: { targetId, attachedPolicyIds: org.scpAttachments[targetId] }, trace };
    }

    case 'DetachPolicy': {
      const policyId = String(params.PolicyId || '');
      const targetId = String(params.TargetId || '');
      const trace = check('organizations:DetachPolicy');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const err = requireMgmt(state.organization);
      if (err) return { ...err, trace };
      const org = state.organization!;
      const list = org.scpAttachments[targetId] ?? [];
      if (list.length <= 1 && list.includes(policyId)) {
        // AWS requires at least 1 SCP attached if SCPs are enabled on Root, OR allows detaching FullAWSAccess only if another SCP is attached
        if (org.root.scpEnabled) {
          return {
            ok: false,
            errorCode: 'ConstraintViolation',
            error:
              'AWS requires at least 1 SCP attached to every Root, OU, and Account while SCPs are enabled (attach another SCP first before detaching FullAWSAccess!).',
            trace,
          };
        }
      }
      org.scpAttachments[targetId] = list.filter((id) => id !== policyId);
      return { ok: true, data: { targetId, attachedPolicyIds: org.scpAttachments[targetId] }, trace };
    }

    case 'GetEffectiveScpChain': {
      const targetAccountId = String(params.AccountId || ctx.accountId);
      const testAction = String(params.Action || 's3:CreateBucket');
      const testRegion = String(params.Region || ctx.region);
      const scpResult = evaluateScpHierarchy(
        state,
        targetAccountId,
        Boolean(params.IsServiceLinkedRole),
        testAction,
        '*',
        {
          'aws:RequestedRegion': testRegion,
          'aws:PrincipalAccount': targetAccountId,
          'aws:PrincipalArn': params.SimulateRoot
            ? `arn:aws:iam::${targetAccountId}:root`
            : `arn:aws:iam::${targetAccountId}:user/test`,
        }
      );
      return { ok: true, data: { ScpEvaluation: scpResult } };
    }

    case 'GetConsolidatedBilling': {
      const trace = check('organizations:DescribeOrganization');
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const accounts = Object.values(state.accounts).map((a) => ({
        accountId: a.id,
        accountName: a.name,
        ...a.monthlyUsage,
      }));
      const totalUsd = Math.round(accounts.reduce((acc, a) => acc + a.estimatedCostUsd, 0) * 100) / 100;
      return { ok: true, data: { totalUsd, accounts }, trace };
    }

    default:
      return { ok: false, errorCode: 'UnsupportedOperation', error: `Unsupported Organizations operation: ${operation}` };
  }
}
