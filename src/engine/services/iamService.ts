import { AWS_MANAGED_POLICIES } from '../awsManagedPolicies';
import { evaluatePolicy } from '../policyEvaluator';
import {
  AwsAccount,
  AwsState,
  EvaluationTrace,
  IAMGroup,
  IAMRole,
  IAMUser,
  ManagedPolicy,
  PolicyDocument,
  RequestContext,
} from '../types';

export interface ServiceResult<T = unknown> {
  ok: boolean;
  data?: T;
  errorCode?: string;
  error?: string;
  trace?: EvaluationTrace;
}

function hasGroupPrincipal(doc: PolicyDocument): boolean {
  for (const stmt of doc.Statement) {
    if (!stmt.Principal || typeof stmt.Principal !== 'object') continue;
    const aws = stmt.Principal.AWS;
    const list = Array.isArray(aws) ? aws : aws ? [aws] : [];
    if (list.some((p) => /^arn:aws:iam::\d{12}:group\//.test(p))) {
      return true;
    }
  }
  return false;
}

function makeId(prefix: string): string {
  return prefix + Math.random().toString(36).slice(2, 14).toUpperCase();
}

export function handleIamOperation(
  state: AwsState,
  operation: string,
  params: Record<string, unknown>,
  ctx: RequestContext
): ServiceResult {
  const acct: AwsAccount | undefined = state.accounts[ctx.accountId];
  if (!acct) {
    return { ok: false, errorCode: 'InvalidAccount', error: `Account ${ctx.accountId} not found.` };
  }

  const check = (action: string, resource: string) =>
    evaluatePolicy(state, {
      service: 'iam',
      operation,
      action,
      resource,
      ctx,
      targetAccountId: ctx.accountId,
    });

  switch (operation) {
    case 'ListUsers': {
      const trace = check('iam:ListUsers', `arn:aws:iam::${ctx.accountId}:user/*`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      return { ok: true, data: { Users: Object.values(acct.iam.users) }, trace };
    }

    case 'GetUser': {
      const userName = String(params.UserName || ctx.userName || '');
      const trace = check('iam:GetUser', `arn:aws:iam::${ctx.accountId}:user/${userName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      return { ok: true, data: { User: user }, trace };
    }

    case 'CreateUser': {
      const userName = String(params.UserName || '').trim();
      const path = String(params.Path || '/');
      if (!userName) return { ok: false, errorCode: 'ValidationError', error: 'UserName is required.' };
      const normalizedPath = path.startsWith('/') ? (path.endsWith('/') ? path : `${path}/`) : `/${path}/`;
      const arn = `arn:aws:iam::${ctx.accountId}:user${normalizedPath}${userName}`;
      const trace = check('iam:CreateUser', arn);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (acct.iam.users[userName]) {
        return { ok: false, errorCode: 'EntityAlreadyExists', error: `User ${userName} already exists.`, trace };
      }
      const user: IAMUser = {
        arn,
        userId: makeId('AIDA'),
        userName,
        path: normalizedPath,
        accountId: ctx.accountId,
        createdAt: new Date().toISOString(),
        hasConsoleAccess: Boolean(params.ConsoleAccess ?? true),
        mfaEnabled: Boolean(params.MfaEnabled ?? false),
        accessKeys: [],
        attachedPolicyArns: [],
        inlinePolicies: {},
        groupNames: [],
        tags: {},
      };
      acct.iam.users[userName] = user;
      return { ok: true, data: { User: user }, trace };
    }

    case 'DeleteUser': {
      const userName = String(params.UserName || '');
      const arn = `arn:aws:iam::${ctx.accountId}:user/${userName}`;
      const trace = check('iam:DeleteUser', arn);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      delete acct.iam.users[userName];
      return { ok: true, data: { deleted: userName }, trace };
    }

    case 'ToggleUserMFA': {
      const userName = String(params.UserName || '');
      const trace = check('iam:EnableMFADevice', `arn:aws:iam::${ctx.accountId}:user/${userName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      user.mfaEnabled = params.Enabled !== undefined ? Boolean(params.Enabled) : !user.mfaEnabled;
      return { ok: true, data: { User: user }, trace };
    }

    case 'ToggleRootMFA': {
      const trace = check('iam:EnableMFADevice', `arn:aws:iam::${ctx.accountId}:root`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      acct.rootMfaEnabled = params.Enabled !== undefined ? Boolean(params.Enabled) : !acct.rootMfaEnabled;
      return { ok: true, data: { rootMfaEnabled: acct.rootMfaEnabled }, trace };
    }

    case 'CreateAccessKey': {
      const userName = String(params.UserName || '');
      const trace = check('iam:CreateAccessKey', `arn:aws:iam::${ctx.accountId}:user/${userName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      if (user.accessKeys.length >= 2) {
        return { ok: false, errorCode: 'LimitExceeded', error: 'AWS allows a maximum of 2 access keys per IAM user.', trace };
      }
      const key = {
        accessKeyId: makeId('AKIA').slice(0, 20),
        secretAccessKey: makeId('sec') + makeId('key'),
        status: 'Active' as const,
        createdAt: new Date().toISOString(),
      };
      user.accessKeys.push(key);
      return { ok: true, data: { AccessKey: key }, trace };
    }

    case 'AttachUserPolicy': {
      const userName = String(params.UserName || '');
      const policyArn = String(params.PolicyArn || '');
      const trace = check('iam:AttachUserPolicy', `arn:aws:iam::${ctx.accountId}:user/${userName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      if (!AWS_MANAGED_POLICIES[policyArn] && !acct.iam.customerPolicies[policyArn]) {
        return { ok: false, errorCode: 'NoSuchEntity', error: `Policy ${policyArn} not found.`, trace };
      }
      if (!user.attachedPolicyArns.includes(policyArn)) {
        user.attachedPolicyArns.push(policyArn);
      }
      return { ok: true, data: { User: user }, trace };
    }

    case 'DetachUserPolicy': {
      const userName = String(params.UserName || '');
      const policyArn = String(params.PolicyArn || '');
      const trace = check('iam:DetachUserPolicy', `arn:aws:iam::${ctx.accountId}:user/${userName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      user.attachedPolicyArns = user.attachedPolicyArns.filter((a) => a !== policyArn);
      return { ok: true, data: { User: user }, trace };
    }

    case 'PutUserPolicy': {
      const userName = String(params.UserName || '');
      const policyName = String(params.PolicyName || '');
      const policyDocument = params.PolicyDocument as PolicyDocument;
      const trace = check('iam:PutUserPolicy', `arn:aws:iam::${ctx.accountId}:user/${userName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      if (!policyName || !policyDocument?.Statement) {
        return { ok: false, errorCode: 'MalformedPolicyDocument', error: 'Invalid policy document.', trace };
      }
      user.inlinePolicies[policyName] = policyDocument;
      return { ok: true, data: { User: user }, trace };
    }

    case 'DeleteUserPolicy': {
      const userName = String(params.UserName || '');
      const policyName = String(params.PolicyName || '');
      const trace = check('iam:DeleteUserPolicy', `arn:aws:iam::${ctx.accountId}:user/${userName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      delete user.inlinePolicies[policyName];
      return { ok: true, data: { User: user }, trace };
    }

    case 'PutUserPermissionsBoundary': {
      const userName = String(params.UserName || '');
      const boundaryArn = params.PermissionsBoundary ? String(params.PermissionsBoundary) : undefined;
      const trace = check('iam:PutUserPermissionsBoundary', `arn:aws:iam::${ctx.accountId}:user/${userName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      user.permissionBoundaryArn = boundaryArn;
      return { ok: true, data: { User: user }, trace };
    }

    // GROUPS
    case 'ListGroups': {
      const trace = check('iam:ListGroups', `arn:aws:iam::${ctx.accountId}:group/*`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      return { ok: true, data: { Groups: Object.values(acct.iam.groups) }, trace };
    }

    case 'CreateGroup': {
      const groupName = String(params.GroupName || '').trim();
      if (!groupName) return { ok: false, errorCode: 'ValidationError', error: 'GroupName is required.' };
      const arn = `arn:aws:iam::${ctx.accountId}:group/${groupName}`;
      const trace = check('iam:CreateGroup', arn);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (acct.iam.groups[groupName]) {
        return { ok: false, errorCode: 'EntityAlreadyExists', error: `Group ${groupName} already exists.`, trace };
      }
      const group: IAMGroup = {
        arn,
        groupId: makeId('AGPA'),
        groupName,
        path: '/',
        accountId: ctx.accountId,
        createdAt: new Date().toISOString(),
        attachedPolicyArns: [],
        inlinePolicies: {},
      };
      acct.iam.groups[groupName] = group;
      return { ok: true, data: { Group: group }, trace };
    }

    case 'AddGroupToGroup': {
      // Explicit AWS rule: IAM groups CANNOT be nested inside other IAM groups!
      const trace = check('iam:AddUserToGroup', `arn:aws:iam::${ctx.accountId}:group/*`);
      return {
        ok: false,
        errorCode: 'ValidationError',
        error:
          'AWS IAM does NOT support nesting IAM Groups inside other IAM Groups. Groups can only contain IAM Users.',
        trace,
      };
    }

    case 'AddUserToGroup': {
      const userName = String(params.UserName || '');
      const groupName = String(params.GroupName || '');
      const trace = check('iam:AddUserToGroup', `arn:aws:iam::${ctx.accountId}:group/${groupName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      const group = acct.iam.groups[groupName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      if (!group) return { ok: false, errorCode: 'NoSuchEntity', error: `Group ${groupName} not found.`, trace };
      if (!user.groupNames.includes(groupName)) {
        user.groupNames.push(groupName);
      }
      return { ok: true, data: { User: user, Group: group }, trace };
    }

    case 'RemoveUserFromGroup': {
      const userName = String(params.UserName || '');
      const groupName = String(params.GroupName || '');
      const trace = check('iam:RemoveUserFromGroup', `arn:aws:iam::${ctx.accountId}:group/${groupName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const user = acct.iam.users[userName];
      if (!user) return { ok: false, errorCode: 'NoSuchEntity', error: `User ${userName} not found.`, trace };
      user.groupNames = user.groupNames.filter((g) => g !== groupName);
      return { ok: true, data: { User: user }, trace };
    }

    case 'AttachGroupPolicy': {
      const groupName = String(params.GroupName || '');
      const policyArn = String(params.PolicyArn || '');
      const trace = check('iam:AttachGroupPolicy', `arn:aws:iam::${ctx.accountId}:group/${groupName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const group = acct.iam.groups[groupName];
      if (!group) return { ok: false, errorCode: 'NoSuchEntity', error: `Group ${groupName} not found.`, trace };
      if (!AWS_MANAGED_POLICIES[policyArn] && !acct.iam.customerPolicies[policyArn]) {
        return { ok: false, errorCode: 'NoSuchEntity', error: `Policy ${policyArn} not found.`, trace };
      }
      if (!group.attachedPolicyArns.includes(policyArn)) {
        group.attachedPolicyArns.push(policyArn);
      }
      return { ok: true, data: { Group: group }, trace };
    }

    case 'DetachGroupPolicy': {
      const groupName = String(params.GroupName || '');
      const policyArn = String(params.PolicyArn || '');
      const trace = check('iam:DetachGroupPolicy', `arn:aws:iam::${ctx.accountId}:group/${groupName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const group = acct.iam.groups[groupName];
      if (!group) return { ok: false, errorCode: 'NoSuchEntity', error: `Group ${groupName} not found.`, trace };
      group.attachedPolicyArns = group.attachedPolicyArns.filter((a) => a !== policyArn);
      return { ok: true, data: { Group: group }, trace };
    }

    case 'PutGroupPolicy': {
      const groupName = String(params.GroupName || '');
      const policyName = String(params.PolicyName || '');
      const policyDocument = params.PolicyDocument as PolicyDocument;
      const trace = check('iam:PutGroupPolicy', `arn:aws:iam::${ctx.accountId}:group/${groupName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const group = acct.iam.groups[groupName];
      if (!group) return { ok: false, errorCode: 'NoSuchEntity', error: `Group ${groupName} not found.`, trace };
      group.inlinePolicies[policyName] = policyDocument;
      return { ok: true, data: { Group: group }, trace };
    }

    // ROLES
    case 'ListRoles': {
      const trace = check('iam:ListRoles', `arn:aws:iam::${ctx.accountId}:role/*`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      return { ok: true, data: { Roles: Object.values(acct.iam.roles) }, trace };
    }

    case 'CreateRole': {
      const roleName = String(params.RoleName || '').trim();
      const assumeRolePolicyDocument = params.AssumeRolePolicyDocument as PolicyDocument;
      if (!roleName || !assumeRolePolicyDocument?.Statement) {
        return { ok: false, errorCode: 'ValidationError', error: 'RoleName and AssumeRolePolicyDocument are required.' };
      }
      if (hasGroupPrincipal(assumeRolePolicyDocument)) {
        return {
          ok: false,
          errorCode: 'MalformedPolicyDocument',
          error: 'Invalid Principal in Trust Policy: IAM Groups CANNOT be used as a Principal in AWS policies!',
        };
      }
      const arn = `arn:aws:iam::${ctx.accountId}:role/${roleName}`;
      const trace = check('iam:CreateRole', arn);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (acct.iam.roles[roleName]) {
        return { ok: false, errorCode: 'EntityAlreadyExists', error: `Role ${roleName} already exists.`, trace };
      }
      const role: IAMRole = {
        arn,
        roleId: makeId('AROA'),
        roleName,
        path: '/',
        accountId: ctx.accountId,
        createdAt: new Date().toISOString(),
        description: String(params.Description || ''),
        assumeRolePolicyDocument,
        attachedPolicyArns: [],
        inlinePolicies: {},
        maxSessionDuration: 3600,
        isServiceLinkedRole: false,
        tags: {},
      };
      acct.iam.roles[roleName] = role;
      return { ok: true, data: { Role: role }, trace };
    }

    case 'UpdateAssumeRolePolicy': {
      const roleName = String(params.RoleName || '');
      const doc = params.PolicyDocument as PolicyDocument;
      const role = acct.iam.roles[roleName];
      const trace = check('iam:UpdateAssumeRolePolicy', `arn:aws:iam::${ctx.accountId}:role/${roleName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!role) return { ok: false, errorCode: 'NoSuchEntity', error: `Role ${roleName} not found.`, trace };
      if (role.isServiceLinkedRole) {
        return {
          ok: false,
          errorCode: 'UnmodifiableEntity',
          error: 'Service-linked role trust policies are immutable and managed by AWS.',
          trace,
        };
      }
      if (hasGroupPrincipal(doc)) {
        return {
          ok: false,
          errorCode: 'MalformedPolicyDocument',
          error: 'IAM Groups cannot be referenced as a Principal in a Trust Policy.',
          trace,
        };
      }
      role.assumeRolePolicyDocument = doc;
      return { ok: true, data: { Role: role }, trace };
    }

    case 'CreateServiceLinkedRole': {
      const awsServiceName = String(params.AWSServiceName || 'autoscaling.amazonaws.com').trim();
      const shortName = awsServiceName.split('.')[0];
      const roleName = `AWSServiceRoleFor${shortName.charAt(0).toUpperCase() + shortName.slice(1)}`;
      const arn = `arn:aws:iam::${ctx.accountId}:role/aws-service-role/${awsServiceName}/${roleName}`;
      const trace = check('iam:CreateServiceLinkedRole', arn);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (acct.iam.roles[roleName]) {
        return { ok: false, errorCode: 'InvalidInput', error: `Service-linked role ${roleName} already exists.`, trace };
      }
      const slr: IAMRole = {
        arn,
        roleId: makeId('AROA'),
        roleName,
        path: `/aws-service-role/${awsServiceName}/`,
        accountId: ctx.accountId,
        createdAt: new Date().toISOString(),
        description: `Service-linked role for ${awsServiceName}`,
        assumeRolePolicyDocument: {
          Version: '2012-10-17',
          Statement: [
            {
              Effect: 'Allow',
              Principal: { Service: awsServiceName },
              Action: 'sts:AssumeRole',
            },
          ],
        },
        attachedPolicyArns: [
          AWS_MANAGED_POLICIES[`arn:aws:iam::aws:policy/aws-service-role/${roleName}`]
            ? `arn:aws:iam::aws:policy/aws-service-role/${roleName}`
            : 'arn:aws:iam::aws:policy/ReadOnlyAccess',
        ],
        inlinePolicies: {},
        maxSessionDuration: 3600,
        isServiceLinkedRole: true,
        serviceLinkedService: awsServiceName,
        tags: {},
      };
      acct.iam.roles[roleName] = slr;
      return { ok: true, data: { Role: slr }, trace };
    }

    case 'AttachRolePolicy': {
      const roleName = String(params.RoleName || '');
      const policyArn = String(params.PolicyArn || '');
      const trace = check('iam:AttachRolePolicy', `arn:aws:iam::${ctx.accountId}:role/${roleName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const role = acct.iam.roles[roleName];
      if (!role) return { ok: false, errorCode: 'NoSuchEntity', error: `Role ${roleName} not found.`, trace };
      if (role.isServiceLinkedRole) {
        return {
          ok: false,
          errorCode: 'UnmodifiableEntity',
          error: 'Service-linked role policies are immutable and cannot be modified by customers.',
          trace,
        };
      }
      if (!AWS_MANAGED_POLICIES[policyArn] && !acct.iam.customerPolicies[policyArn]) {
        return { ok: false, errorCode: 'NoSuchEntity', error: `Policy ${policyArn} not found.`, trace };
      }
      if (!role.attachedPolicyArns.includes(policyArn)) {
        role.attachedPolicyArns.push(policyArn);
      }
      return { ok: true, data: { Role: role }, trace };
    }

    case 'DetachRolePolicy': {
      const roleName = String(params.RoleName || '');
      const policyArn = String(params.PolicyArn || '');
      const trace = check('iam:DetachRolePolicy', `arn:aws:iam::${ctx.accountId}:role/${roleName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const role = acct.iam.roles[roleName];
      if (!role) return { ok: false, errorCode: 'NoSuchEntity', error: `Role ${roleName} not found.`, trace };
      if (role.isServiceLinkedRole) {
        return { ok: false, errorCode: 'UnmodifiableEntity', error: 'Cannot detach policies from a Service-Linked Role.', trace };
      }
      role.attachedPolicyArns = role.attachedPolicyArns.filter((a) => a !== policyArn);
      return { ok: true, data: { Role: role }, trace };
    }

    case 'PutRolePolicy': {
      const roleName = String(params.RoleName || '');
      const policyName = String(params.PolicyName || '');
      const doc = params.PolicyDocument as PolicyDocument;
      const trace = check('iam:PutRolePolicy', `arn:aws:iam::${ctx.accountId}:role/${roleName}`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const role = acct.iam.roles[roleName];
      if (!role) return { ok: false, errorCode: 'NoSuchEntity', error: `Role ${roleName} not found.`, trace };
      if (role.isServiceLinkedRole) {
        return { ok: false, errorCode: 'UnmodifiableEntity', error: 'Service-linked role policies cannot be modified.', trace };
      }
      role.inlinePolicies[policyName] = doc;
      return { ok: true, data: { Role: role }, trace };
    }

    // CUSTOMER MANAGED POLICIES
    case 'ListPolicies': {
      const trace = check('iam:ListPolicies', `arn:aws:iam::${ctx.accountId}:policy/*`);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const all = [
        ...Object.values(AWS_MANAGED_POLICIES),
        ...Object.values(acct.iam.customerPolicies),
      ];
      return { ok: true, data: { Policies: all }, trace };
    }

    case 'CreatePolicy': {
      const policyName = String(params.PolicyName || '').trim();
      const doc = params.PolicyDocument as PolicyDocument;
      if (!policyName || !doc?.Statement) {
        return { ok: false, errorCode: 'MalformedPolicyDocument', error: 'PolicyName and PolicyDocument are required.' };
      }
      const arn = `arn:aws:iam::${ctx.accountId}:policy/${policyName}`;
      const trace = check('iam:CreatePolicy', arn);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (acct.iam.customerPolicies[arn]) {
        return { ok: false, errorCode: 'EntityAlreadyExists', error: `Policy ${policyName} already exists.`, trace };
      }
      const pol: ManagedPolicy = {
        arn,
        policyId: makeId('ANPA'),
        policyName,
        isAwsManaged: false,
        path: '/',
        description: String(params.Description || ''),
        versions: [
          {
            versionId: 'v1',
            document: doc,
            isDefault: true,
            createDate: new Date().toISOString(),
          },
        ],
      };
      acct.iam.customerPolicies[arn] = pol;
      return { ok: true, data: { Policy: pol }, trace };
    }

    case 'CreatePolicyVersion': {
      const policyArn = String(params.PolicyArn || '');
      const doc = params.PolicyDocument as PolicyDocument;
      const setAsDefault = params.SetAsDefault !== false;
      const trace = check('iam:CreatePolicyVersion', policyArn);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      const pol = acct.iam.customerPolicies[policyArn];
      if (!pol) {
        return { ok: false, errorCode: 'NoSuchEntity', error: `Customer managed policy ${policyArn} not found.`, trace };
      }
      if (pol.versions.length >= 5) {
        pol.versions.shift();
      }
      if (setAsDefault) {
        pol.versions.forEach((v) => {
          v.isDefault = false;
        });
      }
      const nextNum =
        Math.max(...pol.versions.map((v) => Number(v.versionId.replace('v', '')) || 1)) + 1;
      pol.versions.push({
        versionId: `v${nextNum}`,
        document: doc,
        isDefault: setAsDefault,
        createDate: new Date().toISOString(),
      });
      return { ok: true, data: { Policy: pol }, trace };
    }

    case 'SimulatePrincipalPolicy': {
      const permTrace = check('iam:SimulatePrincipalPolicy', `arn:aws:iam::${ctx.accountId}:*`);
      if (permTrace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: permTrace.summary, trace: permTrace };
      }
      const principalArn = String(params.PrincipalArn || ctx.principalArn);
      const simAction = String(params.ActionName || 's3:ListAllMyBuckets');
      const simResource = String(params.ResourceArn || '*');
      const simRegion = String(params.Region || ctx.region);
      const simMfa = params.MfaAuthenticated !== undefined ? Boolean(params.MfaAuthenticated) : ctx.mfaAuthenticated;
      const simIp = String(params.SourceIp || ctx.sourceIp);

      // Build synthetic RequestContext for target principal
      let simCtx: RequestContext;
      if (principalArn.endsWith(':root')) {
        const acctId = principalArn.split(':')[4] || ctx.accountId;
        simCtx = {
          accountId: acctId,
          principalType: 'root',
          principalArn,
          region: simRegion,
          sourceIp: simIp,
          mfaAuthenticated: simMfa,
        };
      } else if (principalArn.includes(':user/')) {
        const acctId = principalArn.split(':')[4] || ctx.accountId;
        const userName = principalArn.split('/').pop() || '';
        simCtx = {
          accountId: acctId,
          principalType: 'iam-user',
          principalArn,
          userName,
          region: simRegion,
          sourceIp: simIp,
          mfaAuthenticated: simMfa,
        };
      } else {
        const acctId = principalArn.split(':')[4] || ctx.accountId;
        const targetRole = Object.values(state.accounts[acctId]?.iam.roles ?? {}).find(
          (r) => r.arn === principalArn
        );
        simCtx = {
          accountId: acctId,
          principalType: targetRole?.isServiceLinkedRole ? 'service-linked-role' : 'assumed-role',
          principalArn,
          roleArn: principalArn,
          region: simRegion,
          sourceIp: simIp,
          mfaAuthenticated: simMfa,
        };
      }

      const simResult = evaluatePolicy(state, {
        service: simAction.split(':')[0] || 'iam',
        operation: 'SimulatePrincipalPolicy',
        action: simAction,
        resource: simResource,
        ctx: simCtx,
        targetAccountId: String(params.TargetAccountId || simCtx.accountId),
      });

      return { ok: true, data: { SimulationTrace: simResult }, trace: permTrace };
    }

    default:
      return { ok: false, errorCode: 'UnsupportedOperation', error: `Unsupported IAM operation: ${operation}` };
  }
}
