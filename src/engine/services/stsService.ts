import { evaluateAssumeRoleTrust } from '../policyEvaluator';
import { AwsState, IAMRole, RequestContext, STSSession } from '../types';
import { ServiceResult } from './iamService';

function findRoleByArn(state: AwsState, roleArn: string): IAMRole | undefined {
  for (const acct of Object.values(state.accounts)) {
    const found = Object.values(acct.iam.roles).find((r) => r.arn === roleArn);
    if (found) return found;
  }
  return undefined;
}

export function handleStsOperation(
  state: AwsState,
  operation: string,
  params: Record<string, unknown>,
  ctx: RequestContext
): ServiceResult {
  switch (operation) {
    case 'GetCallerIdentity': {
      // GetCallerIdentity in AWS ALWAYS succeeds regardless of IAM/SCP policies
      return {
        ok: true,
        data: {
          Account: ctx.accountId,
          Arn: ctx.principalArn,
          UserId:
            ctx.principalType === 'root'
              ? ctx.accountId
              : ctx.userName
                ? state.accounts[ctx.accountId]?.iam.users[ctx.userName]?.userId ?? ctx.userName
                : `${ctx.sessionId ?? 'AROA'}:${ctx.principalArn.split('/').pop()}`,
          PrincipalType: ctx.principalType,
        },
      };
    }

    case 'AssumeRole': {
      const roleArn = String(params.RoleArn || '');
      const sessionName = String(params.RoleSessionName || 'console-session');
      const externalId = params.ExternalId ? String(params.ExternalId) : undefined;
      const role = findRoleByArn(state, roleArn);
      if (!role) {
        return { ok: false, errorCode: 'NoSuchEntity', error: `Role ${roleArn} does not exist.` };
      }
      if (role.isServiceLinkedRole) {
        return {
          ok: false,
          errorCode: 'AccessDenied',
          error: 'Service-linked roles can only be assumed by their designated AWS service.',
        };
      }

      const trace = evaluateAssumeRoleTrust(state, role, ctx, externalId);
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }

      const sessionId = `sess-${Math.random().toString(36).slice(2, 10)}`;
      const assumedRoleArn = `arn:aws:sts::${role.accountId}:assumed-role/${role.roleName}/${sessionName}`;
      const session: STSSession = {
        sessionId,
        accessKeyId: `ASIA${Math.random().toString(36).slice(2, 14).toUpperCase()}`,
        secretAccessKey: `sec${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`,
        sessionToken: `IQoJb3JpZ2luX2VjE${Math.random().toString(36).slice(2)}`,
        assumedRoleArn,
        roleArn: role.arn,
        roleName: role.roleName,
        accountId: role.accountId,
        sessionName,
        sourcePrincipalArn: ctx.principalArn,
        sourceAccountId: ctx.accountId,
        expiration: new Date(Date.now() + role.maxSessionDuration * 1000).toISOString(),
        mfaAuthenticated: ctx.mfaAuthenticated,
        externalId,
      };
      state.stsSessions[sessionId] = session;

      return {
        ok: true,
        data: {
          Session: session,
          AssumedRoleUser: {
            Arn: assumedRoleArn,
            AssumedRoleId: `${role.roleId}:${sessionName}`,
          },
          Credentials: {
            AccessKeyId: session.accessKeyId,
            SecretAccessKey: session.secretAccessKey,
            SessionToken: session.sessionToken,
            Expiration: session.expiration,
          },
        },
        trace,
      };
    }

    case 'AssumeRoleWithWebIdentity': {
      const roleArn = String(params.RoleArn || '');
      const provider = String(params.Provider || 'accounts.google.com');
      const subject = String(params.WebIdentitySubject || 'user@example.com');
      const role = findRoleByArn(state, roleArn);
      if (!role) {
        return { ok: false, errorCode: 'NoSuchEntity', error: `Role ${roleArn} does not exist.` };
      }
      const fedCtx: RequestContext = {
        accountId: role.accountId,
        principalType: 'assumed-role',
        principalArn: provider,
        region: ctx.region,
        sourceIp: ctx.sourceIp,
        mfaAuthenticated: false,
      };
      // Check trust policy Federated match directly
      const hasFedTrust = role.assumeRolePolicyDocument.Statement.some((s) => {
        if (s.Effect !== 'Allow' || !s.Principal || typeof s.Principal !== 'object') return false;
        const feds = Array.isArray(s.Principal.Federated)
          ? s.Principal.Federated
          : s.Principal.Federated
            ? [s.Principal.Federated]
            : [];
        return feds.includes('*') || feds.includes(provider);
      });
      if (!hasFedTrust) {
        return {
          ok: false,
          errorCode: 'AccessDenied',
          error: `Role ${role.roleName} Trust Policy does not list Federated provider "${provider}".`,
        };
      }

      const sessionId = `web-${Math.random().toString(36).slice(2, 10)}`;
      const sessionName = subject.replace(/[^a-zA-Z0-9._-]/g, '_');
      const assumedRoleArn = `arn:aws:sts::${role.accountId}:assumed-role/${role.roleName}/${sessionName}`;
      const session: STSSession = {
        sessionId,
        accessKeyId: `ASIA${Math.random().toString(36).slice(2, 14).toUpperCase()}`,
        secretAccessKey: `websec${Math.random().toString(36).slice(2)}`,
        sessionToken: `WebIdTok${Math.random().toString(36).slice(2)}`,
        assumedRoleArn,
        roleArn: role.arn,
        roleName: role.roleName,
        accountId: role.accountId,
        sessionName,
        sourcePrincipalArn: `${provider}:${subject}`,
        sourceAccountId: role.accountId,
        expiration: new Date(Date.now() + 3600 * 1000).toISOString(),
        mfaAuthenticated: false,
        federatedProvider: provider,
      };
      state.stsSessions[sessionId] = session;
      void fedCtx;
      return { ok: true, data: { Session: session } };
    }

    default:
      return { ok: false, errorCode: 'UnsupportedOperation', error: `Unsupported STS operation: ${operation}` };
  }
}
