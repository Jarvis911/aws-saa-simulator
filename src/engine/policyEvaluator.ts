import { matchAction, matchResource, matchWildcard, toArray } from './arn';
import { AWS_MANAGED_POLICIES } from './awsManagedPolicies';
import { buildConditionContext, evaluateConditions } from './conditions';
import {
  AwsAccount,
  AwsState,
  EvaluationTrace,
  IAMRole,
  MatchedStatementDetail,
  PolicyDocument,
  PolicyLayerTrace,
  PolicyStatement,
  PrincipalSpec,
  RequestContext,
  ScpLayerTrace,
  ScpNodeEvaluation,
} from './types';

function resolveManagedPolicyDoc(account: AwsAccount | undefined, arn: string): PolicyDocument | null {
  const awsPol = AWS_MANAGED_POLICIES[arn];
  if (awsPol) {
    const def = awsPol.versions.find((v) => v.isDefault) ?? awsPol.versions[0];
    return def?.document ?? null;
  }
  if (account) {
    const cust = account.iam.customerPolicies[arn];
    if (cust) {
      const def = cust.versions.find((v) => v.isDefault) ?? cust.versions[0];
      return def?.document ?? null;
    }
  }
  return null;
}

export function evaluatePrincipalMatch(
  principalSpec: PrincipalSpec | undefined,
  ctx: RequestContext,
  servicePrincipal?: string
): boolean {
  if (!principalSpec) return false;
  if (principalSpec === '*') return true;

  if (typeof principalSpec === 'object') {
    if (principalSpec.AWS !== undefined) {
      const entries = toArray(principalSpec.AWS);
      for (const entry of entries) {
        if (entry === '*') return true;
        // Account ID or account root ARN trusts any principal in that account
        if (entry === ctx.accountId || entry === `arn:aws:iam::${ctx.accountId}:root`) {
          return true;
        }
        // Reject IAM Group ARN as principal
        if (/^arn:aws:iam::\d{12}:group\//.test(entry)) {
          continue;
        }
        if (entry === ctx.principalArn) return true;
        if (ctx.roleArn && entry === ctx.roleArn) return true;
        if (matchWildcard(entry, ctx.principalArn, false)) return true;
      }
    }

    if (principalSpec.Service !== undefined && servicePrincipal) {
      const services = toArray(principalSpec.Service);
      if (services.some((s) => s === '*' || s.toLowerCase() === servicePrincipal.toLowerCase())) {
        return true;
      }
    }

    if (principalSpec.Federated !== undefined) {
      const feds = toArray(principalSpec.Federated);
      if (feds.some((f) => f === '*' || f === ctx.principalArn)) {
        return true;
      }
    }
  }

  return false;
}

function evalStatements(
  policies: Array<{ name: string; source: string; doc: PolicyDocument }>,
  action: string,
  resource: string,
  condVars: Record<string, string>,
  options?: {
    checkPrincipal?: boolean;
    ctx?: RequestContext;
    servicePrincipal?: string;
  }
): { matchedAllow: MatchedStatementDetail[]; matchedDeny: MatchedStatementDetail[] } {
  const matchedAllow: MatchedStatementDetail[] = [];
  const matchedDeny: MatchedStatementDetail[] = [];

  for (const pol of policies) {
    for (const stmt of pol.doc.Statement) {
      if (options?.checkPrincipal && options.ctx) {
        if (!evaluatePrincipalMatch(stmt.Principal, options.ctx, options.servicePrincipal)) {
          continue;
        }
      }
      if (!matchAction(stmt, action)) continue;
      if (!matchResource(stmt, resource, condVars)) continue;
      const condRes = evaluateConditions(stmt.Condition, condVars);
      if (!condRes.matched) continue;

      const detail: MatchedStatementDetail = {
        policyName: pol.name,
        policySource: pol.source,
        sid: stmt.Sid,
        effect: stmt.Effect,
        reason: `${stmt.Effect} matched ${action} on ${resource} (${condRes.reason})`,
      };

      if (stmt.Effect === 'Deny') {
        matchedDeny.push(detail);
      } else if (stmt.Effect === 'Allow') {
        matchedAllow.push(detail);
      }
    }
  }

  return { matchedAllow, matchedDeny };
}

/**
 * Walks Root -> OU(s) -> Account and evaluates SCPs at EVERY node.
 * Every node in the chain must have >=1 Allow and 0 Explicit Denies.
 */
export function evaluateScpHierarchy(
  state: AwsState,
  accountId: string,
  isServiceLinkedRole: boolean,
  action: string,
  resource: string,
  condVars: Record<string, string>
): ScpLayerTrace {
  const org = state.organization;
  if (!org) {
    return {
      applicable: false,
      decision: 'NOT_APPLICABLE',
      reason: 'Account is not in an AWS Organization.',
      nodes: [],
    };
  }
  if (org.featureSet !== 'ALL') {
    return {
      applicable: false,
      decision: 'NOT_APPLICABLE',
      reason: 'Organization uses Consolidated Billing only; SCPs require All Features.',
      nodes: [],
    };
  }
  if (!org.root.scpEnabled) {
    return {
      applicable: false,
      decision: 'NOT_APPLICABLE',
      reason: 'Service Control Policies policy type is not enabled on Organization Root.',
      nodes: [],
    };
  }
  if (accountId === org.managementAccountId) {
    return {
      applicable: false,
      decision: 'NOT_APPLICABLE',
      reason: 'Management Account is ALWAYS exempt from SCPs in AWS.',
      nodes: [],
    };
  }
  if (isServiceLinkedRole) {
    return {
      applicable: false,
      decision: 'NOT_APPLICABLE',
      reason: 'Service-linked roles are exempt from SCP restrictions in AWS.',
      nodes: [],
    };
  }

  const acct = state.accounts[accountId];
  if (!acct) {
    return {
      applicable: false,
      decision: 'NOT_APPLICABLE',
      reason: `Account ${accountId} not found.`,
      nodes: [],
    };
  }

  // Build path from account up to root, then reverse so Root -> OU1 -> ... -> Account
  const chain: Array<{ id: string; name: string; type: 'ROOT' | 'OU' | 'ACCOUNT' }> = [
    { id: acct.id, name: `${acct.name} (${acct.id})`, type: 'ACCOUNT' },
  ];
  let cursor = acct.parentId;
  const visited = new Set<string>();
  while (cursor && !visited.has(cursor)) {
    visited.add(cursor);
    if (cursor === org.root.id) {
      chain.push({ id: org.root.id, name: org.root.name, type: 'ROOT' });
      break;
    }
    const ou = org.ous[cursor];
    if (!ou) break;
    chain.push({ id: ou.id, name: `${ou.name} (${ou.id})`, type: 'OU' });
    cursor = ou.parentId;
  }
  chain.reverse();

  const nodes: ScpNodeEvaluation[] = [];
  let overallDecision: 'ALLOW' | 'EXPLICIT_DENY' | 'IMPLICIT_DENY' = 'ALLOW';

  for (const node of chain) {
    const attachedIds = org.scpAttachments[node.id] ?? [];
    const scps = attachedIds
      .map((id) => org.scps[id])
      .filter((s): s is NonNullable<typeof s> => Boolean(s));

    const policies = scps.map((s) => ({
      name: s.name,
      source: `SCP on ${node.type}: ${node.name}`,
      doc: s.document,
    }));

    const { matchedAllow, matchedDeny } = evalStatements(policies, action, resource, condVars);

    let nodeDecision: 'ALLOW' | 'EXPLICIT_DENY' | 'IMPLICIT_DENY';
    let reason: string;

    if (matchedDeny.length > 0) {
      nodeDecision = 'EXPLICIT_DENY';
      reason = `Explicit Deny in SCP "${matchedDeny[0].policyName}" at ${node.type} "${node.name}".`;
      overallDecision = 'EXPLICIT_DENY';
    } else if (matchedAllow.length > 0) {
      nodeDecision = 'ALLOW';
      reason = `Allowed by SCP "${matchedAllow[0].policyName}" at ${node.type} "${node.name}".`;
    } else {
      nodeDecision = 'IMPLICIT_DENY';
      reason =
        scps.length === 0
          ? `No SCP attached at ${node.type} "${node.name}" -> Implicit Deny (SCPs require an Allow at every level!).`
          : `Attached SCP(s) at ${node.type} "${node.name}" did not explicitly Allow "${action}" -> Implicit Deny.`;
      if (overallDecision !== 'EXPLICIT_DENY') {
        overallDecision = 'IMPLICIT_DENY';
      }
    }

    nodes.push({
      nodeId: node.id,
      nodeName: node.name,
      nodeType: node.type,
      attachedScps: scps.map((s) => ({ id: s.id, name: s.name })),
      decision: nodeDecision,
      matchedStatements: [...matchedDeny, ...matchedAllow],
      reason,
    });
  }

  return {
    applicable: true,
    decision: overallDecision,
    reason:
      overallDecision === 'ALLOW'
        ? 'Allowed at every node from Root down to the target account.'
        : nodes.find((n) => n.decision !== 'ALLOW')?.reason ?? 'Denied by SCP.',
    nodes,
  };
}

function collectIdentityPolicies(
  account: AwsAccount,
  ctx: RequestContext
): Array<{ name: string; source: string; doc: PolicyDocument }> {
  const list: Array<{ name: string; source: string; doc: PolicyDocument }> = [];

  if (ctx.principalType === 'iam-user' && ctx.userName) {
    const user = account.iam.users[ctx.userName];
    if (!user) return list;

    for (const [polName, doc] of Object.entries(user.inlinePolicies)) {
      list.push({ name: polName, source: `User Inline (${user.userName})`, doc });
    }
    for (const arn of user.attachedPolicyArns) {
      const doc = resolveManagedPolicyDoc(account, arn);
      if (doc) {
        const name = arn.split('/').pop() ?? arn;
        list.push({ name, source: `User Managed (${user.userName})`, doc });
      }
    }
    for (const gName of user.groupNames) {
      const group = account.iam.groups[gName];
      if (!group) continue;
      for (const [polName, doc] of Object.entries(group.inlinePolicies)) {
        list.push({ name: polName, source: `Group Inline (${gName})`, doc });
      }
      for (const arn of group.attachedPolicyArns) {
        const doc = resolveManagedPolicyDoc(account, arn);
        if (doc) {
          const name = arn.split('/').pop() ?? arn;
          list.push({ name, source: `Group Managed (${gName})`, doc });
        }
      }
    }
  } else if (
    (ctx.principalType === 'assumed-role' || ctx.principalType === 'service-linked-role') &&
    ctx.roleArn
  ) {
    const role = Object.values(account.iam.roles).find((r) => r.arn === ctx.roleArn);
    if (!role) return list;
    for (const [polName, doc] of Object.entries(role.inlinePolicies)) {
      list.push({ name: polName, source: `Role Inline (${role.roleName})`, doc });
    }
    for (const arn of role.attachedPolicyArns) {
      const doc = resolveManagedPolicyDoc(account, arn);
      if (doc) {
        const name = arn.split('/').pop() ?? arn;
        list.push({ name, source: `Role Managed (${role.roleName})`, doc });
      }
    }
  }

  return list;
}

function getPermissionBoundaryArn(account: AwsAccount, ctx: RequestContext): string | undefined {
  if (ctx.principalType === 'iam-user' && ctx.userName) {
    return account.iam.users[ctx.userName]?.permissionBoundaryArn;
  }
  if (ctx.principalType === 'assumed-role' && ctx.roleArn) {
    return Object.values(account.iam.roles).find((r) => r.arn === ctx.roleArn)?.permissionBoundaryArn;
  }
  return undefined;
}

export interface EvaluateParams {
  service: string;
  operation: string;
  action: string;
  resource: string;
  ctx?: RequestContext;
  targetAccountId?: string;
  resourcePolicy?: PolicyDocument;
  servicePrincipal?: string;
  extraConditionVars?: Record<string, string>;
}

export function evaluatePolicy(state: AwsState, params: EvaluateParams): EvaluationTrace {
  const ctx = params.ctx ?? state.activeContext;
  const targetAccountId = params.targetAccountId ?? ctx.accountId;
  const isCrossAccount = ctx.accountId !== targetAccountId;
  const callerAccount = state.accounts[ctx.accountId];
  const isServiceLinkedRole = ctx.principalType === 'service-linked-role';

  const condVars = buildConditionContext(state, ctx, targetAccountId, params.extraConditionVars);

  // 1. Caller SCP check
  const scpTrace = evaluateScpHierarchy(
    state,
    ctx.accountId,
    isServiceLinkedRole,
    params.action,
    params.resource,
    condVars
  );

  // 1b. Target account SCP check if cross-account
  const targetScpTrace = isCrossAccount
    ? evaluateScpHierarchy(
        state,
        targetAccountId,
        isServiceLinkedRole,
        params.action,
        params.resource,
        condVars
      )
    : undefined;

  // 2. Identity Policies
  let identityTrace: PolicyLayerTrace;
  if (ctx.principalType === 'root') {
    identityTrace = {
      evaluated: true,
      decision: 'ALLOW',
      reason:
        'Root User has unrestricted identity permissions within its account (note: Member Account Root Users are STILL restricted by SCPs!).',
      matchedAllow: [
        {
          policyName: 'RootAccountImplicitFullAccess',
          policySource: `Root User (${ctx.accountId})`,
          effect: 'Allow',
          reason: 'Root user identity bypasses identity policies.',
        },
      ],
      matchedDeny: [],
    };
  } else if (!callerAccount) {
    identityTrace = {
      evaluated: true,
      decision: 'IMPLICIT_DENY',
      reason: `Caller account ${ctx.accountId} does not exist.`,
      matchedAllow: [],
      matchedDeny: [],
    };
  } else {
    const idPolicies = collectIdentityPolicies(callerAccount, ctx);
    const { matchedAllow, matchedDeny } = evalStatements(
      idPolicies,
      params.action,
      params.resource,
      condVars
    );
    const decision =
      matchedDeny.length > 0
        ? 'EXPLICIT_DENY'
        : matchedAllow.length > 0
          ? 'ALLOW'
          : 'IMPLICIT_DENY';
    identityTrace = {
      evaluated: true,
      decision,
      reason:
        decision === 'EXPLICIT_DENY'
          ? `Explicit Deny in ${matchedDeny[0].policySource} (${matchedDeny[0].policyName}).`
          : decision === 'ALLOW'
            ? `Allowed by ${matchedAllow.map((a) => `${a.policyName} [${a.policySource}]`).join(', ')}.`
            : `No identity policy allowed "${params.action}" on "${params.resource}" -> Implicit Deny.`,
      matchedAllow,
      matchedDeny,
    };
  }

  // 3. Permission Boundary
  const boundaryArn = callerAccount ? getPermissionBoundaryArn(callerAccount, ctx) : undefined;
  let boundaryTrace: PolicyLayerTrace;
  if (!boundaryArn || !callerAccount) {
    boundaryTrace = {
      evaluated: false,
      decision: 'NOT_APPLICABLE',
      reason: 'No IAM Permission Boundary attached to principal.',
      matchedAllow: [],
      matchedDeny: [],
    };
  } else {
    const bDoc = resolveManagedPolicyDoc(callerAccount, boundaryArn);
    if (!bDoc) {
      boundaryTrace = {
        evaluated: true,
        decision: 'IMPLICIT_DENY',
        reason: `Attached Permission Boundary ${boundaryArn} not found.`,
        matchedAllow: [],
        matchedDeny: [],
      };
    } else {
      const bName = boundaryArn.split('/').pop() ?? boundaryArn;
      const { matchedAllow, matchedDeny } = evalStatements(
        [{ name: bName, source: 'Permission Boundary', doc: bDoc }],
        params.action,
        params.resource,
        condVars
      );
      const decision =
        matchedDeny.length > 0
          ? 'EXPLICIT_DENY'
          : matchedAllow.length > 0
            ? 'ALLOW'
            : 'IMPLICIT_DENY';
      boundaryTrace = {
        evaluated: true,
        decision,
        reason:
          decision === 'ALLOW'
            ? `Action within Permission Boundary "${bName}".`
            : `Blocked by Permission Boundary "${bName}" (${decision}).`,
        matchedAllow,
        matchedDeny,
      };
    }
  }

  // 4. Resource-based Policy
  let resourceTrace: PolicyLayerTrace;
  if (!params.resourcePolicy) {
    resourceTrace = {
      evaluated: false,
      decision: 'NOT_APPLICABLE',
      reason: 'Target resource has no resource-based policy attached.',
      matchedAllow: [],
      matchedDeny: [],
    };
  } else {
    const { matchedAllow, matchedDeny } = evalStatements(
      [{ name: 'ResourcePolicy', source: `Resource (${targetAccountId})`, doc: params.resourcePolicy }],
      params.action,
      params.resource,
      condVars,
      { checkPrincipal: true, ctx, servicePrincipal: params.servicePrincipal }
    );
    const decision =
      matchedDeny.length > 0
        ? 'EXPLICIT_DENY'
        : matchedAllow.length > 0
          ? 'ALLOW'
          : 'IMPLICIT_DENY';
    resourceTrace = {
      evaluated: true,
      decision,
      reason:
        decision === 'EXPLICIT_DENY'
          ? 'Explicit Deny in resource-based policy.'
          : decision === 'ALLOW'
            ? 'Allowed by resource-based policy.'
            : 'Resource-based policy did not grant access to this principal.',
      matchedAllow,
      matchedDeny,
    };
  }

  // Combine per official AWS policy evaluation logic
  let decision: 'ALLOW' | 'EXPLICIT_DENY' | 'IMPLICIT_DENY' = 'IMPLICIT_DENY';
  let deniedByLayer: EvaluationTrace['deniedByLayer'] = 'NONE';
  let summary = '';
  let examNote: string | undefined;

  const explicitDenyLayer =
    scpTrace.decision === 'EXPLICIT_DENY'
      ? 'SCP'
      : targetScpTrace?.decision === 'EXPLICIT_DENY'
        ? 'SCP'
        : boundaryTrace.decision === 'EXPLICIT_DENY'
          ? 'BOUNDARY'
          : identityTrace.decision === 'EXPLICIT_DENY'
            ? 'IDENTITY'
            : resourceTrace.decision === 'EXPLICIT_DENY'
              ? 'RESOURCE'
              : null;

  if (explicitDenyLayer) {
    decision = 'EXPLICIT_DENY';
    deniedByLayer = explicitDenyLayer;
    summary = `EXPLICIT DENY at ${explicitDenyLayer} layer overrides all Allow statements.`;
    if (ctx.principalType === 'root' && explicitDenyLayer === 'SCP') {
      examNote =
        'SAA-C03 Exam Trap: SCPs DO restrict the Root User of Member Accounts (only the Management Account is exempt!).';
    }
  } else if (scpTrace.applicable && scpTrace.decision !== 'ALLOW') {
    decision = 'IMPLICIT_DENY';
    deniedByLayer = 'SCP';
    summary = `Blocked by Caller SCP: ${scpTrace.reason}`;
    examNote =
      'SAA-C03 Exam Rule: SCPs form an intersection from Root -> OU -> Account. Every level must have an Allow (e.g., FullAWSAccess) and 0 Denies.';
  } else if (targetScpTrace?.applicable && targetScpTrace.decision !== 'ALLOW') {
    decision = 'IMPLICIT_DENY';
    deniedByLayer = 'SCP';
    summary = `Blocked by Target Account SCP: ${targetScpTrace.reason}`;
  } else if (boundaryTrace.evaluated && boundaryTrace.decision !== 'ALLOW') {
    decision = 'IMPLICIT_DENY';
    deniedByLayer = 'BOUNDARY';
    summary = `Blocked by IAM Permission Boundary: ${boundaryTrace.reason}`;
    examNote =
      'Permission Boundaries set the maximum permissions an identity can have; they do not grant permissions by themselves.';
  } else if (isCrossAccount) {
    // Cross-account requires BOTH Identity Allow AND Resource Policy Allow
    // Exception: Root user in caller account still needs Resource Policy Allow, and Identity is implicitly Allow
    if (identityTrace.decision === 'ALLOW' && resourceTrace.decision === 'ALLOW') {
      decision = 'ALLOW';
      deniedByLayer = 'NONE';
      summary = 'Cross-account access ALLOWED (both Identity Policy and Resource Policy permit it).';
    } else if (identityTrace.decision !== 'ALLOW') {
      decision = 'IMPLICIT_DENY';
      deniedByLayer = 'IDENTITY';
      summary = 'Cross-account access DENIED: Caller Identity Policy does not allow this action.';
      examNote =
        'Cross-account rule: Unlike same-account access (OR), cross-account access requires BOTH Identity Policy AND Resource Policy to Allow.';
    } else {
      decision = 'IMPLICIT_DENY';
      deniedByLayer = 'RESOURCE';
      summary = 'Cross-account access DENIED: Target Resource Policy does not trust or allow the caller.';
      examNote =
        'Cross-account rule: Caller Identity Policy allowed it, but Target Resource Policy did not grant cross-account access.';
    }
  } else {
    // Same-account: Identity Allow OR Resource Policy Allow
    if (identityTrace.decision === 'ALLOW' || resourceTrace.decision === 'ALLOW') {
      decision = 'ALLOW';
      deniedByLayer = 'NONE';
      summary =
        identityTrace.decision === 'ALLOW'
          ? `ALLOWED by Identity Policy (${identityTrace.matchedAllow[0]?.policyName ?? 'Root'}).`
          : 'ALLOWED by Resource-based Policy (same-account OR rule).';
    } else {
      decision = 'IMPLICIT_DENY';
      deniedByLayer = 'IDENTITY';
      summary = `IMPLICIT DENY: Neither Identity Policy nor Resource Policy allowed "${params.action}".`;
    }
  }

  return {
    id: `tr-${globalThis.crypto?.randomUUID ? globalThis.crypto.randomUUID().slice(0, 8) : Math.random().toString(36).slice(2, 10)}`,
    timestamp: new Date().toISOString(),
    service: params.service,
    operation: params.operation,
    action: params.action,
    resource: params.resource,
    requestContext: { ...ctx },
    targetAccountId,
    isCrossAccount,
    decision,
    deniedByLayer,
    scpTrace,
    targetScpTrace,
    identityTrace,
    boundaryTrace,
    resourceTrace,
    summary,
    examNote,
  };
}

/**
 * Evaluates STS AssumeRole:
 * 1. Caller must be allowed to call `sts:AssumeRole` on target role ARN (Identity + Caller SCP + Boundary)
 * 2. Target role's Trust Policy (AssumeRolePolicyDocument) must allow caller principal (+ Conditions like sts:ExternalId)
 * 3. Target account's SCP must allow `sts:AssumeRole`
 */
export function evaluateAssumeRoleTrust(
  state: AwsState,
  targetRole: IAMRole,
  callerCtx: RequestContext,
  externalId?: string
): EvaluationTrace {
  const ctxWithExt: RequestContext = {
    ...callerCtx,
    externalId: externalId ?? callerCtx.externalId,
  };

  // First check caller's permission to call sts:AssumeRole
  const callerCheck = evaluatePolicy(state, {
    service: 'sts',
    operation: 'AssumeRole',
    action: 'sts:AssumeRole',
    resource: targetRole.arn,
    ctx: ctxWithExt,
    targetAccountId: callerCtx.accountId, // check caller's own identity & SCP first
  });

  if (callerCheck.decision !== 'ALLOW') {
    callerCheck.examNote =
      'To call sts:AssumeRole, the caller must have Identity Policy permission for sts:AssumeRole on the target Role ARN (and pass SCPs).';
    return callerCheck;
  }

  const condVars = buildConditionContext(state, ctxWithExt, targetRole.accountId);
  const targetScp = evaluateScpHierarchy(
    state,
    targetRole.accountId,
    targetRole.isServiceLinkedRole,
    'sts:AssumeRole',
    targetRole.arn,
    condVars
  );

  // Evaluate role's Trust Policy (resource-like check on sts:AssumeRole)
  const trustPolicies = [
    {
      name: `TrustPolicy (${targetRole.roleName})`,
      source: `Role Trust Policy (${targetRole.accountId})`,
      doc: targetRole.assumeRolePolicyDocument,
    },
  ];
  const { matchedAllow, matchedDeny } = evalStatements(
    trustPolicies,
    'sts:AssumeRole',
    '*', // Trust policies in AWS omit Resource (implicitly the role itself) — handle below!
    condVars,
    { checkPrincipal: true, ctx: ctxWithExt }
  );

  // Note: Trust policies in AWS do NOT require a Resource field on statements!
  // Re-evaluate trust statements ignoring Resource field if Resource is undefined.
  const trustAllow: MatchedStatementDetail[] = [...matchedAllow];
  const trustDeny: MatchedStatementDetail[] = [...matchedDeny];
  if (trustAllow.length === 0 && trustDeny.length === 0) {
    for (const stmt of targetRole.assumeRolePolicyDocument.Statement) {
      if (stmt.Resource !== undefined) continue; // already checked above
      if (!evaluatePrincipalMatch(stmt.Principal, ctxWithExt)) continue;
      if (!matchAction(stmt, 'sts:AssumeRole')) continue;
      const condRes = evaluateConditions(stmt.Condition, condVars);
      if (!condRes.matched) continue;
      const detail: MatchedStatementDetail = {
        policyName: `TrustPolicy (${targetRole.roleName})`,
        policySource: `Role Trust Policy (${targetRole.accountId})`,
        sid: stmt.Sid,
        effect: stmt.Effect,
        reason: `${stmt.Effect} trust match for ${ctxWithExt.principalArn} (${condRes.reason})`,
      };
      if (stmt.Effect === 'Deny') trustDeny.push(detail);
      else trustAllow.push(detail);
    }
  }

  const trustDecision: PolicyLayerTrace['decision'] =
    trustDeny.length > 0 ? 'EXPLICIT_DENY' : trustAllow.length > 0 ? 'ALLOW' : 'IMPLICIT_DENY';

  const trustLayer: PolicyLayerTrace = {
    evaluated: true,
    decision: trustDecision,
    reason:
      trustDecision === 'ALLOW'
        ? `Role "${targetRole.roleName}" Trust Policy trusts ${ctxWithExt.principalArn}.`
        : trustDecision === 'EXPLICIT_DENY'
          ? `Role "${targetRole.roleName}" Trust Policy explicitly denied assumption.`
          : `Role "${targetRole.roleName}" Trust Policy does NOT trust ${ctxWithExt.principalArn} (or Condition like sts:ExternalId / MFA failed).`,
    matchedAllow: trustAllow,
    matchedDeny: trustDeny,
  };

  let finalDecision: EvaluationTrace['decision'] = 'ALLOW';
  let deniedByLayer: EvaluationTrace['deniedByLayer'] = 'NONE';
  let summary = `STS AssumeRole ALLOWED for ${targetRole.arn}.`;

  if (targetScp.decision === 'EXPLICIT_DENY' || trustDecision === 'EXPLICIT_DENY') {
    finalDecision = 'EXPLICIT_DENY';
    deniedByLayer = targetScp.decision === 'EXPLICIT_DENY' ? 'SCP' : 'TRUST';
    summary =
      deniedByLayer === 'SCP'
        ? `Target account SCP explicitly denied sts:AssumeRole.`
        : trustLayer.reason;
  } else if (targetScp.applicable && targetScp.decision !== 'ALLOW') {
    finalDecision = 'IMPLICIT_DENY';
    deniedByLayer = 'SCP';
    summary = `Target account SCP failed to allow sts:AssumeRole: ${targetScp.reason}`;
  } else if (trustDecision !== 'ALLOW') {
    finalDecision = 'IMPLICIT_DENY';
    deniedByLayer = 'TRUST';
    summary = trustLayer.reason;
  }

  return {
    ...callerCheck,
    targetAccountId: targetRole.accountId,
    isCrossAccount: callerCtx.accountId !== targetRole.accountId,
    targetScpTrace: callerCtx.accountId !== targetRole.accountId ? targetScp : undefined,
    resourceTrace: trustLayer,
    decision: finalDecision,
    deniedByLayer,
    summary,
    examNote:
      finalDecision === 'ALLOW'
        ? 'AssumeRole succeeds: caller Identity Policy allows sts:AssumeRole AND Role Trust Policy trusts caller.'
        : 'Remember: Roles have TWO policies — Trust Policy (who can assume) & Permissions Policy (what the role can do).',
  };
}
