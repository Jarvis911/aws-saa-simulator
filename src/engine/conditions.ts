import { matchWildcard, substitutePolicyVariables, toArray } from './arn';
import { AwsState, ConditionBlock, RequestContext } from './types';

function ipv4ToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    num = (num << 8) | n;
  }
  return num >>> 0;
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [netIp, prefixStr] = cidr.includes('/') ? cidr.split('/') : [cidr, '32'];
  const ipNum = ipv4ToInt(ip);
  const netNum = ipv4ToInt(netIp);
  const prefix = Number(prefixStr);
  if (ipNum === null || netNum === null || Number.isNaN(prefix) || prefix < 0 || prefix > 32) {
    return false;
  }
  if (prefix === 0) return true;
  const mask = (~0 << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

export function buildConditionContext(
  state: AwsState,
  ctx: RequestContext,
  targetAccountId: string,
  extraVars: Record<string, string> = {}
): Record<string, string> {
  const acct = state.accounts[ctx.accountId];
  const user = ctx.userName && acct ? acct.iam.users[ctx.userName] : undefined;

  const principalTypeLabel =
    ctx.principalType === 'root'
      ? 'Root'
      : ctx.principalType === 'iam-user'
        ? 'User'
        : 'AssumedRole';

  const vars: Record<string, string> = {
    'aws:RequestedRegion': ctx.region,
    'aws:PrincipalAccount': ctx.accountId,
    'aws:PrincipalArn': ctx.principalArn,
    'aws:PrincipalType': principalTypeLabel,
    'aws:MultiFactorAuthPresent': ctx.mfaAuthenticated ? 'true' : 'false',
    'aws:SourceIp': ctx.sourceIp || '127.0.0.1',
    'aws:ResourceAccount': targetAccountId,
    'aws:CurrentTime': new Date().toISOString(),
  };

  if (ctx.userName) {
    vars['aws:username'] = ctx.userName;
  }
  if (user) {
    vars['aws:userid'] = user.userId;
  } else if (ctx.principalType === 'root') {
    vars['aws:userid'] = ctx.accountId;
  } else if (ctx.sessionId) {
    vars['aws:userid'] = ctx.sessionId;
  }
  if (ctx.externalId) {
    vars['sts:ExternalId'] = ctx.externalId;
  }
  if (state.organization) {
    vars['aws:PrincipalOrgID'] = state.organization.id;
  }

  return { ...vars, ...extraVars };
}

function getContextValue(condVars: Record<string, string>, rawKey: string): string | undefined {
  if (rawKey in condVars) return condVars[rawKey];
  const lower = rawKey.toLowerCase();
  const found = Object.keys(condVars).find((k) => k.toLowerCase() === lower);
  return found ? condVars[found] : undefined;
}

function evaluateSingleConditionValue(
  op: string,
  actual: string | undefined,
  expectedRaw: string,
  condVars: Record<string, string>
): boolean {
  const expected = substitutePolicyVariables(String(expectedRaw), condVars);

  switch (op) {
    case 'StringEquals':
      return actual !== undefined && actual === expected;
    case 'StringNotEquals':
      return actual === undefined || actual !== expected;
    case 'StringEqualsIgnoreCase':
      return actual !== undefined && actual.toLowerCase() === expected.toLowerCase();
    case 'StringNotEqualsIgnoreCase':
      return actual === undefined || actual.toLowerCase() !== expected.toLowerCase();
    case 'StringLike':
      return actual !== undefined && matchWildcard(expected, actual, false);
    case 'StringNotLike':
      return actual === undefined || !matchWildcard(expected, actual, false);
    case 'ArnEquals':
    case 'ArnLike':
      return actual !== undefined && matchWildcard(expected, actual, false);
    case 'ArnNotEquals':
    case 'ArnNotLike':
      return actual === undefined || !matchWildcard(expected, actual, false);
    case 'Bool': {
      const want = expected.toLowerCase() === 'true';
      if (actual === undefined) return false;
      return (actual.toLowerCase() === 'true') === want;
    }
    case 'IpAddress':
      return actual !== undefined && ipInCidr(actual, expected);
    case 'NotIpAddress':
      return actual === undefined || !ipInCidr(actual, expected);
    case 'Null': {
      const wantNull = expected.toLowerCase() === 'true';
      const isNull = actual === undefined || actual === '';
      return isNull === wantNull;
    }
    case 'NumericEquals':
      return actual !== undefined && Number(actual) === Number(expected);
    case 'NumericNotEquals':
      return actual === undefined || Number(actual) !== Number(expected);
    case 'NumericLessThan':
      return actual !== undefined && Number(actual) < Number(expected);
    case 'NumericLessThanEquals':
      return actual !== undefined && Number(actual) <= Number(expected);
    case 'NumericGreaterThan':
      return actual !== undefined && Number(actual) > Number(expected);
    case 'NumericGreaterThanEquals':
      return actual !== undefined && Number(actual) >= Number(expected);
    default:
      return false;
  }
}

/**
 * Evaluates a full IAM Condition block:
 * - AND across condition operators
 * - AND across condition keys inside an operator
 * - OR across multiple values for a single key (unless negated operator like StringNotEquals/NotIpAddress where AWS checks ALL values must not match)
 */
export function evaluateConditions(
  condition: ConditionBlock | undefined,
  condVars: Record<string, string>
): { matched: boolean; reason: string } {
  if (!condition || Object.keys(condition).length === 0) {
    return { matched: true, reason: 'No conditions' };
  }

  for (const [rawOp, keyMap] of Object.entries(condition)) {
    let op = rawOp;
    let setPrefix: 'ForAnyValue' | 'ForAllValues' | null = null;
    if (rawOp.startsWith('ForAnyValue:')) {
      setPrefix = 'ForAnyValue';
      op = rawOp.slice('ForAnyValue:'.length);
    } else if (rawOp.startsWith('ForAllValues:')) {
      setPrefix = 'ForAllValues';
      op = rawOp.slice('ForAllValues:'.length);
    }

    const isNegatedOp =
      op.includes('NotEquals') || op.includes('NotLike') || op === 'NotIpAddress';

    for (const [key, expectedSpec] of Object.entries(keyMap)) {
      const expectedValues = toArray(expectedSpec);
      const actual = getContextValue(condVars, key);

      if (setPrefix === 'ForAllValues' && actual === undefined) {
        continue;
      }

      if (isNegatedOp) {
        // For negated operators (e.g., StringNotEquals: [a, b]), actual must satisfy ALL values (not a AND not b)
        const allPass = expectedValues.every((exp) =>
          evaluateSingleConditionValue(op, actual, exp, condVars)
        );
        if (!allPass) {
          return {
            matched: false,
            reason: `Condition failed: ${rawOp} ${key} (actual="${actual ?? 'undefined'}")`,
          };
        }
      } else {
        const anyPass = expectedValues.some((exp) =>
          evaluateSingleConditionValue(op, actual, exp, condVars)
        );
        if (!anyPass) {
          return {
            matched: false,
            reason: `Condition failed: ${rawOp} ${key} (actual="${actual ?? 'undefined'}", expected=${JSON.stringify(expectedValues)})`,
          };
        }
      }
    }
  }

  return { matched: true, reason: 'All conditions satisfied' };
}
