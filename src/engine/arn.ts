import { PolicyStatement } from './types';

export interface ParsedArn {
  valid: boolean;
  raw: string;
  partition: string;
  service: string;
  region: string;
  accountId: string;
  resource: string;
  resourceType?: string;
  resourceId?: string;
  notes: string[];
  error?: string;
}

/**
 * Parses an AWS ARN of the form:
 * arn:partition:service:region:account-id:resource
 * or arn:partition:service:region:account-id:resource-type/resource-id
 * or arn:partition:service:region:account-id:resource-type:resource-id
 */
export function parseArn(arn: string): ParsedArn {
  const trimmed = arn.trim();
  const parts = trimmed.split(':');
  if (parts.length < 6 || parts[0] !== 'arn') {
    return {
      valid: false,
      raw: arn,
      partition: '',
      service: '',
      region: '',
      accountId: '',
      resource: '',
      notes: [],
      error: 'ARN must start with "arn:" and have at least 6 colon-separated sections (arn:partition:service:region:account-id:resource).',
    };
  }

  const [, partition, service, region, accountId, ...rest] = parts;
  const resource = rest.join(':');
  const notes: string[] = [];

  if (!partition) {
    notes.push('Missing partition (standard AWS partition is "aws").');
  } else if (!['aws', 'aws-cn', 'aws-us-gov'].includes(partition)) {
    notes.push(`Unusual partition "${partition}" (standard is "aws").`);
  }

  if (!service) {
    notes.push('Service namespace is empty.');
  } else if (service === 'iam' || service === 's3' || service === 'organizations' || service === 'sts') {
    if (region === '') {
      notes.push(`Global service "${service}" correctly leaves region blank.`);
    } else {
      notes.push(`Note: "${service}" is typically global and leaves the region section empty.`);
    }
  } else if (!region) {
    notes.push(`Regional service "${service}" usually specifies a region (or wildcard "*").`);
  }

  if (service === 's3' && accountId === '') {
    notes.push('S3 bucket/object ARNs omit the account-id section (arn:aws:s3:::bucket-name).');
  } else if (accountId && accountId !== '*' && !/^\d{12}$/.test(accountId) && accountId !== 'aws') {
    notes.push(`Account ID "${accountId}" is not a standard 12-digit AWS account ID.`);
  }

  let resourceType: string | undefined;
  let resourceId: string | undefined;
  if (resource.includes('/')) {
    const idx = resource.indexOf('/');
    resourceType = resource.slice(0, idx);
    resourceId = resource.slice(idx + 1);
  } else if (resource.includes(':')) {
    const idx = resource.indexOf(':');
    resourceType = resource.slice(0, idx);
    resourceId = resource.slice(idx + 1);
  } else {
    resourceId = resource;
  }

  if (!resource) {
    return {
      valid: false,
      raw: arn,
      partition,
      service,
      region,
      accountId,
      resource,
      notes,
      error: 'ARN resource section cannot be empty.',
    };
  }

  return {
    valid: Boolean(partition && service && resource),
    raw: trimmed,
    partition,
    service,
    region,
    accountId,
    resource,
    resourceType,
    resourceId,
    notes,
  };
}

/**
 * Matches AWS IAM wildcard patterns (* = 0 or more chars, ? = exactly 1 char).
 */
export function matchWildcard(pattern: string, value: string, caseInsensitive = false): boolean {
  if (pattern === '*') return true;
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  const regexStr = '^' + escaped.replace(/\*/g, '.*').replace(/\?/g, '.') + '$';
  const flags = caseInsensitive ? 'i' : '';
  return new RegExp(regexStr, flags).test(value);
}

export function toArray<T>(val?: T | T[]): T[] {
  if (val === undefined) return [];
  return Array.isArray(val) ? val : [val];
}

/**
 * Replaces AWS IAM policy variables like ${aws:username}, ${aws:PrincipalAccount}, ${aws:userid}.
 */
export function substitutePolicyVariables(pattern: string, contextVars: Record<string, string>): string {
  return pattern.replace(/\$\{([^}]+)\}/g, (_full, key: string) => {
    const normalized = key.trim();
    if (normalized in contextVars) {
      return contextVars[normalized];
    }
    const lowerKey = Object.keys(contextVars).find((k) => k.toLowerCase() === normalized.toLowerCase());
    return lowerKey ? contextVars[lowerKey] : '';
  });
}

export function matchAction(stmt: PolicyStatement, action: string): boolean {
  if (stmt.Action !== undefined) {
    const patterns = toArray(stmt.Action);
    return patterns.some((p) => matchWildcard(p, action, true));
  }
  if (stmt.NotAction !== undefined) {
    const patterns = toArray(stmt.NotAction);
    return !patterns.some((p) => matchWildcard(p, action, true));
  }
  return false;
}

export function matchResource(
  stmt: PolicyStatement,
  resource: string,
  contextVars: Record<string, string>
): boolean {
  if (stmt.Resource !== undefined) {
    const patterns = toArray(stmt.Resource);
    return patterns.some((p) => matchWildcard(substitutePolicyVariables(p, contextVars), resource, false));
  }
  if (stmt.NotResource !== undefined) {
    const patterns = toArray(stmt.NotResource);
    return !patterns.some((p) => matchWildcard(substitutePolicyVariables(p, contextVars), resource, false));
  }
  // Resource-based policies or SCPs occasionally omit Resource only if invalid, default false unless specified
  return false;
}
