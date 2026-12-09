import { AwsState, CloudTrailEvent, CWAlarm, CWLogGroup, CWMetricFilter } from '../types';

/**
 * Evaluates an AWS CloudWatch Logs filter pattern against a log message.
 * Supports:
 * - Empty pattern "" -> matches all events
 * - JSON patterns like { $.errorCode = "AccessDenied" }, !=, *, &&, ||
 * - Simple substring matching
 */
export function matchesLogFilterPattern(pattern: string, message: string): boolean {
  const trimmed = pattern.trim();
  if (!trimmed) return true;

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(message);
    } catch {
      return false;
    }
    const inner = trimmed.slice(1, -1).trim();
    // Split on || first, then &&
    const orClauses = inner.split('||').map((s) => s.trim());
    return orClauses.some((orClause) => {
      const andClauses = orClause.split('&&').map((s) => s.trim());
      return andClauses.every((clause) => evalJsonClause(clause, parsed));
    });
  }

  return message.toLowerCase().includes(trimmed.toLowerCase());
}

function getJsonPath(obj: unknown, pathExpr: string): unknown {
  const cleaned = pathExpr.replace(/^\$\.?/, '');
  if (!cleaned) return obj;
  const parts = cleaned.split('.');
  let cur: unknown = obj;
  for (const part of parts) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

function evalJsonClause(clause: string, obj: Record<string, unknown>): boolean {
  const clean = clause.replace(/^\(+|\)+$/g, '').trim();
  const neqMatch = clean.match(/^(\$\.[^\s!=]+)\s*!=\s*(.+)$/);
  if (neqMatch) {
    const val = getJsonPath(obj, neqMatch[1]);
    const expected = neqMatch[2].trim().replace(/^["']|["']$/g, '');
    if (expected === 'null') return val !== null && val !== undefined;
    return String(val ?? '') !== expected;
  }

  const eqMatch = clean.match(/^(\$\.[^\s=]+)\s*=\s*(.+)$/);
  if (eqMatch) {
    const val = getJsonPath(obj, eqMatch[1]);
    const expected = eqMatch[2].trim().replace(/^["']|["']$/g, '');
    if (expected === '*') return val !== undefined && val !== null;
    if (expected === 'null') return val === null || val === undefined;
    if (expected.includes('*')) {
      const escaped = expected.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      return val !== undefined && new RegExp(`^${escaped}$`, 'i').test(String(val));
    }
    return String(val ?? '') === expected;
  }

  // Existence check e.g. { $.errorCode }
  if (clean.startsWith('$.')) {
    return getJsonPath(obj, clean) !== undefined;
  }
  return false;
}

export function evaluateMetricFiltersForGroup(
  state: AwsState,
  accountId: string,
  logGroup: CWLogGroup,
  newMessages: string[]
): void {
  const account = state.accounts[accountId];
  if (!account) return;

  for (const mf of logGroup.metricFilters) {
    let added = 0;
    for (const msg of newMessages) {
      if (matchesLogFilterPattern(mf.filterPattern, msg)) {
        added += mf.metricValue || 1;
      }
    }
    if (added > 0) {
      mf.matchCount += added;
    }
  }

  // Re-evaluate all alarms in the account that reference any metric filter
  for (const alarm of Object.values(account.cwAlarms)) {
    updateAlarmState(account.cwLogGroups, alarm);
  }
}

export function updateAlarmState(
  logGroups: Record<string, CWLogGroup>,
  alarm: CWAlarm
): void {
  let total = 0;
  let foundFilter = false;
  for (const lg of Object.values(logGroups)) {
    for (const mf of lg.metricFilters) {
      if (mf.metricName === alarm.metricName && mf.metricNamespace === alarm.namespace) {
        total += mf.matchCount;
        foundFilter = true;
      }
    }
  }
  if (!foundFilter) return;

  alarm.currentValue = total;
  const triggered =
    alarm.comparisonOperator === 'GreaterThanThreshold'
      ? total > alarm.threshold
      : total >= alarm.threshold;

  alarm.state = triggered ? 'ALARM' : 'OK';
  alarm.stateReason = triggered
    ? `Threshold Crossed: metric ${alarm.metricName} count (${total}) >= ${alarm.threshold}.`
    : `Metric ${alarm.metricName} count (${total}) is below threshold (${alarm.threshold}).`;
  alarm.updatedAt = new Date().toISOString();
}

export function appendLogEventToGroup(
  state: AwsState,
  accountId: string,
  logGroupName: string,
  streamName: string,
  message: string,
  region: string
): void {
  const account = state.accounts[accountId];
  if (!account) return;
  let lg = account.cwLogGroups[logGroupName];
  if (!lg) {
    lg = {
      name: logGroupName,
      arn: `arn:aws:logs:${region}:${accountId}:log-group:${logGroupName}:*`,
      accountId,
      region,
      retentionInDays: null,
      createdAt: new Date().toISOString(),
      streams: {},
      metricFilters: [],
    };
    account.cwLogGroups[logGroupName] = lg;
  }

  const now = Date.now();
  if (!lg.streams[streamName]) {
    lg.streams[streamName] = {
      logStreamName: streamName,
      creationTime: now,
      events: [],
    };
  }
  lg.streams[streamName].events.push({
    timestamp: now,
    ingestionTime: now,
    message,
  });

  evaluateMetricFiltersForGroup(state, accountId, lg, [message]);
}

/**
 * Records a CloudTrail event to:
 * 1. The recipient account's 90-day Management Event History (only if eventCategory === 'Management')
 * 2. Any active CloudTrail Trails in the recipient account matching region/category
 * 3. Any active Organizational Trails in the Organization's Management Account!
 */
export function recordCloudTrailEvent(state: AwsState, event: CloudTrailEvent): void {
  const targetAcct = state.accounts[event.recipientAccountId];
  if (!targetAcct) return;

  // 1. 90-day Event History only records Management events (NOT S3 Data events!)
  if (event.eventCategory === 'Management') {
    targetAcct.cloudTrailEvents.unshift(event);
    if (targetAcct.cloudTrailEvents.length > 500) {
      targetAcct.cloudTrailEvents.length = 500;
    }
    targetAcct.monthlyUsage.cloudTrailEvents += 1;
  }

  // 2. Collect matching trails (local account trails + Management Account Organizational Trails)
  const matchingTrails: Array<{ trailOwnerId: string; trail: (typeof targetAcct.cloudTrailTrails)[string] }> = [];

  for (const trail of Object.values(targetAcct.cloudTrailTrails)) {
    matchingTrails.push({ trailOwnerId: targetAcct.id, trail });
  }

  if (
    state.organization &&
    state.organization.managementAccountId !== targetAcct.id
  ) {
    const mgmtAcct = state.accounts[state.organization.managementAccountId];
    if (mgmtAcct) {
      for (const trail of Object.values(mgmtAcct.cloudTrailTrails)) {
        if (trail.isOrganizationTrail) {
          matchingTrails.push({ trailOwnerId: mgmtAcct.id, trail });
        }
      }
    }
  }

  // 3. Deliver to S3 and CloudWatch Logs for each active matching trail
  for (const { trailOwnerId, trail } of matchingTrails) {
    if (!trail.isLogging) continue;
    if (!trail.isMultiRegionTrail && trail.homeRegion !== event.awsRegion) continue;
    if (event.eventCategory === 'Management' && !trail.includeManagementEvents) continue;
    if (event.eventCategory === 'Data' && !trail.includeS3DataEvents) continue;

    // Deliver to S3 bucket (find bucket across accounts; usually in trailOwnerId or Log Archive account)
    const bucket = Object.values(state.accounts)
      .map((a) => a.s3Buckets[trail.s3BucketName])
      .find(Boolean);

    if (bucket) {
      const d = new Date(event.eventTime);
      const yyyy = d.getUTCFullYear();
      const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
      const dd = String(d.getUTCDate()).padStart(2, '0');
      const prefix = trail.s3KeyPrefix ? `${trail.s3KeyPrefix.replace(/\/+$/, '')}/` : '';
      const orgSegment =
        trail.isOrganizationTrail && state.organization
          ? `AWSLogs/${state.organization.id}/`
          : 'AWSLogs/';
      const key = `${prefix}${orgSegment}${event.recipientAccountId}/CloudTrail/${event.awsRegion}/${yyyy}/${mm}/${dd}/${event.recipientAccountId}_CloudTrail_${event.awsRegion}_${event.eventId}.json`;
      const payload = JSON.stringify({ Records: [event] }, null, 2);
      bucket.objects[key] = {
        key,
        content: payload,
        contentType: 'application/json',
        lastModified: event.eventTime,
        size: payload.length,
      };
    }

    // Deliver to CloudWatch Logs if configured
    if (trail.cloudWatchLogsLogGroupArn) {
      // ARN format: arn:aws:logs:region:acct:log-group:NAME:*
      const parts = trail.cloudWatchLogsLogGroupArn.split(':');
      const lgName = parts[6] || trail.cloudWatchLogsLogGroupArn;
      const streamName = `${event.recipientAccountId}_CloudTrail_${event.awsRegion}`;
      appendLogEventToGroup(
        state,
        trailOwnerId,
        lgName,
        streamName,
        JSON.stringify(event),
        trail.homeRegion
      );
    }
  }
}

export function createCloudTrailEventObject(params: {
  eventSource: string;
  eventName: string;
  region: string;
  sourceIp: string;
  accountId: string;
  principalType: 'root' | 'iam-user' | 'assumed-role' | 'service-linked-role';
  principalArn: string;
  userName?: string;
  roleArn?: string;
  mfaAuthenticated: boolean;
  requestParameters: Record<string, unknown>;
  responseElements: Record<string, unknown> | null;
  errorCode?: string;
  errorMessage?: string;
  readOnly: boolean;
  eventCategory?: 'Management' | 'Data';
}): CloudTrailEvent {
  const userIdentity: CloudTrailEvent['userIdentity'] =
    params.principalType === 'root'
      ? {
          type: 'Root',
          principalId: params.accountId,
          arn: `arn:aws:iam::${params.accountId}:root`,
          accountId: params.accountId,
        }
      : params.principalType === 'iam-user'
        ? {
            type: 'IAMUser',
            principalId: `AIDA${(params.userName || 'USER').toUpperCase().slice(0, 10)}`,
            arn: params.principalArn,
            accountId: params.accountId,
            userName: params.userName,
          }
        : {
            type: 'AssumedRole',
            principalId: `AROA${Date.now().toString(36).toUpperCase()}`,
            arn: params.principalArn,
            accountId: params.accountId,
            sessionContext: {
              sessionIssuer: {
                type: 'Role',
                principalId: `AROA${(params.roleArn || '').split('/').pop()?.toUpperCase() || 'ROLE'}`,
                arn: params.roleArn || params.principalArn,
                accountId: params.accountId,
                userName: (params.roleArn || '').split('/').pop() || 'Role',
              },
              attributes: {
                mfaAuthenticated: String(params.mfaAuthenticated),
                creationDate: new Date().toISOString(),
              },
            },
          };

  return {
    eventVersion: '1.08',
    eventId: `ct-${Math.random().toString(36).slice(2, 10)}-${Date.now().toString(36)}`,
    eventTime: new Date().toISOString(),
    eventSource: params.eventSource,
    eventName: params.eventName,
    awsRegion: params.region,
    sourceIPAddress: params.sourceIp || '127.0.0.1',
    userAgent: 'aws-sim-console/1.0',
    userIdentity,
    requestParameters: params.requestParameters,
    responseElements: params.responseElements,
    errorCode: params.errorCode,
    errorMessage: params.errorMessage,
    readOnly: params.readOnly,
    eventCategory: params.eventCategory ?? 'Management',
    recipientAccountId: params.accountId,
  };
}
