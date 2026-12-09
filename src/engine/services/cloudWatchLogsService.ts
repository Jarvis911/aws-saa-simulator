import { evaluatePolicy } from '../policyEvaluator';
import { AwsState, CWAlarm, CWLogGroup, CWMetricFilter, RequestContext } from '../types';
import {
  appendLogEventToGroup,
  evaluateMetricFiltersForGroup,
  matchesLogFilterPattern,
  updateAlarmState,
} from './auditAndDelivery';
import { ServiceResult } from './iamService';

export function handleCloudWatchLogsOperation(
  state: AwsState,
  operation: string,
  params: Record<string, unknown>,
  ctx: RequestContext
): ServiceResult {
  const acct = state.accounts[ctx.accountId];
  if (!acct) return { ok: false, errorCode: 'InvalidAccount', error: `Account ${ctx.accountId} not found.` };

  switch (operation) {
    case 'DescribeLogGroups': {
      const trace = evaluatePolicy(state, {
        service: 'logs',
        operation,
        action: 'logs:DescribeLogGroups',
        resource: `arn:aws:logs:${ctx.region}:${ctx.accountId}:log-group:*`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      return { ok: true, data: { LogGroups: Object.values(acct.cwLogGroups) }, trace };
    }

    case 'CreateLogGroup': {
      const logGroupName = String(params.LogGroupName || '').trim();
      if (!logGroupName) return { ok: false, errorCode: 'ValidationError', error: 'LogGroupName is required.' };
      const arn = `arn:aws:logs:${ctx.region}:${ctx.accountId}:log-group:${logGroupName}:*`;
      const trace = evaluatePolicy(state, {
        service: 'logs',
        operation,
        action: 'logs:CreateLogGroup',
        resource: arn,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      if (acct.cwLogGroups[logGroupName]) {
        return { ok: false, errorCode: 'ResourceAlreadyExists', error: `LogGroup ${logGroupName} already exists.`, trace };
      }
      const lg: CWLogGroup = {
        name: logGroupName,
        arn,
        accountId: ctx.accountId,
        region: ctx.region,
        retentionInDays: params.RetentionInDays ? Number(params.RetentionInDays) : null,
        createdAt: new Date().toISOString(),
        streams: {},
        metricFilters: [],
      };
      acct.cwLogGroups[logGroupName] = lg;
      return { ok: true, data: { LogGroup: lg }, trace };
    }

    case 'DeleteLogGroup': {
      const logGroupName = String(params.LogGroupName || '');
      const trace = evaluatePolicy(state, {
        service: 'logs',
        operation,
        action: 'logs:DeleteLogGroup',
        resource: `arn:aws:logs:${ctx.region}:${ctx.accountId}:log-group:${logGroupName}:*`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      delete acct.cwLogGroups[logGroupName];
      return { ok: true, data: { deleted: logGroupName }, trace };
    }

    case 'PutRetentionPolicy': {
      const logGroupName = String(params.LogGroupName || '');
      const retentionInDays = params.RetentionInDays === null ? null : Number(params.RetentionInDays);
      const trace = evaluatePolicy(state, {
        service: 'logs',
        operation,
        action: 'logs:PutRetentionPolicy',
        resource: `arn:aws:logs:${ctx.region}:${ctx.accountId}:log-group:${logGroupName}:*`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const lg = acct.cwLogGroups[logGroupName];
      if (!lg) return { ok: false, errorCode: 'ResourceNotFound', error: `LogGroup ${logGroupName} not found.`, trace };
      lg.retentionInDays = retentionInDays;
      return { ok: true, data: { LogGroup: lg }, trace };
    }

    case 'PutLogEvents': {
      const logGroupName = String(params.LogGroupName || '');
      const logStreamName = String(params.LogStreamName || 'default-stream');
      const messages = Array.isArray(params.Messages)
        ? params.Messages.map(String)
        : [String(params.Message || '')];
      const trace = evaluatePolicy(state, {
        service: 'logs',
        operation,
        action: 'logs:PutLogEvents',
        resource: `arn:aws:logs:${ctx.region}:${ctx.accountId}:log-group:${logGroupName}:*`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      if (!acct.cwLogGroups[logGroupName]) {
        return { ok: false, errorCode: 'ResourceNotFound', error: `LogGroup ${logGroupName} not found.`, trace };
      }
      for (const m of messages) {
        appendLogEventToGroup(state, ctx.accountId, logGroupName, logStreamName, m, ctx.region);
      }
      return { ok: true, data: { ingested: messages.length, LogGroup: acct.cwLogGroups[logGroupName] }, trace };
    }

    case 'FilterLogEvents': {
      const logGroupName = String(params.LogGroupName || '');
      const filterPattern = String(params.FilterPattern || '');
      const trace = evaluatePolicy(state, {
        service: 'logs',
        operation,
        action: 'logs:FilterLogEvents',
        resource: `arn:aws:logs:${ctx.region}:${ctx.accountId}:log-group:${logGroupName}:*`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const lg = acct.cwLogGroups[logGroupName];
      if (!lg) return { ok: false, errorCode: 'ResourceNotFound', error: `LogGroup ${logGroupName} not found.`, trace };

      const matched: Array<{ logStreamName: string; timestamp: number; message: string }> = [];
      for (const stream of Object.values(lg.streams)) {
        for (const ev of stream.events) {
          if (matchesLogFilterPattern(filterPattern, ev.message)) {
            matched.push({
              logStreamName: stream.logStreamName,
              timestamp: ev.timestamp,
              message: ev.message,
            });
          }
        }
      }
      matched.sort((a, b) => b.timestamp - a.timestamp);
      return { ok: true, data: { Events: matched }, trace };
    }

    case 'PutMetricFilter': {
      const logGroupName = String(params.LogGroupName || '');
      const filterName = String(params.FilterName || '').trim();
      const filterPattern = String(params.FilterPattern || '');
      const metricName = String(params.MetricName || '').trim();
      const metricNamespace = String(params.MetricNamespace || 'CloudTrailMetrics');
      const threshold = params.AlarmThreshold !== undefined ? Number(params.AlarmThreshold) : 1;

      if (!logGroupName || !filterName || !metricName) {
        return { ok: false, errorCode: 'ValidationError', error: 'LogGroupName, FilterName, and MetricName are required.' };
      }
      const trace = evaluatePolicy(state, {
        service: 'logs',
        operation,
        action: 'logs:PutMetricFilter',
        resource: `arn:aws:logs:${ctx.region}:${ctx.accountId}:log-group:${logGroupName}:*`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const lg = acct.cwLogGroups[logGroupName];
      if (!lg) return { ok: false, errorCode: 'ResourceNotFound', error: `LogGroup ${logGroupName} not found.`, trace };

      // Count existing matches across existing log events so users immediately see historical matches or new ones
      const existingMsgs = Object.values(lg.streams).flatMap((s) => s.events.map((e) => e.message));
      const initialMatches = existingMsgs.filter((m) => matchesLogFilterPattern(filterPattern, m)).length;

      const mf: CWMetricFilter = {
        filterName,
        filterPattern,
        metricName,
        metricNamespace,
        metricValue: 1,
        matchCount: initialMatches,
      };
      lg.metricFilters = lg.metricFilters.filter((f) => f.filterName !== filterName);
      lg.metricFilters.push(mf);

      // Optionally auto-create/update an accompanying CloudWatch Alarm
      const alarmName = String(params.AlarmName || `${metricName}-Alarm`);
      const alarm: CWAlarm = {
        alarmName,
        accountId: ctx.accountId,
        region: ctx.region,
        metricName,
        namespace: metricNamespace,
        threshold,
        comparisonOperator: 'GreaterThanOrEqualToThreshold',
        state: 'OK',
        stateReason: 'Initial state',
        currentValue: 0,
        updatedAt: new Date().toISOString(),
      };
      acct.cwAlarms[alarmName] = alarm;
      updateAlarmState(acct.cwLogGroups, alarm);

      // Re-run empty message evaluation to keep all alarms synced
      evaluateMetricFiltersForGroup(state, ctx.accountId, lg, []);

      return { ok: true, data: { MetricFilter: mf, Alarm: alarm }, trace };
    }

    case 'DescribeAlarms': {
      const trace = evaluatePolicy(state, {
        service: 'cloudwatch',
        operation,
        action: 'cloudwatch:DescribeAlarms',
        resource: '*',
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      return { ok: true, data: { MetricAlarms: Object.values(acct.cwAlarms) }, trace };
    }

    default:
      return { ok: false, errorCode: 'UnsupportedOperation', error: `Unsupported CloudWatch Logs operation: ${operation}` };
  }
}
