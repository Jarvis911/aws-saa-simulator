import { evaluatePolicy } from '../policyEvaluator';
import { AwsState, CloudTrailTrail, RequestContext } from '../types';
import { ServiceResult } from './iamService';

function findBucketOwner(state: AwsState, bucketName: string): string | undefined {
  for (const acct of Object.values(state.accounts)) {
    if (acct.s3Buckets[bucketName]) return acct.id;
  }
  return undefined;
}

export function handleCloudTrailOperation(
  state: AwsState,
  operation: string,
  params: Record<string, unknown>,
  ctx: RequestContext
): ServiceResult {
  const acct = state.accounts[ctx.accountId];
  if (!acct) return { ok: false, errorCode: 'InvalidAccount', error: `Account ${ctx.accountId} not found.` };

  switch (operation) {
    case 'LookupEvents': {
      const trace = evaluatePolicy(state, {
        service: 'cloudtrail',
        operation,
        action: 'cloudtrail:LookupEvents',
        resource: '*',
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };

      let events = [...acct.cloudTrailEvents];
      const eventNameFilter = params.EventName ? String(params.EventName).toLowerCase() : '';
      const userFilter = params.UserName ? String(params.UserName).toLowerCase() : '';
      const eventSourceFilter = params.EventSource ? String(params.EventSource).toLowerCase() : '';
      const onlyErrors = Boolean(params.OnlyErrors);

      if (eventNameFilter) {
        events = events.filter((e) => e.eventName.toLowerCase().includes(eventNameFilter));
      }
      if (userFilter) {
        events = events.filter((e) =>
          (e.userIdentity.userName || e.userIdentity.arn).toLowerCase().includes(userFilter)
        );
      }
      if (eventSourceFilter) {
        events = events.filter((e) => e.eventSource.toLowerCase().includes(eventSourceFilter));
      }
      if (onlyErrors) {
        events = events.filter((e) => Boolean(e.errorCode));
      }

      return { ok: true, data: { Events: events.slice(0, 100) }, trace };
    }

    case 'DescribeTrails': {
      const trace = evaluatePolicy(state, {
        service: 'cloudtrail',
        operation,
        action: 'cloudtrail:DescribeTrails',
        resource: '*',
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };

      const localTrails = Object.values(acct.cloudTrailTrails).map((t) => ({
        ...t,
        isReadOnlyForMember: false,
      }));
      const orgTrails: Array<CloudTrailTrail & { isReadOnlyForMember: boolean }> = [];
      if (state.organization && state.organization.managementAccountId !== ctx.accountId) {
        const mgmt = state.accounts[state.organization.managementAccountId];
        if (mgmt) {
          for (const t of Object.values(mgmt.cloudTrailTrails)) {
            if (t.isOrganizationTrail) {
              orgTrails.push({ ...t, isReadOnlyForMember: true });
            }
          }
        }
      }
      return { ok: true, data: { TrailList: [...localTrails, ...orgTrails] }, trace };
    }

    case 'CreateTrail': {
      const name = String(params.Name || '').trim();
      const s3BucketName = String(params.S3BucketName || '').trim();
      const isOrganizationTrail = Boolean(params.IsOrganizationTrail);
      const isMultiRegionTrail = params.IsMultiRegionTrail !== false;
      const includeManagementEvents = params.IncludeManagementEvents !== false;
      const includeS3DataEvents = Boolean(params.IncludeS3DataEvents);
      const insightsEnabled = Boolean(params.InsightsEnabled);
      const cwLogGroupArn = params.CloudWatchLogsLogGroupArn ? String(params.CloudWatchLogsLogGroupArn) : undefined;
      const cwRoleArn = params.CloudWatchLogsRoleArn ? String(params.CloudWatchLogsRoleArn) : undefined;

      if (!name || !s3BucketName) {
        return { ok: false, errorCode: 'ValidationError', error: 'Trail Name and S3BucketName are required.' };
      }

      const trailArn = `arn:aws:cloudtrail:${ctx.region}:${ctx.accountId}:trail/${name}`;
      const trace = evaluatePolicy(state, {
        service: 'cloudtrail',
        operation,
        action: 'cloudtrail:CreateTrail',
        resource: trailArn,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };

      if (isOrganizationTrail) {
        if (!state.organization) {
          return {
            ok: false,
            errorCode: 'NotOrganizationMasterAccount',
            error: 'Organizational Trails require an active AWS Organization.',
            trace,
          };
        }
        if (state.organization.managementAccountId !== ctx.accountId) {
          return {
            ok: false,
            errorCode: 'InsufficientPermissions',
            error: `Only the Organization Management Account (${state.organization.managementAccountId}) can create an Organizational Trail.`,
            trace,
          };
        }
        if (state.organization.featureSet !== 'ALL') {
          return {
            ok: false,
            errorCode: 'OrganizationNotInAllFeaturesMode',
            error: 'Organizational Trails require All Features enabled on the Organization.',
            trace,
          };
        }
      }

      if (!findBucketOwner(state, s3BucketName)) {
        return {
          ok: false,
          errorCode: 'S3BucketDoesNotExist',
          error: `S3 bucket "${s3BucketName}" does not exist. Create the target S3 bucket first.`,
          trace,
        };
      }

      const trail: CloudTrailTrail = {
        name,
        arn: trailArn,
        homeRegion: ctx.region,
        ownerAccountId: ctx.accountId,
        isMultiRegionTrail,
        isOrganizationTrail,
        isLogging: params.StartLogging !== false,
        s3BucketName,
        s3KeyPrefix: String(params.S3KeyPrefix || ''),
        cloudWatchLogsLogGroupArn: cwLogGroupArn,
        cloudWatchLogsRoleArn: cwRoleArn,
        includeManagementEvents,
        includeS3DataEvents,
        insightsEnabled,
        createdAt: new Date().toISOString(),
      };
      acct.cloudTrailTrails[name] = trail;
      return { ok: true, data: { Trail: trail }, trace };
    }

    case 'UpdateTrail': {
      const name = String(params.Name || '');
      const trailArn = `arn:aws:cloudtrail:${ctx.region}:${ctx.accountId}:trail/${name}`;
      const trace = evaluatePolicy(state, {
        service: 'cloudtrail',
        operation,
        action: 'cloudtrail:UpdateTrail',
        resource: trailArn,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };

      const trail = acct.cloudTrailTrails[name];
      if (!trail) {
        // Check if trying to modify an Org Trail from a member account!
        if (state.organization && state.organization.managementAccountId !== ctx.accountId) {
          const mgmt = state.accounts[state.organization.managementAccountId];
          if (mgmt?.cloudTrailTrails[name]?.isOrganizationTrail) {
            return {
              ok: false,
              errorCode: 'InsufficientPermissions',
              error: 'Member accounts CANNOT modify or disable an Organizational Trail managed by the Management Account!',
              trace,
            };
          }
        }
        return { ok: false, errorCode: 'TrailNotFound', error: `Trail ${name} not found.`, trace };
      }

      if (params.IsLogging !== undefined) trail.isLogging = Boolean(params.IsLogging);
      if (params.IncludeS3DataEvents !== undefined) trail.includeS3DataEvents = Boolean(params.IncludeS3DataEvents);
      if (params.IncludeManagementEvents !== undefined) trail.includeManagementEvents = Boolean(params.IncludeManagementEvents);
      if (params.InsightsEnabled !== undefined) trail.insightsEnabled = Boolean(params.InsightsEnabled);
      if (params.IsMultiRegionTrail !== undefined) trail.isMultiRegionTrail = Boolean(params.IsMultiRegionTrail);
      if (params.CloudWatchLogsLogGroupArn !== undefined) {
        trail.cloudWatchLogsLogGroupArn = params.CloudWatchLogsLogGroupArn
          ? String(params.CloudWatchLogsLogGroupArn)
          : undefined;
      }
      return { ok: true, data: { Trail: trail }, trace };
    }

    case 'StopLogging':
    case 'StartLogging': {
      const name = String(params.Name || '');
      const action = operation === 'StopLogging' ? 'cloudtrail:StopLogging' : 'cloudtrail:StartLogging';
      const trace = evaluatePolicy(state, {
        service: 'cloudtrail',
        operation,
        action,
        resource: `arn:aws:cloudtrail:${ctx.region}:${ctx.accountId}:trail/${name}`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const trail = acct.cloudTrailTrails[name];
      if (!trail) {
        if (state.organization && state.organization.managementAccountId !== ctx.accountId) {
          const mgmt = state.accounts[state.organization.managementAccountId];
          if (mgmt?.cloudTrailTrails[name]?.isOrganizationTrail) {
            return {
              ok: false,
              errorCode: 'AccessDenied',
              error: 'Member accounts CANNOT stop or delete an Organizational Trail!',
              trace,
            };
          }
        }
        return { ok: false, errorCode: 'TrailNotFound', error: `Trail ${name} not found.`, trace };
      }
      trail.isLogging = operation === 'StartLogging';
      return { ok: true, data: { Trail: trail }, trace };
    }

    case 'DeleteTrail': {
      const name = String(params.Name || '');
      const trace = evaluatePolicy(state, {
        service: 'cloudtrail',
        operation,
        action: 'cloudtrail:DeleteTrail',
        resource: `arn:aws:cloudtrail:${ctx.region}:${ctx.accountId}:trail/${name}`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      if (!acct.cloudTrailTrails[name]) {
        if (state.organization && state.organization.managementAccountId !== ctx.accountId) {
          const mgmt = state.accounts[state.organization.managementAccountId];
          if (mgmt?.cloudTrailTrails[name]?.isOrganizationTrail) {
            return {
              ok: false,
              errorCode: 'AccessDenied',
              error: 'Member accounts CANNOT delete an Organizational Trail!',
              trace,
            };
          }
        }
        return { ok: false, errorCode: 'TrailNotFound', error: `Trail ${name} not found.`, trace };
      }
      delete acct.cloudTrailTrails[name];
      return { ok: true, data: { deleted: name }, trace };
    }

    case 'GetInsights': {
      const trace = evaluatePolicy(state, {
        service: 'cloudtrail',
        operation,
        action: 'cloudtrail:GetInsightSelectors',
        resource: '*',
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const deniedCount = acct.cloudTrailEvents.filter((e) => e.errorCode === 'AccessDenied').length;
      const iamChanges = acct.cloudTrailEvents.filter((e) => e.eventSource === 'iam.amazonaws.com' && !e.readOnly).length;
      const insights = [];
      if (deniedCount >= 3) {
        insights.push({
          insightType: 'ApiErrorRateInsight',
          severity: 'WARNING',
          summary: `Elevated AccessDenied error rate detected (${deniedCount} denied API calls in Event History).`,
        });
      }
      if (iamChanges >= 3) {
        insights.push({
          insightType: 'ApiCallRateInsight',
          severity: 'INFO',
          summary: `Unusual IAM mutation activity (${iamChanges} write events).`,
        });
      }
      return { ok: true, data: { Insights: insights }, trace };
    }

    default:
      return { ok: false, errorCode: 'UnsupportedOperation', error: `Unsupported CloudTrail operation: ${operation}` };
  }
}
