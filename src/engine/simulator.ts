import { createSeedState } from './seedState';
import { createCloudTrailEventObject, recordCloudTrailEvent } from './services/auditAndDelivery';
import { handleCloudTrailOperation } from './services/cloudTrailService';
import { handleCloudWatchLogsOperation } from './services/cloudWatchLogsService';
import { handleControlTowerOperation } from './services/controlTowerService';
import { handleEc2Operation } from './services/ec2Service';
import { handleIamOperation, ServiceResult } from './services/iamService';
import { handleLambdaOperation } from './services/lambdaService';
import { handleOrganizationsOperation } from './services/organizationsService';
import { handleS3Operation } from './services/s3Service';
import { handleStsOperation } from './services/stsService';
import { AwsState, EvaluationTrace, PresetName, RequestContext } from './types';

const READ_ONLY_PREFIXES = ['List', 'Get', 'Describe', 'Lookup', 'Filter', 'Simulate', 'Test', 'RunCompliance'];

function isReadOnlyOperation(op: string): boolean {
  return READ_ONLY_PREFIXES.some((p) => op.startsWith(p));
}

function isS3DataEvent(service: string, operation: string): boolean {
  return service === 's3' && ['PutObject', 'GetObject', 'DeleteObject'].includes(operation);
}

export class AwsSimulator {
  public state: AwsState;

  constructor(initialState?: AwsState) {
    this.state = initialState ?? createSeedState('starter');
  }

  public reset(preset: PresetName = 'starter'): AwsState {
    this.state = createSeedState(preset);
    return this.state;
  }

  public setActiveContext(partial: Partial<RequestContext>): RequestContext {
    const next: RequestContext = {
      ...this.state.activeContext,
      ...partial,
    };

    // Derive principalArn cleanly when caller switches principalType/userName/sessionId
    if (partial.principalType === 'root' || (!partial.principalType && next.principalType === 'root')) {
      next.principalType = 'root';
      next.principalArn = `arn:aws:iam::${next.accountId}:root`;
      delete next.userName;
      delete next.roleArn;
      delete next.sessionId;
    } else if (next.principalType === 'iam-user' && next.userName) {
      const acct = this.state.accounts[next.accountId];
      const user = acct?.iam.users[next.userName];
      next.principalArn = user?.arn ?? `arn:aws:iam::${next.accountId}:user/${next.userName}`;
      delete next.roleArn;
      delete next.sessionId;
    } else if (next.principalType === 'assumed-role' && next.sessionId) {
      const sess = this.state.stsSessions[next.sessionId];
      if (sess) {
        next.accountId = sess.accountId;
        next.principalArn = sess.assumedRoleArn;
        next.roleArn = sess.roleArn;
        delete next.userName;
      }
    }

    this.state.activeContext = next;
    return next;
  }

  public executeAction(
    service: string,
    operation: string,
    params: Record<string, unknown> = {},
    ctxOverride?: Partial<RequestContext>
  ): ServiceResult {
    const ctx: RequestContext = ctxOverride
      ? { ...this.state.activeContext, ...ctxOverride }
      : this.state.activeContext;

    let result: ServiceResult;
    switch (service.toLowerCase()) {
      case 'iam':
        result = handleIamOperation(this.state, operation, params, ctx);
        break;
      case 'sts':
        result = handleStsOperation(this.state, operation, params, ctx);
        break;
      case 'organizations':
        result = handleOrganizationsOperation(this.state, operation, params, ctx);
        break;
      case 's3':
        result = handleS3Operation(this.state, operation, params, ctx);
        break;
      case 'ec2':
        result = handleEc2Operation(this.state, operation, params, ctx);
        break;
      case 'lambda':
        result = handleLambdaOperation(this.state, operation, params, ctx);
        break;
      case 'cloudtrail':
        result = handleCloudTrailOperation(this.state, operation, params, ctx);
        break;
      case 'logs':
      case 'cloudwatch':
        result = handleCloudWatchLogsOperation(this.state, operation, params, ctx);
        break;
      case 'controltower':
        result = handleControlTowerOperation(this.state, operation, params, ctx);
        break;
      default:
        result = { ok: false, errorCode: 'UnknownService', error: `Unknown service "${service}".` };
    }

    if (result.trace) {
      this.pushTrace(result.trace);
    }

    // Record CloudTrail event for API calls (avoid infinite recursion on LookupEvents itself if noisy, though AWS records LookupEvents too; keep LookupEvents out of noise only if desired, or record everything except LookupEvents to keep Event History clean)
    if (operation !== 'LookupEvents' && operation !== 'GetControlTowerStatus' && operation !== 'GetEffectiveScpChain') {
      const ev = createCloudTrailEventObject({
        eventSource: `${service.toLowerCase()}.amazonaws.com`,
        eventName: operation,
        region: ctx.region,
        sourceIp: ctx.sourceIp,
        accountId: ctx.accountId,
        principalType: ctx.principalType,
        principalArn: ctx.principalArn,
        userName: ctx.userName,
        roleArn: ctx.roleArn,
        mfaAuthenticated: ctx.mfaAuthenticated,
        requestParameters: sanitizeParams(params),
        responseElements: result.ok ? { status: 'Success' } : null,
        errorCode: result.ok ? undefined : result.errorCode || 'AccessDenied',
        errorMessage: result.ok ? undefined : result.error,
        readOnly: isReadOnlyOperation(operation),
        eventCategory: isS3DataEvent(service.toLowerCase(), operation) ? 'Data' : 'Management',
      });
      recordCloudTrailEvent(this.state, ev);
    }

    return result;
  }

  private pushTrace(trace: EvaluationTrace): void {
    this.state.traces.unshift(trace);
    if (this.state.traces.length > 100) {
      this.state.traces.length = 100;
    }
  }
}

function sanitizeParams(params: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(params)) {
    if (typeof v === 'string' && v.length > 500) {
      out[k] = v.slice(0, 500) + '...';
    } else {
      out[k] = v;
    }
  }
  return out;
}
