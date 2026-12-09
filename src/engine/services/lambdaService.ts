import { evaluatePolicy } from '../policyEvaluator';
import { AwsState, LambdaFunction, RequestContext } from '../types';
import { appendLogEventToGroup } from './auditAndDelivery';
import { ServiceResult } from './iamService';

export function handleLambdaOperation(
  state: AwsState,
  operation: string,
  params: Record<string, unknown>,
  ctx: RequestContext
): ServiceResult {
  const acct = state.accounts[ctx.accountId];
  if (!acct) return { ok: false, errorCode: 'InvalidAccount', error: `Account ${ctx.accountId} not found.` };

  switch (operation) {
    case 'ListFunctions': {
      const trace = evaluatePolicy(state, {
        service: 'lambda',
        operation,
        action: 'lambda:ListFunctions',
        resource: `arn:aws:lambda:${ctx.region}:${ctx.accountId}:function:*`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      return { ok: true, data: { Functions: Object.values(acct.lambdaFunctions) }, trace };
    }

    case 'CreateFunction': {
      const functionName = String(params.FunctionName || '').trim();
      const roleArn = String(params.Role || '');
      const runtime = String(params.Runtime || 'nodejs22.x');
      if (!functionName || !roleArn) {
        return { ok: false, errorCode: 'ValidationError', error: 'FunctionName and Role ARN are required.' };
      }
      const fnArn = `arn:aws:lambda:${ctx.region}:${ctx.accountId}:function:${functionName}`;
      const trace = evaluatePolicy(state, {
        service: 'lambda',
        operation,
        action: 'lambda:CreateFunction',
        resource: fnArn,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };

      const targetRole = Object.values(acct.iam.roles).find((r) => r.arn === roleArn);
      if (!targetRole) {
        return { ok: false, errorCode: 'InvalidParameterValue', error: `Execution role ${roleArn} not found.`, trace };
      }

      const passTrace = evaluatePolicy(state, {
        service: 'iam',
        operation: 'PassRole',
        action: 'iam:PassRole',
        resource: roleArn,
        ctx,
        extraConditionVars: { 'iam:PassedToService': 'lambda.amazonaws.com' },
      });
      trace.passRoleTrace = passTrace;
      if (passTrace.decision !== 'ALLOW') {
        trace.decision = passTrace.decision;
        trace.deniedByLayer = 'PASSROLE';
        trace.summary = `lambda:CreateFunction allowed, BUT blocked by missing iam:PassRole on "${targetRole.roleName}"!`;
        trace.examNote =
          'Creating a Lambda function with an execution role requires iam:PassRole on that role ARN.';
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }

      const fn: LambdaFunction = {
        functionName,
        arn: fnArn,
        accountId: ctx.accountId,
        region: ctx.region,
        runtime,
        roleArn,
        handler: String(params.Handler || 'index.handler'),
        codeSummary: String(params.CodeSummary || 'console.log("Hello from Lambda!"); return { statusCode: 200 };'),
        createdAt: new Date().toISOString(),
      };
      acct.lambdaFunctions[functionName] = fn;
      return { ok: true, data: { Function: fn }, trace };
    }

    case 'DeleteFunction': {
      const functionName = String(params.FunctionName || '');
      const fnArn = `arn:aws:lambda:${ctx.region}:${ctx.accountId}:function:${functionName}`;
      const trace = evaluatePolicy(state, {
        service: 'lambda',
        operation,
        action: 'lambda:DeleteFunction',
        resource: fnArn,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      delete acct.lambdaFunctions[functionName];
      return { ok: true, data: { deleted: functionName }, trace };
    }

    case 'InvokeFunction': {
      const functionName = String(params.FunctionName || '');
      const fnArn = `arn:aws:lambda:${ctx.region}:${ctx.accountId}:function:${functionName}`;
      const trace = evaluatePolicy(state, {
        service: 'lambda',
        operation,
        action: 'lambda:InvokeFunction',
        resource: fnArn,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      const fn = acct.lambdaFunctions[functionName];
      if (!fn) return { ok: false, errorCode: 'ResourceNotFound', error: `Function ${functionName} not found.`, trace };

      // Lambda writes execution logs to /aws/lambda/<functionName> in CloudWatch Logs
      const lgName = `/aws/lambda/${functionName}`;
      const reqId = Math.random().toString(36).slice(2, 10);
      const payloadStr = JSON.stringify(params.Payload ?? { test: true });
      appendLogEventToGroup(
        state,
        ctx.accountId,
        lgName,
        `2026/12/09/[$LATEST]${reqId}`,
        `START RequestId: ${reqId} Version: $LATEST | Role: ${fn.roleArn}`,
        fn.region
      );
      appendLogEventToGroup(
        state,
        ctx.accountId,
        lgName,
        `2026/12/09/[$LATEST]${reqId}`,
        JSON.stringify({ level: 'INFO', requestId: reqId, function: functionName, payload: params.Payload ?? { test: true } }),
        fn.region
      );
      appendLogEventToGroup(
        state,
        ctx.accountId,
        lgName,
        `2026/12/09/[$LATEST]${reqId}`,
        `END RequestId: ${reqId} | Duration: 12.4 ms | Billed Duration: 13 ms`,
        fn.region
      );

      return {
        ok: true,
        data: {
          StatusCode: 200,
          ExecutedVersion: '$LATEST',
          LogGroup: lgName,
          Payload: { ok: true, functionName, inputEcho: payloadStr, executedAsRole: fn.roleArn },
        },
        trace,
      };
    }

    default:
      return { ok: false, errorCode: 'UnsupportedOperation', error: `Unsupported Lambda operation: ${operation}` };
  }
}
