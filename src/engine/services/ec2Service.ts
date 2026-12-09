import { evaluatePolicy } from '../policyEvaluator';
import { AwsState, EC2Instance, RequestContext } from '../types';
import { ServiceResult } from './iamService';

export function handleEc2Operation(
  state: AwsState,
  operation: string,
  params: Record<string, unknown>,
  ctx: RequestContext
): ServiceResult {
  const acct = state.accounts[ctx.accountId];
  if (!acct) return { ok: false, errorCode: 'InvalidAccount', error: `Account ${ctx.accountId} not found.` };

  switch (operation) {
    case 'DescribeInstances': {
      const trace = evaluatePolicy(state, {
        service: 'ec2',
        operation,
        action: 'ec2:DescribeInstances',
        resource: `arn:aws:ec2:${ctx.region}:${ctx.accountId}:instance/*`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'UnauthorizedOperation', error: trace.summary, trace };
      }
      return { ok: true, data: { Instances: Object.values(acct.ec2Instances) }, trace };
    }

    case 'RunInstances': {
      const name = String(params.Name || 'web-server').trim();
      const instanceType = String(params.InstanceType || 't2.micro');
      const iamRoleArn = params.IamRoleArn ? String(params.IamRoleArn) : undefined;

      const trace = evaluatePolicy(state, {
        service: 'ec2',
        operation,
        action: 'ec2:RunInstances',
        resource: `arn:aws:ec2:${ctx.region}:${ctx.accountId}:instance/*`,
        ctx,
        extraConditionVars: {
          'ec2:InstanceType': instanceType,
        },
      });

      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'UnauthorizedOperation', error: trace.summary, trace };
      }

      // If attaching an IAM Role / Instance Profile, MUST verify iam:PassRole!
      if (iamRoleArn) {
        const targetRole = Object.values(acct.iam.roles).find((r) => r.arn === iamRoleArn);
        if (!targetRole) {
          return { ok: false, errorCode: 'InvalidParameterValue', error: `IAM Role ${iamRoleArn} not found in account.`, trace };
        }
        const passTrace = evaluatePolicy(state, {
          service: 'iam',
          operation: 'PassRole',
          action: 'iam:PassRole',
          resource: iamRoleArn,
          ctx,
          extraConditionVars: {
            'iam:PassedToService': 'ec2.amazonaws.com',
          },
        });
        trace.passRoleTrace = passTrace;
        if (passTrace.decision !== 'ALLOW') {
          trace.decision = passTrace.decision;
          trace.deniedByLayer = 'PASSROLE';
          trace.summary = `ec2:RunInstances was allowed, BUT blocked by missing iam:PassRole on "${targetRole.roleName}"!`;
          trace.examNote =
            'SAA-C03 PassRole Rule: Launching EC2 or Lambda with an IAM Role requires BOTH the service action (ec2:RunInstances) AND iam:PassRole on that specific Role ARN to prevent privilege escalation!';
          return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
        }
      }

      const instanceId = `i-${Math.random().toString(16).slice(2, 10)}`;
      const inst: EC2Instance = {
        instanceId,
        name,
        accountId: ctx.accountId,
        region: ctx.region,
        instanceType,
        state: 'running',
        iamRoleArn,
        launchedBy: ctx.principalArn,
        createdAt: new Date().toISOString(),
      };
      acct.ec2Instances[instanceId] = inst;
      return { ok: true, data: { Instance: inst }, trace };
    }

    case 'StopInstances': {
      const instanceId = String(params.InstanceId || '');
      const trace = evaluatePolicy(state, {
        service: 'ec2',
        operation,
        action: 'ec2:StopInstances',
        resource: `arn:aws:ec2:${ctx.region}:${ctx.accountId}:instance/${instanceId}`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'UnauthorizedOperation', error: trace.summary, trace };
      const inst = acct.ec2Instances[instanceId];
      if (!inst) return { ok: false, errorCode: 'InvalidInstanceID', error: `Instance ${instanceId} not found.`, trace };
      inst.state = 'stopped';
      return { ok: true, data: { Instance: inst }, trace };
    }

    case 'TerminateInstances': {
      const instanceId = String(params.InstanceId || '');
      const trace = evaluatePolicy(state, {
        service: 'ec2',
        operation,
        action: 'ec2:TerminateInstances',
        resource: `arn:aws:ec2:${ctx.region}:${ctx.accountId}:instance/${instanceId}`,
        ctx,
      });
      if (trace.decision !== 'ALLOW') return { ok: false, errorCode: 'UnauthorizedOperation', error: trace.summary, trace };
      const inst = acct.ec2Instances[instanceId];
      if (!inst) return { ok: false, errorCode: 'InvalidInstanceID', error: `Instance ${instanceId} not found.`, trace };
      inst.state = 'terminated';
      return { ok: true, data: { Instance: inst }, trace };
    }

    case 'GetInstanceMetadata': {
      // Simulates IMDSv2 call from INSIDE the EC2 instance (169.254.169.254)
      const instanceId = String(params.InstanceId || '');
      const inst = acct.ec2Instances[instanceId];
      if (!inst) return { ok: false, errorCode: 'InvalidInstanceID', error: `Instance ${instanceId} not found.` };
      if (inst.state !== 'running') {
        return { ok: false, errorCode: 'InstanceNotRunning', error: 'Instance must be running to query IMDSv2.' };
      }
      if (!inst.iamRoleArn) {
        return {
          ok: true,
          data: {
            instanceId: inst.instanceId,
            endpoint: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
            hasRole: false,
            message: 'No IAM Role (Instance Profile) attached to this EC2 instance.',
          },
        };
      }
      const role = Object.values(acct.iam.roles).find((r) => r.arn === inst.iamRoleArn);
      const roleName = role?.roleName ?? inst.iamRoleArn.split('/').pop() ?? 'Role';
      return {
        ok: true,
        data: {
          instanceId: inst.instanceId,
          endpoint: `http://169.254.169.254/latest/meta-data/iam/security-credentials/${roleName}`,
          hasRole: true,
          roleArn: inst.iamRoleArn,
          roleName,
          credentials: {
            Code: 'Success',
            Type: 'AWS-HMAC',
            AccessKeyId: `ASIA${Math.random().toString(36).slice(2, 14).toUpperCase()}`,
            SecretAccessKey: `imds${Math.random().toString(36).slice(2)}`,
            Token: `IMDSv2Token==${Math.random().toString(36).slice(2)}`,
            Expiration: new Date(Date.now() + 6 * 3600 * 1000).toISOString(),
          },
        },
      };
    }

    default:
      return { ok: false, errorCode: 'UnsupportedOperation', error: `Unsupported EC2 operation: ${operation}` };
  }
}
