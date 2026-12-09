import fs from 'node:fs';
import path from 'node:path';
import { createSeedState } from '../src/engine/seedState';
import { AwsSimulator } from '../src/engine/simulator';
import { AwsState, EvaluationTrace, RequestContext } from '../src/engine/types';

const API_URL = process.env.AWS_SIM_URL || 'http://localhost:3001';
const STATE_FILE = path.resolve(process.cwd(), 'data', 'state.json');

interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean>;
}

function parseCliArgs(argv: string[]): ParsedArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function printTrace(trace?: EvaluationTrace) {
  if (!trace) return;
  console.log('\n--- POLICY EVALUATION TRACE ---');
  console.log(`Decision : ${trace.decision} (DeniedBy: ${trace.deniedByLayer})`);
  console.log(`Action   : ${trace.action} on ${trace.resource}`);
  console.log(`Caller   : ${trace.requestContext.principalArn} [${trace.requestContext.region}]`);
  console.log(`Summary  : ${trace.summary}`);
  if (trace.scpTrace.applicable) {
    console.log(`SCP Chain: ${trace.scpTrace.decision}`);
    for (const n of trace.scpTrace.nodes) {
      console.log(`  - [${n.nodeType}] ${n.nodeName} -> ${n.decision} (${n.reason})`);
    }
  } else {
    console.log(`SCP Chain: ${trace.scpTrace.reason}`);
  }
  console.log(`Identity : ${trace.identityTrace.decision} (${trace.identityTrace.reason})`);
  if (trace.boundaryTrace.evaluated) {
    console.log(`Boundary : ${trace.boundaryTrace.decision} (${trace.boundaryTrace.reason})`);
  }
  if (trace.resourceTrace.evaluated) {
    console.log(`Resource : ${trace.resourceTrace.decision} (${trace.resourceTrace.reason})`);
  }
  if (trace.passRoleTrace) {
    console.log(`PassRole : ${trace.passRoleTrace.decision} (${trace.passRoleTrace.summary})`);
  }
  if (trace.examNote) {
    console.log(`Exam Tip : ${trace.examNote}`);
  }
  console.log('-------------------------------\n');
}

async function callSimulator(
  service: string,
  operation: string,
  params: Record<string, unknown>,
  ctxOverride?: Partial<RequestContext>
): Promise<{ ok: boolean; data?: unknown; error?: string; errorCode?: string; trace?: EvaluationTrace }> {
  try {
    const res = await fetch(`${API_URL}/api/aws/${service}/${operation}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ params, context: ctxOverride }),
    });
    if (res.ok) {
      return (await res.json()) as {
        ok: boolean;
        data?: unknown;
        error?: string;
        errorCode?: string;
        trace?: EvaluationTrace;
      };
    }
  } catch {
    // Fallback to direct local file state when server is not running
  }

  let state: AwsState;
  if (fs.existsSync(STATE_FILE)) {
    state = JSON.parse(fs.readFileSync(STATE_FILE, 'utf-8')) as AwsState;
  } else {
    state = createSeedState('starter');
  }
  const sim = new AwsSimulator(state);
  const result = sim.executeAction(service, operation, params, ctxOverride);
  fs.mkdirSync(path.dirname(STATE_FILE), { recursive: true });
  fs.writeFileSync(STATE_FILE, JSON.stringify(sim.state, null, 2), 'utf-8');
  return result;
}

function mapCommand(positional: string[], flags: Record<string, string | boolean>): {
  service: string;
  operation: string;
  params: Record<string, unknown>;
} | null {
  const [svc, cmd, arg1, arg2] = positional;
  if (!svc || !cmd) return null;

  if (svc === 'sts') {
    if (cmd === 'get-caller-identity') return { service: 'sts', operation: 'GetCallerIdentity', params: {} };
    if (cmd === 'assume-role') {
      return {
        service: 'sts',
        operation: 'AssumeRole',
        params: {
          RoleArn: flags['role-arn'],
          RoleSessionName: flags['role-session-name'] || 'cli-session',
          ExternalId: flags['external-id'],
        },
      };
    }
  }

  if (svc === 'iam') {
    if (cmd === 'list-users') return { service: 'iam', operation: 'ListUsers', params: {} };
    if (cmd === 'create-user') return { service: 'iam', operation: 'CreateUser', params: { UserName: flags['user-name'] } };
    if (cmd === 'list-groups') return { service: 'iam', operation: 'ListGroups', params: {} };
    if (cmd === 'create-group') return { service: 'iam', operation: 'CreateGroup', params: { GroupName: flags['group-name'] } };
    if (cmd === 'add-user-to-group') {
      return {
        service: 'iam',
        operation: 'AddUserToGroup',
        params: { UserName: flags['user-name'], GroupName: flags['group-name'] },
      };
    }
    if (cmd === 'attach-user-policy') {
      return {
        service: 'iam',
        operation: 'AttachUserPolicy',
        params: { UserName: flags['user-name'], PolicyArn: flags['policy-arn'] },
      };
    }
    if (cmd === 'list-roles') return { service: 'iam', operation: 'ListRoles', params: {} };
    if (cmd === 'create-service-linked-role') {
      return {
        service: 'iam',
        operation: 'CreateServiceLinkedRole',
        params: { AWSServiceName: flags['aws-service-name'] },
      };
    }
    if (cmd === 'simulate-principal-policy') {
      return {
        service: 'iam',
        operation: 'SimulatePrincipalPolicy',
        params: {
          PrincipalArn: flags['principal-arn'],
          ActionName: flags['action'],
          ResourceArn: flags['resource'] || '*',
        },
      };
    }
  }

  if (svc === 'organizations') {
    if (cmd === 'describe-organization') return { service: 'organizations', operation: 'DescribeOrganization', params: {} };
    if (cmd === 'list-accounts') return { service: 'organizations', operation: 'ListAccounts', params: {} };
    if (cmd === 'create-account') {
      return {
        service: 'organizations',
        operation: 'CreateAccount',
        params: { AccountName: flags['account-name'], Email: flags['email'] },
      };
    }
    if (cmd === 'list-policies') return { service: 'organizations', operation: 'ListPolicies', params: {} };
    if (cmd === 'attach-policy') {
      return {
        service: 'organizations',
        operation: 'AttachPolicy',
        params: { PolicyId: flags['policy-id'], TargetId: flags['target-id'] },
      };
    }
  }

  if (svc === 's3') {
    if (cmd === 'ls') {
      if (arg1) return { service: 's3', operation: 'ListObjectsV2', params: { Bucket: arg1.replace(/^s3:\/\//, '') } };
      return { service: 's3', operation: 'ListBuckets', params: {} };
    }
    if (cmd === 'mb') {
      return { service: 's3', operation: 'CreateBucket', params: { Bucket: (arg1 || String(flags.bucket || '')).replace(/^s3:\/\//, '') } };
    }
    if (cmd === 'cp') {
      return {
        service: 's3',
        operation: 'PutObject',
        params: {
          Bucket: String(flags.bucket || arg2 || '').replace(/^s3:\/\//, ''),
          Key: arg1 || String(flags.key || 'test.txt'),
          Body: String(flags.content || 'hello from aws-sim cli'),
        },
      };
    }
    if (cmd === 'rm') {
      return {
        service: 's3',
        operation: 'DeleteObject',
        params: { Bucket: (arg1 || '').replace(/^s3:\/\//, ''), Key: arg2 || '' },
      };
    }
  }

  if (svc === 'ec2') {
    if (cmd === 'describe-instances') return { service: 'ec2', operation: 'DescribeInstances', params: {} };
    if (cmd === 'run-instances') {
      return {
        service: 'ec2',
        operation: 'RunInstances',
        params: {
          Name: flags.name || 'cli-instance',
          InstanceType: flags['instance-type'] || 't2.micro',
          IamRoleArn: flags['role-arn'],
        },
      };
    }
  }

  if (svc === 'cloudtrail') {
    if (cmd === 'lookup-events') {
      return { service: 'cloudtrail', operation: 'LookupEvents', params: { EventName: flags['event-name'] } };
    }
    if (cmd === 'describe-trails') return { service: 'cloudtrail', operation: 'DescribeTrails', params: {} };
  }

  if (svc === 'logs') {
    if (cmd === 'describe-log-groups') return { service: 'logs', operation: 'DescribeLogGroups', params: {} };
    if (cmd === 'filter-log-events') {
      return {
        service: 'logs',
        operation: 'FilterLogEvents',
        params: {
          LogGroupName: flags['log-group-name'],
          FilterPattern: flags['filter-pattern'] || '',
        },
      };
    }
  }

  return null;
}

async function main() {
  const { positional, flags } = parseCliArgs(process.argv.slice(2));
  if (positional.length === 0 || flags.help) {
    console.log(`aws-sim CLI — Local AWS SAA-C03 Simulator
Usage: npm run cli -- <service> <command> [options]

Examples:
  npm run cli -- sts get-caller-identity --trace
  npm run cli -- s3 ls --user alice --trace
  npm run cli -- iam create-user --user-name bob
  npm run cli -- iam attach-user-policy --user-name alice --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
  npm run cli -- ec2 run-instances --name web1 --role-arn arn:aws:iam::111111111111:role/AdminEscalationRole --user alice --trace
  npm run cli -- organizations list-accounts
  npm run cli -- cloudtrail lookup-events

Global overrides:
  --account <12-digit-id>  --user <userName>  --root  --region <region>  --mfa  --trace`);
    process.exit(0);
  }

  const mapped = mapCommand(positional, flags);
  if (!mapped) {
    console.error(`Unrecognized command: ${positional.join(' ')}`);
    process.exit(1);
  }

  const ctxOverride: Partial<RequestContext> = {};
  if (typeof flags.account === 'string') ctxOverride.accountId = flags.account;
  if (flags.root) {
    ctxOverride.principalType = 'root';
    const acct = ctxOverride.accountId || '111111111111';
    ctxOverride.principalArn = `arn:aws:iam::${acct}:root`;
  } else if (typeof flags.user === 'string') {
    const acct = ctxOverride.accountId || '111111111111';
    ctxOverride.principalType = 'iam-user';
    ctxOverride.userName = flags.user;
    ctxOverride.principalArn = `arn:aws:iam::${acct}:user/${flags.user}`;
  }
  if (typeof flags.region === 'string') ctxOverride.region = flags.region;
  if (flags.mfa) ctxOverride.mfaAuthenticated = true;

  const result = await callSimulator(
    mapped.service,
    mapped.operation,
    mapped.params,
    Object.keys(ctxOverride).length > 0 ? ctxOverride : undefined
  );

  if (flags.trace) {
    printTrace(result.trace);
  }

  if (result.ok) {
    console.log(JSON.stringify(result.data, null, 2));
  } else {
    console.error(`An error occurred (${result.errorCode || 'Error'}) when calling ${mapped.service}:${mapped.operation}:`);
    console.error(result.error);
    process.exit(1);
  }
}

main();
