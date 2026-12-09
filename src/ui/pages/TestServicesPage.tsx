import { Boxes, Cpu, Database, Play, Server } from 'lucide-react';
import { useState } from 'react';
import type { AwsState, EvaluationTrace, PolicyDocument } from '../../engine/types';
import { invokeAws } from '../api';

interface Props {
  state: AwsState;
  onStateChange: (s: AwsState) => void;
  onShowError: (msg: string, code?: string, trace?: EvaluationTrace) => void;
}

export function TestServicesPage({ state, onStateChange, onShowError }: Props) {
  const [tab, setTab] = useState<'s3' | 'ec2' | 'lambda'>('s3');
  const acct = state.accounts[state.activeContext.accountId];

  // S3 state
  const allBucketsAcrossAccounts = Object.values(state.accounts).flatMap((a) => Object.values(a.s3Buckets));
  const localBuckets = Object.values(acct?.s3Buckets ?? {});
  const [newBucket, setNewBucket] = useState('');
  const [selectedBucketName, setSelectedBucketName] = useState(
    localBuckets[0]?.name ?? allBucketsAcrossAccounts[0]?.name ?? ''
  );
  const [putKey, setPutKey] = useState('notes/hello.txt');
  const [putBody, setPutBody] = useState('Testing IAM & S3 permissions!');
  const [bucketPolicyJson, setBucketPolicyJson] = useState(
    JSON.stringify(
      {
        Version: '2012-10-17',
        Statement: [
          {
            Sid: 'CrossAccountRead',
            Effect: 'Allow',
            Principal: { AWS: 'arn:aws:iam::111111111111:root' },
            Action: ['s3:ListBucket', 's3:GetObject'],
            Resource: ['arn:aws:s3:::BUCKET', 'arn:aws:s3:::BUCKET/*'],
          },
        ],
      },
      null,
      2
    )
  );
  const [lastObjectPreview, setLastObjectPreview] = useState<string>('');

  // EC2 state
  const roles = Object.values(acct?.iam.roles ?? {}).filter((r) => !r.isServiceLinkedRole);
  const [ec2Name, setEc2Name] = useState('app-server-1');
  const [ec2Type, setEc2Type] = useState('t2.micro');
  const [ec2RoleArn, setEc2RoleArn] = useState('');
  const [imdsOutput, setImdsOutput] = useState<string>('');

  // Lambda state
  const [fnName, setFnName] = useState('process-events');
  const [fnRoleArn, setFnRoleArn] = useState(roles[0]?.arn ?? '');
  const [fnOutput, setFnOutput] = useState<string>('');

  async function callSvc(svc: string, op: string, params: Record<string, unknown> = {}) {
    const res = await invokeAws(svc, op, params);
    if (res.state) onStateChange(res.state);
    if (!res.ok) {
      onShowError(res.error || `${svc}:${op} failed`, res.errorCode, res.trace);
      return null;
    }
    return res;
  }

  const selectedBucket = allBucketsAcrossAccounts.find((b) => b.name === selectedBucketName);

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#d5dbdb] bg-white p-4">
        <div>
          <h1 className="text-lg font-bold text-[#232f3e] flex items-center gap-2">
            <Boxes className="h-5 w-5 text-[#ff9900]" />
            Test Target Services (S3, EC2 + IMDSv2, Lambda)
          </h1>
          <p className="text-slate-600">
            Every action here runs through real IAM, SCP, Permission Boundary, Bucket Policy &amp; iam:PassRole checks.
          </p>
        </div>
        <div className="flex gap-1.5">
          <button
            onClick={() => setTab('s3')}
            className={`rounded px-3 py-1.5 font-semibold cursor-pointer ${
              tab === 's3' ? 'bg-[#232f3e] text-[#ff9900]' : 'bg-slate-100 text-slate-700'
            }`}
          >
            Amazon S3
          </button>
          <button
            onClick={() => setTab('ec2')}
            className={`rounded px-3 py-1.5 font-semibold cursor-pointer ${
              tab === 'ec2' ? 'bg-[#232f3e] text-[#ff9900]' : 'bg-slate-100 text-slate-700'
            }`}
          >
            Amazon EC2 (PassRole &amp; IMDS)
          </button>
          <button
            onClick={() => setTab('lambda')}
            className={`rounded px-3 py-1.5 font-semibold cursor-pointer ${
              tab === 'lambda' ? 'bg-[#232f3e] text-[#ff9900]' : 'bg-slate-100 text-slate-700'
            }`}
          >
            AWS Lambda (PassRole &amp; Logs)
          </button>
        </div>
      </div>

      {/* S3 TAB */}
      {tab === 's3' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
                <Database className="h-4 w-4 text-[#0972d3]" /> S3 Buckets
              </h2>
              <button
                onClick={() => callSvc('s3', 'ListBuckets')}
                className="rounded border border-slate-300 px-2.5 py-1 font-semibold hover:bg-slate-50 cursor-pointer"
              >
                Test s3:ListBuckets
              </button>
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                const ok = await callSvc('s3', 'CreateBucket', { Bucket: newBucket });
                if (ok) {
                  setSelectedBucketName(newBucket.trim().toLowerCase());
                  setNewBucket('');
                }
              }}
              className="flex gap-2"
            >
              <input
                value={newBucket}
                onChange={(e) => setNewBucket(e.target.value)}
                placeholder="new-bucket-name"
                className="flex-1 rounded border border-slate-300 px-2 py-1.5"
              />
              <button
                type="submit"
                className="rounded bg-[#ff9900] px-3 py-1.5 font-bold text-[#232f3e] cursor-pointer"
              >
                Create Bucket
              </button>
            </form>

            <div className="divide-y divide-slate-100 border border-slate-200 rounded">
              {allBucketsAcrossAccounts.map((b) => (
                <div
                  key={b.name}
                  onClick={() => setSelectedBucketName(b.name)}
                  className={`flex items-center justify-between p-2.5 cursor-pointer ${
                    selectedBucketName === b.name ? 'bg-blue-50' : 'hover:bg-slate-50'
                  }`}
                >
                  <div>
                    <div className="font-bold text-[#0972d3]">{b.name}</div>
                    <div className="text-[11px] text-slate-500">
                      Owner: {b.accountId} {b.accountId !== acct.id ? '(Cross-Account!)' : ''} •{' '}
                      {Object.keys(b.objects).length} object(s)
                    </div>
                  </div>
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      callSvc('s3', 'DeleteBucket', { Bucket: b.name });
                    }}
                    className="rounded border border-red-200 px-2 py-0.5 text-red-700 hover:bg-red-50 cursor-pointer"
                  >
                    Delete
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-7 space-y-4">
            {!selectedBucket ? (
              <p className="text-slate-500">Select or create an S3 bucket.</p>
            ) : (
              <>
                <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                  <div>
                    <h3 className="text-base font-bold">{selectedBucket.name}</h3>
                    <div className="text-slate-500">
                      Owner Account: {selectedBucket.accountId} • Public Block:{' '}
                      {String(selectedBucket.publicAccessBlocked)} • Encryption:{' '}
                      {String(selectedBucket.encryptionEnabled)}
                    </div>
                  </div>
                  <button
                    onClick={() => callSvc('s3', 'ListObjectsV2', { Bucket: selectedBucket.name })}
                    className="rounded bg-[#0972d3] px-3 py-1 font-semibold text-white cursor-pointer"
                  >
                    Test ListObjectsV2
                  </button>
                </div>

                <div className="flex flex-wrap gap-2">
                  <input
                    value={putKey}
                    onChange={(e) => setPutKey(e.target.value)}
                    placeholder="object/key.txt"
                    className="rounded border border-slate-300 px-2 py-1 font-mono"
                  />
                  <input
                    value={putBody}
                    onChange={(e) => setPutBody(e.target.value)}
                    placeholder="Object content"
                    className="flex-1 rounded border border-slate-300 px-2 py-1"
                  />
                  <button
                    onClick={() =>
                      callSvc('s3', 'PutObject', {
                        Bucket: selectedBucket.name,
                        Key: putKey,
                        Body: putBody,
                      })
                    }
                    className="rounded bg-[#232f3e] px-3 py-1 font-semibold text-white cursor-pointer"
                  >
                    PutObject
                  </button>
                </div>

                <div className="max-h-48 overflow-y-auto divide-y divide-slate-100 border border-slate-200 rounded">
                  {Object.values(selectedBucket.objects).length === 0 ? (
                    <div className="p-3 text-slate-500">Bucket is empty.</div>
                  ) : (
                    Object.values(selectedBucket.objects).map((obj) => (
                      <div key={obj.key} className="flex items-center justify-between gap-2 p-2">
                        <span className="font-mono text-[11px] truncate">{obj.key}</span>
                        <div className="flex gap-1.5 shrink-0">
                          <button
                            onClick={async () => {
                              const res = await callSvc('s3', 'GetObject', {
                                Bucket: selectedBucket.name,
                                Key: obj.key,
                              });
                              const got = (res?.data as { Object?: { content: string } })?.Object;
                              if (got) setLastObjectPreview(got.content);
                            }}
                            className="rounded border border-slate-300 px-2 py-0.5 hover:bg-slate-50 cursor-pointer"
                          >
                            GetObject
                          </button>
                          <button
                            onClick={() =>
                              callSvc('s3', 'DeleteObject', { Bucket: selectedBucket.name, Key: obj.key })
                            }
                            className="rounded border border-red-200 px-2 py-0.5 text-red-700 hover:bg-red-50 cursor-pointer"
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>

                {lastObjectPreview && (
                  <pre className="rounded bg-slate-900 p-2.5 font-mono text-[11px] text-emerald-300 max-h-40 overflow-auto">
                    {lastObjectPreview}
                  </pre>
                )}

                <div className="border-t border-slate-200 pt-3 space-y-2">
                  <div className="font-bold">S3 Bucket Policy (Resource-Based Policy)</div>
                  <textarea
                    value={bucketPolicyJson.replace(/BUCKET/g, selectedBucket.name)}
                    onChange={(e) => setBucketPolicyJson(e.target.value)}
                    rows={6}
                    className="w-full rounded border border-slate-300 p-2 font-mono text-[11px]"
                  />
                  <div className="flex gap-2">
                    <button
                      onClick={() => {
                        try {
                          const doc = JSON.parse(
                            bucketPolicyJson.replace(/BUCKET/g, selectedBucket.name)
                          ) as PolicyDocument;
                          callSvc('s3', 'PutBucketPolicy', { Bucket: selectedBucket.name, Policy: doc });
                        } catch {
                          onShowError('Invalid Bucket Policy JSON.');
                        }
                      }}
                      className="rounded bg-[#0972d3] px-3 py-1 font-semibold text-white cursor-pointer"
                    >
                      Save Bucket Policy
                    </button>
                    <button
                      onClick={() =>
                        callSvc('s3', 'PutBucketPolicy', { Bucket: selectedBucket.name, Policy: null })
                      }
                      className="rounded border border-slate-300 px-3 py-1 hover:bg-slate-50 cursor-pointer"
                    >
                      Clear Policy
                    </button>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* EC2 TAB */}
      {tab === 'ec2' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              await callSvc('ec2', 'RunInstances', {
                Name: ec2Name,
                InstanceType: ec2Type,
                IamRoleArn: ec2RoleArn || undefined,
              });
            }}
            className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-5 space-y-3"
          >
            <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
              <Server className="h-4 w-4 text-[#ff9900]" /> Launch EC2 Instance (Tests ec2:RunInstances + iam:PassRole)
            </h2>
            <input
              value={ec2Name}
              onChange={(e) => setEc2Name(e.target.value)}
              placeholder="Instance Name"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            />
            <select
              value={ec2Type}
              onChange={(e) => setEc2Type(e.target.value)}
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            >
              <option value="t2.micro">t2.micro (Free Tier)</option>
              <option value="t3.micro">t3.micro</option>
              <option value="m5.large">m5.large</option>
            </select>
            <div>
              <label className="font-semibold block mb-1">IAM Instance Profile / Role (triggers iam:PassRole!)</label>
              <select
                value={ec2RoleArn}
                onChange={(e) => setEc2RoleArn(e.target.value)}
                className="w-full rounded border border-slate-300 px-2.5 py-1.5"
              >
                <option value="">None (No IAM Role)</option>
                {roles.map((r) => (
                  <option key={r.arn} value={r.arn}>
                    {r.roleName}
                  </option>
                ))}
              </select>
            </div>
            <button
              type="submit"
              className="w-full rounded bg-[#ff9900] py-2 font-bold text-[#232f3e] cursor-pointer"
            >
              RunInstances
            </button>
          </form>

          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-7 space-y-3">
            <h2 className="text-sm font-bold text-slate-800">
              EC2 Instances ({Object.keys(acct?.ec2Instances ?? {}).length})
            </h2>
            {Object.values(acct?.ec2Instances ?? {}).map((inst) => (
              <div key={inst.instanceId} className="rounded border border-slate-200 p-3 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-bold">
                    {inst.name} <span className="font-mono text-slate-500">({inst.instanceId})</span>
                  </div>
                  <div className="text-slate-600">
                    {inst.instanceType} • {inst.region} • State: <strong>{inst.state}</strong> • Role:{' '}
                    <span className="font-mono">{inst.iamRoleArn?.split('/').pop() || 'None'}</span>
                  </div>
                </div>
                <div className="flex gap-1.5">
                  <button
                    onClick={async () => {
                      const res = await callSvc('ec2', 'GetInstanceMetadata', { InstanceId: inst.instanceId });
                      if (res?.data) setImdsOutput(JSON.stringify(res.data, null, 2));
                    }}
                    className="rounded bg-[#0972d3] px-2.5 py-1 font-semibold text-white cursor-pointer"
                  >
                    Query IMDSv2 (169.254.169.254)
                  </button>
                  <button
                    onClick={() => callSvc('ec2', 'TerminateInstances', { InstanceId: inst.instanceId })}
                    className="rounded border border-red-300 px-2.5 py-1 text-red-700 cursor-pointer"
                  >
                    Terminate
                  </button>
                </div>
              </div>
            ))}
            {imdsOutput && (
              <pre className="rounded bg-slate-900 p-3 font-mono text-[11px] text-emerald-300 overflow-auto">
                {imdsOutput}
              </pre>
            )}
          </div>
        </div>
      )}

      {/* LAMBDA TAB */}
      {tab === 'lambda' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              await callSvc('lambda', 'CreateFunction', {
                FunctionName: fnName,
                Role: fnRoleArn || roles[0]?.arn,
              });
            }}
            className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-5 space-y-3"
          >
            <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
              <Cpu className="h-4 w-4 text-[#ff9900]" /> Create Lambda Function (Requires iam:PassRole)
            </h2>
            <input
              value={fnName}
              onChange={(e) => setFnName(e.target.value)}
              placeholder="Function Name"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            />
            <select
              value={fnRoleArn || roles[0]?.arn || ''}
              onChange={(e) => setFnRoleArn(e.target.value)}
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            >
              {roles.map((r) => (
                <option key={r.arn} value={r.arn}>
                  Execution Role: {r.roleName}
                </option>
              ))}
            </select>
            <button
              type="submit"
              className="w-full rounded bg-[#ff9900] py-2 font-bold text-[#232f3e] cursor-pointer"
            >
              CreateFunction
            </button>
          </form>

          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-7 space-y-3">
            <h2 className="text-sm font-bold text-slate-800">
              Lambda Functions ({Object.keys(acct?.lambdaFunctions ?? {}).length})
            </h2>
            {Object.values(acct?.lambdaFunctions ?? {}).map((fn) => (
              <div key={fn.functionName} className="rounded border border-slate-200 p-3 flex items-center justify-between gap-2">
                <div>
                  <div className="font-bold">{fn.functionName}</div>
                  <div className="font-mono text-[11px] text-slate-500">
                    Role: {fn.roleArn.split('/').pop()} • Logs: /aws/lambda/{fn.functionName}
                  </div>
                </div>
                <button
                  onClick={async () => {
                    const res = await callSvc('lambda', 'InvokeFunction', {
                      FunctionName: fn.functionName,
                      Payload: { hello: 'aws-saa' },
                    });
                    if (res?.data) setFnOutput(JSON.stringify(res.data, null, 2));
                  }}
                  className="inline-flex items-center gap-1 rounded bg-[#0972d3] px-3 py-1 font-semibold text-white cursor-pointer"
                >
                  <Play className="h-3 w-3" /> Invoke (Writes CW Logs)
                </button>
              </div>
            ))}
            {fnOutput && (
              <pre className="rounded bg-slate-900 p-3 font-mono text-[11px] text-emerald-300 overflow-auto">
                {fnOutput}
              </pre>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
