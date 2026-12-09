import { CheckCircle2, Play, ShieldCheck, XCircle } from 'lucide-react';
import { useState } from 'react';
import type { AwsState, EvaluationTrace } from '../../engine/types';
import { invokeAws } from '../api';

interface Props {
  state: AwsState;
  onStateChange: (s: AwsState) => void;
  onShowError: (msg: string, code?: string, trace?: EvaluationTrace) => void;
}

export function ControlTowerPage({ state, onStateChange, onShowError }: Props) {
  const ct = state.controlTower;
  const org = state.organization;
  const ous = org ? Object.values(org.ous) : [];

  const [vendName, setVendName] = useState('sandbox-app-1');
  const [vendEmail, setVendEmail] = useState(`sandbox1+${Math.floor(Math.random() * 1000)}@example.com`);
  const [vendOuId, setVendOuId] = useState(ct.sandboxOuId || '');

  const [proactiveResource, setProactiveResource] = useState('S3Bucket');
  const [proactiveEnc, setProactiveEnc] = useState(false);
  const [proactiveEc2, setProactiveEc2] = useState('m5.4xlarge');
  const [proactiveRes, setProactiveRes] = useState<{
    passed: boolean;
    evaluatedControls: string[];
    violations: string[];
  } | null>(null);

  async function callCt(op: string, params: Record<string, unknown> = {}) {
    const res = await invokeAws('controltower', op, params);
    if (res.state) onStateChange(res.state);
    if (!res.ok) {
      onShowError(res.error || 'Control Tower error', res.errorCode, res.trace);
      return null;
    }
    return res;
  }

  if (!ct.isDeployed) {
    return (
      <div className="rounded-lg border border-[#d5dbdb] bg-white p-6 text-center space-y-4">
        <ShieldCheck className="mx-auto h-10 w-10 text-[#ff9900]" />
        <h1 className="text-lg font-bold text-[#232f3e]">AWS Control Tower — Set up Landing Zone</h1>
        <p className="mx-auto max-w-2xl text-xs text-slate-600">
          Deploying a Control Tower Landing Zone automatically sets up an AWS Organization (All Features), creates the{' '}
          <strong>Security OU</strong> (with <strong>Log Archive</strong> &amp; <strong>Audit</strong> accounts) and{' '}
          <strong>Sandbox OU</strong>, configures a centralized Organizational CloudTrail, provisions{' '}
          <code>AWSServiceRoleForControlTower</code>, and enables mandatory Guardrails.
        </p>
        <button
          onClick={() => callCt('SetupLandingZone', { HomeRegion: state.activeContext.region })}
          className="rounded bg-[#ff9900] px-5 py-2.5 text-xs font-bold text-[#232f3e] hover:bg-[#ec7211] cursor-pointer"
        >
          Set up Landing Zone
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-4 text-xs">
      {/* Architecture Summary */}
      <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="text-lg font-bold text-[#232f3e] flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-emerald-600" />
              AWS Control Tower Landing Zone (v{ct.landingZoneVersion})
            </h1>
            <div className="text-slate-600">
              Home Region: <strong>{ct.homeRegion}</strong> • Security OU:{' '}
              <span className="font-mono">{ct.securityOuId}</span> • Sandbox OU:{' '}
              <span className="font-mono">{ct.sandboxOuId}</span>
            </div>
          </div>
          <button
            onClick={() => callCt('RunComplianceScan')}
            className="inline-flex items-center gap-1.5 rounded bg-[#0972d3] px-3 py-1.5 font-semibold text-white cursor-pointer"
          >
            <Play className="h-3.5 w-3.5" /> Run Detective Compliance Scan
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <div className="font-bold text-slate-700">Management Account</div>
            <div className="font-mono mt-1">{org?.managementAccountId}</div>
          </div>
          <div className="rounded border border-purple-200 bg-purple-50 p-3">
            <div className="font-bold text-purple-900">Log Archive Account (Security OU)</div>
            <div className="font-mono mt-1">{ct.logArchiveAccountId}</div>
          </div>
          <div className="rounded border border-blue-200 bg-blue-50 p-3">
            <div className="font-bold text-blue-900">Audit Account (Security OU)</div>
            <div className="font-mono mt-1">{ct.auditAccountId}</div>
          </div>
        </div>
      </div>

      {/* Account Factory & Proactive Check */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            const ok = await callCt('VendAccount', {
              AccountName: vendName,
              Email: vendEmail,
              OuId: vendOuId || ct.sandboxOuId,
            });
            if (ok) {
              setVendName(`sandbox-app-${Math.floor(Math.random() * 100)}`);
              setVendEmail(`sandbox+${Math.floor(Math.random() * 10000)}@example.com`);
            }
          }}
          className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-6 space-y-2.5"
        >
          <h2 className="text-sm font-bold text-slate-800">Account Factory (Vend Managed Account)</h2>
          <input
            value={vendName}
            onChange={(e) => setVendName(e.target.value)}
            placeholder="Account Name"
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
          <input
            value={vendEmail}
            onChange={(e) => setVendEmail(e.target.value)}
            placeholder="Account Email"
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
          <select
            value={vendOuId || ct.sandboxOuId || ''}
            onChange={(e) => setVendOuId(e.target.value)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          >
            {ous.map((o) => (
              <option key={o.id} value={o.id}>
                OU: {o.name} ({o.id})
              </option>
            ))}
          </select>
          <button
            type="submit"
            className="rounded bg-[#ff9900] px-4 py-1.5 font-bold text-[#232f3e] cursor-pointer"
          >
            Provision Account (with AWSControlTowerExecution role)
          </button>
        </form>

        <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-6 space-y-2.5">
          <h2 className="text-sm font-bold text-slate-800">Proactive Control Tester (Pre-Deploy Hook)</h2>
          <div className="grid grid-cols-2 gap-2">
            <select
              value={proactiveResource}
              onChange={(e) => setProactiveResource(e.target.value)}
              className="rounded border border-slate-300 px-2 py-1.5"
            >
              <option value="S3Bucket">CloudFormation: AWS::S3::Bucket</option>
              <option value="EC2Instance">CloudFormation: AWS::EC2::Instance</option>
            </select>
            {proactiveResource === 'S3Bucket' ? (
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={proactiveEnc}
                  onChange={(e) => setProactiveEnc(e.target.checked)}
                />
                EncryptionEnabled
              </label>
            ) : (
              <input
                value={proactiveEc2}
                onChange={(e) => setProactiveEc2(e.target.value)}
                className="rounded border border-slate-300 px-2 py-1.5 font-mono"
              />
            )}
          </div>
          <button
            onClick={async () => {
              const res = await callCt('TestProactiveCheck', {
                OuId: ct.sandboxOuId,
                ResourceType: proactiveResource,
                EncryptionEnabled: proactiveEnc,
                InstanceType: proactiveEc2,
              });
              if (res?.data) {
                setProactiveRes(
                  res.data as { passed: boolean; evaluatedControls: string[]; violations: string[] }
                );
              }
            }}
            className="rounded bg-[#232f3e] px-3 py-1.5 font-semibold text-white cursor-pointer"
          >
            Simulate CloudFormation Deploy in Sandbox OU
          </button>
          {proactiveRes && (
            <div
              className={`rounded border p-2.5 ${
                proactiveRes.passed ? 'border-emerald-300 bg-emerald-50' : 'border-red-300 bg-red-50'
              }`}
            >
              <div className="font-bold">
                {proactiveRes.passed
                  ? `PASSED (${proactiveRes.evaluatedControls.length} proactive control(s) checked)`
                  : 'BLOCKED BY PROACTIVE GUARDRAIL'}
              </div>
              {proactiveRes.violations.map((v, i) => (
                <div key={i} className="text-red-800 mt-1">
                  {v}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Controls / Guardrails Table */}
      <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 space-y-3">
        <h2 className="text-sm font-bold text-slate-800">
          Control Tower Guardrails (Preventive = SCP | Detection = Config | Proactive = CFN Hook)
        </h2>
        <div className="divide-y divide-slate-200 border border-slate-200 rounded">
          {ct.guardrails.map((gr) => (
            <div key={gr.id} className="flex flex-wrap items-center justify-between gap-3 p-3">
              <div className="max-w-xl">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-bold text-slate-900">{gr.name}</span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                      gr.category === 'PREVENTIVE'
                        ? 'bg-red-100 text-red-800'
                        : gr.category === 'DETECTION'
                          ? 'bg-sky-100 text-sky-900'
                          : 'bg-purple-100 text-purple-900'
                    }`}
                  >
                    {gr.category}
                  </span>
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-semibold">
                    {gr.guidance}
                  </span>
                </div>
                <p className="text-slate-600 mt-0.5">{gr.description}</p>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {ous.map((o) => {
                  const enabled = gr.enabledOuIds.includes(o.id);
                  return (
                    <button
                      key={o.id}
                      onClick={() =>
                        callCt('ToggleGuardrail', {
                          GuardrailId: gr.id,
                          OuId: o.id,
                          Enable: !enabled,
                        })
                      }
                      className={`rounded border px-2 py-1 font-semibold cursor-pointer ${
                        enabled
                          ? 'border-emerald-500 bg-emerald-50 text-emerald-900'
                          : 'border-slate-300 bg-white text-slate-600 hover:bg-slate-50'
                      }`}
                    >
                      {o.name}: {enabled ? 'ON' : 'OFF'}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Detective Compliance Findings */}
      <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 space-y-2">
        <h2 className="text-sm font-bold text-slate-800">
          Detective Compliance Findings ({ct.complianceResults.length})
        </h2>
        {ct.complianceResults.length === 0 ? (
          <p className="text-slate-500">Enable a Detection guardrail on an OU and run a compliance scan.</p>
        ) : (
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {ct.complianceResults.map((f, idx) => (
              <div
                key={idx}
                className={`rounded border p-3 flex items-start gap-2 ${
                  f.status === 'COMPLIANT' ? 'border-emerald-200 bg-emerald-50/50' : 'border-red-300 bg-red-50'
                }`}
              >
                {f.status === 'COMPLIANT' ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0 mt-0.5" />
                ) : (
                  <XCircle className="h-4 w-4 text-red-600 shrink-0 mt-0.5" />
                )}
                <div>
                  <div className="font-bold">
                    {f.accountName} ({f.accountId}) — {f.guardrailName}
                  </div>
                  <div className="text-slate-700">{f.detail}</div>
                  {f.remediationHint && (
                    <div className="mt-1 font-semibold text-red-900">Fix: {f.remediationHint}</div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
