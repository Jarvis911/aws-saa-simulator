import { CheckCircle2, ShieldAlert, X, XCircle } from 'lucide-react';
import { useState } from 'react';
import type { EvaluationTrace, PolicyLayerTrace } from '../../engine/types';

interface Props {
  open: boolean;
  onClose: () => void;
  traces: EvaluationTrace[];
  selectedTrace: EvaluationTrace | null;
  onSelectTrace: (t: EvaluationTrace) => void;
}

function decisionBadge(decision: string) {
  if (decision === 'ALLOW') {
    return (
      <span className="inline-flex items-center gap-1 rounded bg-emerald-100 px-2 py-0.5 text-xs font-semibold text-emerald-800">
        <CheckCircle2 className="h-3.5 w-3.5" /> ALLOW
      </span>
    );
  }
  if (decision === 'EXPLICIT_DENY') {
    return (
      <span className="inline-flex items-center gap-1 rounded bg-red-100 px-2 py-0.5 text-xs font-semibold text-red-800">
        <ShieldAlert className="h-3.5 w-3.5" /> EXPLICIT DENY
      </span>
    );
  }
  if (decision === 'IMPLICIT_DENY') {
    return (
      <span className="inline-flex items-center gap-1 rounded bg-amber-100 px-2 py-0.5 text-xs font-semibold text-amber-900">
        <XCircle className="h-3.5 w-3.5" /> IMPLICIT DENY
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-600">
      NOT APPLICABLE
    </span>
  );
}

function PolicyLayerCard({ title, layer }: { title: string; layer: PolicyLayerTrace }) {
  return (
    <div className="rounded border border-[#d5dbdb] bg-white p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-bold uppercase tracking-wide text-slate-700">{title}</span>
        {decisionBadge(layer.decision)}
      </div>
      <p className="mt-1.5 text-xs text-slate-600">{layer.reason}</p>
      {layer.matchedDeny.length > 0 && (
        <div className="mt-2 space-y-1">
          {layer.matchedDeny.map((m, i) => (
            <div key={i} className="rounded bg-red-50 px-2 py-1 text-xs text-red-900">
              <strong>{m.policyName}</strong> ({m.policySource}): {m.reason}
            </div>
          ))}
        </div>
      )}
      {layer.matchedAllow.length > 0 && (
        <div className="mt-2 space-y-1">
          {layer.matchedAllow.map((m, i) => (
            <div key={i} className="rounded bg-emerald-50 px-2 py-1 text-xs text-emerald-900">
              <strong>{m.policyName}</strong> ({m.policySource}): {m.reason}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function PolicyTraceDrawer({ open, onClose, traces, selectedTrace, onSelectTrace }: Props) {
  const [filterDenied, setFilterDenied] = useState(false);
  if (!open) return null;

  const active = selectedTrace ?? traces[0] ?? null;
  const visibleTraces = filterDenied ? traces.filter((t) => t.decision !== 'ALLOW') : traces;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/40">
      <div className="flex h-full w-full max-w-4xl flex-col bg-[#f2f3f3] shadow-2xl">
        <div className="flex items-center justify-between bg-[#232f3e] px-5 py-3.5 text-white">
          <div>
            <h2 className="text-base font-bold">AWS Policy Evaluation Debugger</h2>
            <p className="text-xs text-slate-300">
              1:1 Trace: SCP Hierarchy &rarr; Permission Boundary &rarr; Identity Policy &rarr; Resource/Trust Policy &rarr; PassRole
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded p-1 text-slate-300 hover:bg-slate-700 hover:text-white cursor-pointer"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="grid flex-1 grid-cols-1 overflow-hidden md:grid-cols-12">
          {/* Left Call Log */}
          <div className="flex flex-col border-r border-[#d5dbdb] bg-white md:col-span-4 overflow-hidden">
            <div className="flex items-center justify-between border-b border-[#d5dbdb] px-3 py-2">
              <span className="text-xs font-semibold text-slate-700">
                Recent API Calls ({visibleTraces.length})
              </span>
              <label className="flex items-center gap-1.5 text-xs text-slate-600 cursor-pointer">
                <input
                  type="checkbox"
                  checked={filterDenied}
                  onChange={(e) => setFilterDenied(e.target.checked)}
                />
                Denied only
              </label>
            </div>
            <div className="flex-1 overflow-y-auto divide-y divide-slate-100">
              {visibleTraces.length === 0 ? (
                <div className="p-4 text-xs text-slate-500">No API traces recorded yet.</div>
              ) : (
                visibleTraces.map((t) => (
                  <button
                    key={t.id}
                    onClick={() => onSelectTrace(t)}
                    className={`w-full px-3 py-2.5 text-left transition hover:bg-slate-50 cursor-pointer ${
                      active?.id === t.id ? 'bg-blue-50 border-l-4 border-[#0972d3]' : ''
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-slate-900 truncate">
                        {t.action}
                      </span>
                      <span
                        className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-bold ${
                          t.decision === 'ALLOW'
                            ? 'bg-emerald-100 text-emerald-800'
                            : t.decision === 'EXPLICIT_DENY'
                              ? 'bg-red-100 text-red-800'
                              : 'bg-amber-100 text-amber-900'
                        }`}
                      >
                        {t.decision === 'ALLOW' ? 'ALLOW' : t.deniedByLayer}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate text-[11px] text-slate-500">
                      {t.requestContext.principalArn}
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>

          {/* Right Trace Waterfall */}
          <div className="overflow-y-auto p-4 md:col-span-8 space-y-3">
            {!active ? (
              <div className="rounded border border-[#d5dbdb] bg-white p-6 text-sm text-slate-600">
                Invoke any AWS action in the Console or CLI to inspect its full policy evaluation trace here.
              </div>
            ) : (
              <>
                <div className="rounded border border-[#d5dbdb] bg-white p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-mono text-sm font-bold text-slate-900">{active.action}</div>
                      <div className="font-mono text-xs text-slate-500 break-all">
                        Resource: {active.resource}
                      </div>
                    </div>
                    {decisionBadge(active.decision)}
                  </div>
                  <p className="mt-2 text-sm font-medium text-slate-800">{active.summary}</p>
                  <div className="mt-2 grid grid-cols-2 gap-2 rounded bg-slate-50 p-2 text-xs text-slate-700">
                    <div>
                      <strong>Caller:</strong> <span className="font-mono">{active.requestContext.principalArn}</span>
                    </div>
                    <div>
                      <strong>Region:</strong> {active.requestContext.region} | <strong>MFA:</strong>{' '}
                      {String(active.requestContext.mfaAuthenticated)}
                    </div>
                    <div>
                      <strong>Cross-Account:</strong> {active.isCrossAccount ? `Yes (${active.requestContext.accountId} -> ${active.targetAccountId})` : 'No'}
                    </div>
                    <div>
                      <strong>Source IP:</strong> {active.requestContext.sourceIp}
                    </div>
                  </div>
                  {active.examNote && (
                    <div className="mt-2.5 rounded border border-amber-300 bg-amber-50 p-2.5 text-xs text-amber-950">
                      <strong>SAA-C03 Exam Insight:</strong> {active.examNote}
                    </div>
                  )}
                </div>

                {/* Step 1: SCP Hierarchy */}
                <div className="rounded border border-[#d5dbdb] bg-white p-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold uppercase tracking-wide text-slate-700">
                      1. AWS Organizations SCPs (Caller Account {active.requestContext.accountId})
                    </span>
                    {decisionBadge(active.scpTrace.decision)}
                  </div>
                  <p className="mt-1 text-xs text-slate-600">{active.scpTrace.reason}</p>
                  {active.scpTrace.nodes.length > 0 && (
                    <div className="mt-2 space-y-1.5">
                      {active.scpTrace.nodes.map((n, idx) => (
                        <div
                          key={n.nodeId}
                          className="flex items-start justify-between gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-2 text-xs"
                        >
                          <div>
                            <div className="font-semibold text-slate-800">
                              {'→ '.repeat(idx)}[{n.nodeType}] {n.nodeName}
                            </div>
                            <div className="text-slate-600">
                              Attached SCPs: {n.attachedScps.map((s) => s.name).join(', ') || 'None'}
                            </div>
                            <div className="text-slate-700 mt-0.5">{n.reason}</div>
                          </div>
                          {decisionBadge(n.decision)}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Step 2: Identity */}
                <PolicyLayerCard title="2. IAM Identity Policies (User + Groups / Role)" layer={active.identityTrace} />

                {/* Step 3: Permission Boundary */}
                <PolicyLayerCard title="3. IAM Permission Boundary" layer={active.boundaryTrace} />

                {/* Step 4: Resource / Trust Policy */}
                <PolicyLayerCard
                  title={
                    active.service === 'sts' && active.operation === 'AssumeRole'
                      ? '4. Role Trust Policy (AssumeRolePolicyDocument)'
                      : '4. Resource-Based Policy (e.g., S3 Bucket Policy)'
                  }
                  layer={active.resourceTrace}
                />

                {/* Step 5: PassRole if present */}
                {active.passRoleTrace && (
                  <div className="rounded border-2 border-purple-300 bg-purple-50/40 p-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold uppercase tracking-wide text-purple-900">
                        5. Secondary Check: iam:PassRole
                      </span>
                      {decisionBadge(active.passRoleTrace.decision)}
                    </div>
                    <p className="mt-1 text-xs text-purple-950">{active.passRoleTrace.summary}</p>
                    <div className="mt-2">
                      <PolicyLayerCard title="PassRole Identity Evaluation" layer={active.passRoleTrace.identityTrace} />
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
