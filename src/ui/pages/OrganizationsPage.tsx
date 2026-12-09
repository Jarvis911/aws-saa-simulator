import { ArrowRightLeft, Building2, FolderTree, Plus, ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import type { AwsState, EvaluationTrace, PolicyDocument, ScpLayerTrace } from '../../engine/types';
import { invokeAws, updateSession } from '../api';

interface Props {
  state: AwsState;
  scpTemplates: Record<string, { name: string; description: string; document: PolicyDocument }>;
  onStateChange: (s: AwsState) => void;
  onShowError: (msg: string, code?: string, trace?: EvaluationTrace) => void;
}

export function OrganizationsPage({ state, scpTemplates, onStateChange, onShowError }: Props) {
  const org = state.organization;
  const accounts = Object.values(state.accounts);

  const [ouName, setOuName] = useState('');
  const [ouParent, setOuParent] = useState('');
  const [acctName, setAcctName] = useState('');
  const [acctEmail, setAcctEmail] = useState('');
  const [acctParent, setAcctParent] = useState('');

  const [scpName, setScpName] = useState('DenyRegionsOutsideUSEast1');
  const [scpTemplateKey, setScpTemplateKey] = useState('DenyRegionOutsideUSEast1');
  const [scpJson, setScpJson] = useState(
    JSON.stringify(scpTemplates.DenyRegionOutsideUSEast1?.document ?? {}, null, 2)
  );
  const [attachScpId, setAttachScpId] = useState('');
  const [attachTargetId, setAttachTargetId] = useState('');

  const [evalAcctId, setEvalAcctId] = useState(accounts[1]?.id || accounts[0]?.id || '');
  const [evalAction, setEvalAction] = useState('ec2:RunInstances');
  const [evalRegion, setEvalRegion] = useState('eu-west-1');
  const [evalResult, setEvalResult] = useState<ScpLayerTrace | null>(null);

  async function callOrg(op: string, params: Record<string, unknown> = {}) {
    const res = await invokeAws('organizations', op, params);
    if (res.state) onStateChange(res.state);
    if (!res.ok) {
      onShowError(res.error || 'Organizations error', res.errorCode, res.trace);
      return null;
    }
    return res;
  }

  async function switchRoleIntoAccount(targetAccountId: string, roleName = 'OrganizationAccountAccessRole') {
    const res = await invokeAws<{ Session: { sessionId: string } }>('sts', 'AssumeRole', {
      RoleArn: `arn:aws:iam::${targetAccountId}:role/${roleName}`,
      RoleSessionName: 'org-admin-switch',
    });
    if (res.state) onStateChange(res.state);
    if (!res.ok) {
      onShowError(res.error || 'Switch Role failed', res.errorCode, res.trace);
      return;
    }
    if (res.data?.Session?.sessionId) {
      const sRes = await updateSession({
        principalType: 'assumed-role',
        sessionId: res.data.Session.sessionId,
      });
      if (sRes.ok) onStateChange(sRes.state);
    }
  }

  if (!org) {
    return (
      <div className="rounded-lg border border-[#d5dbdb] bg-white p-6 text-center space-y-4">
        <Building2 className="mx-auto h-10 w-10 text-[#ff9900]" />
        <h1 className="text-lg font-bold text-[#232f3e]">Create an AWS Organization</h1>
        <p className="mx-auto max-w-xl text-xs text-slate-600">
          Centralize multi-account governance, consolidate billing, provision Member Accounts with{' '}
          <code>OrganizationAccountAccessRole</code>, and enforce Service Control Policies (SCPs).
        </p>
        <div className="flex justify-center gap-3">
          <button
            onClick={() => callOrg('CreateOrganization', { FeatureSet: 'ALL' })}
            className="rounded bg-[#ff9900] px-4 py-2 text-xs font-bold text-[#232f3e] hover:bg-[#ec7211] cursor-pointer"
          >
            Create Organization (All Features)
          </button>
          <button
            onClick={() => callOrg('CreateOrganization', { FeatureSet: 'CONSOLIDATED_BILLING' })}
            className="rounded border border-slate-300 px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            Create (Consolidated Billing Only)
          </button>
        </div>
      </div>
    );
  }

  const ous = Object.values(org.ous);
  const scps = Object.values(org.scps);
  const targets = [
    { id: org.root.id, label: `Root (${org.root.id})` },
    ...ous.map((o) => ({ id: o.id, label: `OU: ${o.name} (${o.id})` })),
    ...accounts.map((a) => ({ id: a.id, label: `Account: ${a.name} (${a.id})` })),
  ];

  function renderTreeNode(parentId: string, depth = 0) {
    const childOus = ous.filter((o) => o.parentId === parentId);
    const childAccounts = accounts.filter((a) => a.parentId === parentId);

    return (
      <div className={depth > 0 ? 'ml-5 border-l-2 border-slate-200 pl-3 space-y-2' : 'space-y-2'}>
        {childAccounts.map((a) => {
          const isMgmt = a.id === org!.managementAccountId;
          const attached = (org!.scpAttachments[a.id] ?? []).map((id) => org!.scps[id]?.name || id);
          return (
            <div key={a.id} className="rounded border border-slate-200 bg-slate-50 p-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-bold text-slate-900">{a.name}</span>{' '}
                  <span className="font-mono text-slate-500">({a.id})</span>
                  {isMgmt ? (
                    <span className="ml-2 rounded bg-purple-100 px-1.5 py-0.5 text-[10px] font-bold text-purple-800">
                      Management Account (SCP Exempt)
                    </span>
                  ) : (
                    <span className="ml-2 rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-semibold text-sky-900">
                      Member
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {!isMgmt && a.iam.roles['OrganizationAccountAccessRole'] && (
                    <button
                      onClick={() => switchRoleIntoAccount(a.id, 'OrganizationAccountAccessRole')}
                      className="inline-flex items-center gap-1 rounded bg-[#ff9900] px-2 py-1 text-[11px] font-bold text-[#232f3e] cursor-pointer"
                    >
                      <ArrowRightLeft className="h-3 w-3" /> Switch Role (Admin)
                    </button>
                  )}
                  {!isMgmt && a.iam.roles['AWSControlTowerExecution'] && (
                    <button
                      onClick={() => switchRoleIntoAccount(a.id, 'AWSControlTowerExecution')}
                      className="inline-flex items-center gap-1 rounded bg-purple-700 px-2 py-1 text-[11px] font-bold text-white cursor-pointer"
                    >
                      Switch (CT Execution)
                    </button>
                  )}
                  <select
                    aria-label={`Move ${a.name}`}
                    value={a.parentId}
                    onChange={(e) => callOrg('MoveAccount', { AccountId: a.id, DestinationParentId: e.target.value })}
                    className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-[11px]"
                  >
                    <option value={org!.root.id}>Move to: Root</option>
                    {ous.map((o) => (
                      <option key={o.id} value={o.id}>
                        Move to: {o.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="mt-1 text-[11px] text-slate-600">
                SCPs on account: {attached.join(', ') || 'None'} | Est. Monthly Spend: ${a.monthlyUsage.estimatedCostUsd.toFixed(2)}
              </div>
            </div>
          );
        })}

        {childOus.map((ou) => {
          const attached = (org!.scpAttachments[ou.id] ?? []).map((id) => org!.scps[id]?.name || id);
          return (
            <div key={ou.id} className="rounded border border-blue-200 bg-blue-50/40 p-2.5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div>
                  <span className="font-bold text-[#0972d3]">OU: {ou.name}</span>{' '}
                  <span className="font-mono text-[11px] text-slate-500">({ou.id})</span>
                </div>
                <span className="text-[11px] text-slate-600">SCPs: {attached.join(', ') || 'None'}</span>
              </div>
              {renderTreeNode(ou.id, depth + 1)}
            </div>
          );
        })}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Org Header */}
      <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-[#232f3e]">
            AWS Organizations ({org.id})
          </h1>
          <div className="text-xs text-slate-600">
            Management Account: <span className="font-mono font-semibold">{org.managementAccountId}</span> •
            Feature Set: <strong>{org.featureSet}</strong> •
            SCPs: <strong>{org.root.scpEnabled ? 'Enabled' : 'Disabled'}</strong>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {org.featureSet !== 'ALL' && (
            <button
              onClick={() => callOrg('EnableAllFeatures')}
              className="rounded bg-[#0972d3] px-3 py-1.5 text-xs font-semibold text-white cursor-pointer"
            >
              Enable All Features
            </button>
          )}
          <button
            onClick={() => callOrg(org.root.scpEnabled ? 'DisablePolicyType' : 'EnablePolicyType')}
            className={`rounded px-3 py-1.5 text-xs font-bold cursor-pointer ${
              org.root.scpEnabled
                ? 'border border-slate-300 bg-slate-100 text-slate-800'
                : 'bg-[#ff9900] text-[#232f3e]'
            }`}
          >
            {org.root.scpEnabled ? 'Disable SCPs' : 'Enable Service Control Policies'}
          </button>
        </div>
      </div>

      {/* Hierarchy & Account Creation */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-7 space-y-3">
          <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
            <FolderTree className="h-4 w-4 text-[#ff9900]" />
            Organization Hierarchy (Root: {org.root.id})
          </h2>
          <div className="text-[11px] text-slate-600">
            Root SCPs: {(org.scpAttachments[org.root.id] ?? []).map((id) => org.scps[id]?.name || id).join(', ') || 'None'}
          </div>
          {renderTreeNode(org.root.id)}
        </div>

        <div className="space-y-4 lg:col-span-5 text-xs">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const ok = await callOrg('CreateOrganizationalUnit', {
                Name: ouName,
                ParentId: ouParent || org.root.id,
              });
              if (ok) setOuName('');
            }}
            className="rounded-lg border border-[#d5dbdb] bg-white p-4 space-y-2"
          >
            <h3 className="text-sm font-bold text-slate-800">Create Organizational Unit (OU)</h3>
            <input
              value={ouName}
              onChange={(e) => setOuName(e.target.value)}
              placeholder="OU Name (e.g. Production, Dev)"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            />
            <select
              value={ouParent || org.root.id}
              onChange={(e) => setOuParent(e.target.value)}
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            >
              <option value={org.root.id}>Parent: Root ({org.root.id})</option>
              {ous.map((o) => (
                <option key={o.id} value={o.id}>
                  Parent: {o.name}
                </option>
              ))}
            </select>
            <button
              type="submit"
              className="inline-flex items-center gap-1 rounded bg-[#232f3e] px-3 py-1.5 font-semibold text-white cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" /> Create OU
            </button>
          </form>

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const ok = await callOrg('CreateAccount', {
                AccountName: acctName,
                Email: acctEmail,
                ParentId: acctParent || org.root.id,
              });
              if (ok) {
                setAcctName('');
                setAcctEmail('');
              }
            }}
            className="rounded-lg border border-[#d5dbdb] bg-white p-4 space-y-2"
          >
            <h3 className="text-sm font-bold text-slate-800">Add / Create Member Account</h3>
            <input
              value={acctName}
              onChange={(e) => setAcctName(e.target.value)}
              placeholder="Account Name (e.g. animals4life-staging)"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            />
            <input
              value={acctEmail}
              onChange={(e) => setAcctEmail(e.target.value)}
              placeholder="Unique Email (e.g. aws+staging@example.com)"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            />
            <select
              value={acctParent || org.root.id}
              onChange={(e) => setAcctParent(e.target.value)}
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            >
              <option value={org.root.id}>Place under: Root</option>
              {ous.map((o) => (
                <option key={o.id} value={o.id}>
                  Place under OU: {o.name}
                </option>
              ))}
            </select>
            <button
              type="submit"
              className="rounded bg-[#ff9900] px-3 py-1.5 font-bold text-[#232f3e] cursor-pointer"
            >
              Create Member Account
            </button>
          </form>
        </div>
      </div>

      {/* SCP Manager & Effective SCP Evaluator */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 text-xs">
        <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-7 space-y-3">
          <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
            <ShieldAlert className="h-4 w-4 text-red-600" />
            Service Control Policies (SCPs)
          </h2>

          <div className="space-y-2">
            {scps.map((s) => {
              const attachedTargets = Object.entries(org.scpAttachments)
                .filter(([, ids]) => ids.includes(s.id))
                .map(([tId]) => targets.find((t) => t.id === tId)?.label || tId);
              return (
                <div key={s.id} className="rounded border border-slate-200 p-2.5">
                  <div className="flex items-center justify-between">
                    <div>
                      <span className="font-bold text-slate-900">{s.name}</span>{' '}
                      <span className="font-mono text-[11px] text-slate-500">({s.id})</span>
                    </div>
                    {!s.awsManaged && (
                      <button
                        onClick={() => callOrg('DeletePolicy', { PolicyId: s.id })}
                        className="text-red-600 hover:underline cursor-pointer"
                      >
                        Delete
                      </button>
                    )}
                  </div>
                  <p className="text-slate-600 mt-0.5">{s.description}</p>
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {attachedTargets.map((lbl, idx) => {
                      const tObj = Object.entries(org.scpAttachments).filter(([, ids]) => ids.includes(s.id))[idx];
                      return (
                        <span
                          key={tObj[0]}
                          className="inline-flex items-center gap-1 rounded bg-slate-100 px-2 py-0.5 text-[11px]"
                        >
                          {lbl}
                          <button
                            onClick={() => callOrg('DetachPolicy', { PolicyId: s.id, TargetId: tObj[0] })}
                            className="text-red-600 hover:font-bold cursor-pointer"
                          >
                            &times;
                          </button>
                        </span>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2 rounded border border-slate-200 bg-slate-50 p-2.5">
            <span className="font-bold">Attach SCP:</span>
            <select
              value={attachScpId || scps[0]?.id}
              onChange={(e) => setAttachScpId(e.target.value)}
              className="rounded border border-slate-300 bg-white px-2 py-1"
            >
              {scps.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
            <span>to</span>
            <select
              value={attachTargetId || targets[0]?.id}
              onChange={(e) => setAttachTargetId(e.target.value)}
              className="rounded border border-slate-300 bg-white px-2 py-1"
            >
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.label}
                </option>
              ))}
            </select>
            <button
              onClick={() =>
                callOrg('AttachPolicy', {
                  PolicyId: attachScpId || scps[0]?.id,
                  TargetId: attachTargetId || targets[0]?.id,
                })
              }
              className="rounded bg-[#0972d3] px-3 py-1 font-semibold text-white cursor-pointer"
            >
              Attach
            </button>
          </div>
        </div>

        <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-5 space-y-3">
          <h3 className="text-sm font-bold text-slate-800">Create Custom SCP from Template</h3>
          <select
            value={scpTemplateKey}
            onChange={(e) => {
              const k = e.target.value;
              setScpTemplateKey(k);
              setScpName(scpTemplates[k].name);
              setScpJson(JSON.stringify(scpTemplates[k].document, null, 2));
            }}
            className="w-full rounded border border-slate-300 px-2 py-1.5"
          >
            {Object.entries(scpTemplates).map(([k, t]) => (
              <option key={k} value={k}>
                {t.name} — {t.description}
              </option>
            ))}
          </select>
          <input
            value={scpName}
            onChange={(e) => setScpName(e.target.value)}
            className="w-full rounded border border-slate-300 px-2 py-1.5"
          />
          <textarea
            value={scpJson}
            onChange={(e) => setScpJson(e.target.value)}
            rows={7}
            className="w-full rounded border border-slate-300 p-2 font-mono text-[11px]"
          />
          <button
            onClick={() => {
              try {
                const doc = JSON.parse(scpJson) as PolicyDocument;
                callOrg('CreatePolicy', {
                  Name: scpName,
                  Description: scpTemplates[scpTemplateKey]?.description || 'Custom SCP',
                  Content: doc,
                });
              } catch {
                onShowError('Invalid SCP JSON.');
              }
            }}
            className="rounded bg-[#232f3e] px-3 py-1.5 font-semibold text-white cursor-pointer"
          >
            Create SCP
          </button>

          <div className="border-t border-slate-200 pt-3 space-y-2">
            <h3 className="text-sm font-bold text-slate-800">Effective SCP Intersection Path Checker</h3>
            <div className="grid grid-cols-3 gap-1.5">
              <select
                value={evalAcctId || accounts[0]?.id}
                onChange={(e) => setEvalAcctId(e.target.value)}
                className="rounded border border-slate-300 px-1.5 py-1"
              >
                {accounts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
              <input
                value={evalAction}
                onChange={(e) => setEvalAction(e.target.value)}
                className="rounded border border-slate-300 px-1.5 py-1 font-mono"
              />
              <input
                value={evalRegion}
                onChange={(e) => setEvalRegion(e.target.value)}
                className="rounded border border-slate-300 px-1.5 py-1 font-mono"
              />
            </div>
            <button
              onClick={async () => {
                const res = await callOrg('GetEffectiveScpChain', {
                  AccountId: evalAcctId || accounts[0]?.id,
                  Action: evalAction,
                  Region: evalRegion,
                });
                const scpEv = (res?.data as { ScpEvaluation?: ScpLayerTrace })?.ScpEvaluation;
                if (scpEv) setEvalResult(scpEv);
              }}
              className="rounded bg-[#0972d3] px-3 py-1 font-semibold text-white cursor-pointer"
            >
              Evaluate SCP Chain
            </button>
            {evalResult && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 space-y-1">
                <div className="font-bold">
                  SCP Result: {evalResult.decision} — {evalResult.reason}
                </div>
                {evalResult.nodes.map((n) => (
                  <div key={n.nodeId} className="text-[11px]">
                    [{n.nodeType}] {n.nodeName} &rarr; <strong>{n.decision}</strong> ({n.attachedScps.map((s) => s.name).join(', ') || 'None'})
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
