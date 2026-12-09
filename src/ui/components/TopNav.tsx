import {
  Activity,
  BookOpen,
  Boxes,
  CheckSquare,
  ChevronDown,
  Cloud,
  FileText,
  HelpCircle,
  KeyRound,
  Microscope,
  Network,
  RefreshCw,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import { useState } from 'react';
import type { AwsState, EvaluationTrace, PresetName, RequestContext } from '../../engine/types';
import { invokeAws, resetPreset, updateSession } from '../api';

export type PageId =
  | 'dashboard'
  | 'iam'
  | 'organizations'
  | 'cloudtrail'
  | 'logs'
  | 'controltower'
  | 'services'
  | 'labs'
  | 'quiz';

const REGIONS = ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1'];

interface Props {
  state: AwsState;
  activePage: PageId;
  onNavigate: (p: PageId) => void;
  onStateChange: (s: AwsState) => void;
  onOpenTraceDrawer: (trace?: EvaluationTrace) => void;
  onShowError: (msg: string, code?: string, trace?: EvaluationTrace) => void;
}

export function TopNav({
  state,
  activePage,
  onNavigate,
  onStateChange,
  onOpenTraceDrawer,
  onShowError,
}: Props) {
  const [showIdentityModal, setShowIdentityModal] = useState(false);
  const [showServicesMenu, setShowServicesMenu] = useState(false);
  const [switchRoleAcct, setSwitchRoleAcct] = useState('');
  const [switchRoleName, setSwitchRoleName] = useState('OrganizationAccountAccessRole');
  const [switchExtId, setSwitchExtId] = useState('');

  const ctx = state.activeContext;
  const activeAcct = state.accounts[ctx.accountId];
  const accountsList = Object.values(state.accounts);
  const latestTrace = state.traces[0];
  const deniedCount = state.traces.filter((t) => t.decision !== 'ALLOW').length;

  const navItems: Array<{ id: PageId; label: string; icon: typeof Cloud }> = [
    { id: 'dashboard', label: 'Home', icon: Cloud },
    { id: 'iam', label: 'IAM', icon: KeyRound },
    { id: 'organizations', label: 'Organizations', icon: Network },
    { id: 'cloudtrail', label: 'CloudTrail', icon: Activity },
    { id: 'logs', label: 'CW Logs', icon: FileText },
    { id: 'controltower', label: 'Control Tower', icon: ShieldCheck },
    { id: 'services', label: 'S3 / EC2 / Lambda', icon: Boxes },
    { id: 'labs', label: 'Guided Labs', icon: CheckSquare },
    { id: 'quiz', label: 'Quiz', icon: HelpCircle },
  ];

  async function switchSession(partial: Partial<RequestContext>) {
    const res = await updateSession(partial);
    if (res.ok) {
      onStateChange(res.state);
      setShowIdentityModal(false);
    }
  }

  async function handleAssumeRole(e: React.FormEvent) {
    e.preventDefault();
    const acctId = switchRoleAcct || ctx.accountId;
    const roleArn = `arn:aws:iam::${acctId}:role/${switchRoleName.trim()}`;
    const res = await invokeAws<{ Session: { sessionId: string } }>('sts', 'AssumeRole', {
      RoleArn: roleArn,
      RoleSessionName: 'console-switch',
      ExternalId: switchExtId.trim() || undefined,
    });
    if (res.state) onStateChange(res.state);
    if (!res.ok) {
      onShowError(res.error || 'AssumeRole failed', res.errorCode, res.trace);
      return;
    }
    if (res.data?.Session?.sessionId) {
      await switchSession({
        principalType: 'assumed-role',
        sessionId: res.data.Session.sessionId,
      });
    }
  }

  async function handlePresetChange(preset: PresetName) {
    const res = await resetPreset(preset);
    if (res.ok) onStateChange(res.state);
  }

  const principalDisplay =
    ctx.principalType === 'root'
      ? `Root (${activeAcct?.name ?? ctx.accountId})`
      : ctx.principalType === 'iam-user'
        ? `IAM: ${ctx.userName}@${activeAcct?.name ?? ctx.accountId}`
        : `Role: ${ctx.roleArn?.split('/').pop()}@${activeAcct?.name ?? ctx.accountId}`;

  return (
    <header className="sticky top-0 z-40 bg-[#232f3e] text-white shadow">
      {/* Upper AWS Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-700 px-4 py-2">
        <div className="flex items-center gap-3">
          <button
            onClick={() => onNavigate('dashboard')}
            className="flex items-center gap-2 font-bold tracking-tight cursor-pointer"
          >
            <span className="rounded bg-[#ff9900] px-2 py-0.5 text-xs font-black text-[#232f3e]">
              AWS
            </span>
            <span className="text-sm">Local SAA-C03 Console</span>
          </button>

          <div className="relative">
            <button
              onClick={() => setShowServicesMenu((v) => !v)}
              className="flex items-center gap-1 rounded border border-slate-600 bg-[#161e2d] px-2.5 py-1 text-xs font-medium hover:border-[#ff9900] cursor-pointer"
            >
              Services <ChevronDown className="h-3.5 w-3.5" />
            </button>
            {showServicesMenu && (
              <div
                onMouseLeave={() => setShowServicesMenu(false)}
                className="absolute left-0 mt-1 w-64 rounded border border-slate-600 bg-[#161e2d] p-2 shadow-xl z-50"
              >
                {navItems.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      onClick={() => {
                        onNavigate(item.id);
                        setShowServicesMenu(false);
                      }}
                      className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-xs hover:bg-[#232f3e] cursor-pointer"
                    >
                      <Icon className="h-4 w-4 text-[#ff9900]" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Right Controls: Region, Identity Switcher, Preset, Policy Trace */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="AWS Region"
            value={ctx.region}
            onChange={(e) => switchSession({ region: e.target.value })}
            className="rounded border border-slate-600 bg-[#161e2d] px-2 py-1 text-xs text-white focus:border-[#ff9900] focus:outline-none"
          >
            {REGIONS.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>

          <button
            onClick={() => switchSession({ mfaAuthenticated: !ctx.mfaAuthenticated })}
            title="Toggle MFA Authentication state for current session"
            className={`rounded border px-2 py-1 text-xs font-medium cursor-pointer ${
              ctx.mfaAuthenticated
                ? 'border-emerald-500 bg-emerald-950/60 text-emerald-300'
                : 'border-slate-600 bg-[#161e2d] text-slate-300'
            }`}
          >
            MFA: {ctx.mfaAuthenticated ? 'ON' : 'OFF'}
          </button>

          <button
            onClick={() => setShowIdentityModal(true)}
            className={`flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-semibold cursor-pointer ${
              ctx.principalType === 'assumed-role'
                ? 'border-amber-400 bg-amber-900/50 text-amber-200'
                : ctx.principalType === 'root'
                  ? 'border-red-400/70 bg-[#161e2d] text-white'
                  : 'border-sky-400/70 bg-[#161e2d] text-sky-200'
            }`}
          >
            <UserCheck className="h-3.5 w-3.5 text-[#ff9900]" />
            <span>{principalDisplay}</span>
            <ChevronDown className="h-3.5 w-3.5" />
          </button>

          <button
            onClick={() => onOpenTraceDrawer(latestTrace)}
            className="flex items-center gap-1.5 rounded bg-[#0972d3] px-2.5 py-1 text-xs font-semibold text-white hover:bg-blue-600 cursor-pointer"
          >
            <Microscope className="h-3.5 w-3.5" />
            <span>Policy Trace</span>
            {deniedCount > 0 && (
              <span className="rounded-full bg-red-500 px-1.5 text-[10px] font-bold">
                {deniedCount}
              </span>
            )}
          </button>

          <div className="flex items-center gap-1 rounded border border-slate-600 bg-[#161e2d] px-2 py-0.5 text-xs">
            <RefreshCw className="h-3 w-3 text-slate-400" />
            <select
              aria-label="Reset Preset"
              value={state.preset}
              onChange={(e) => handlePresetChange(e.target.value as PresetName)}
              className="bg-transparent text-xs text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="starter" className="bg-[#161e2d]">Preset: Starter</option>
              <option value="multi-account-org" className="bg-[#161e2d]">Preset: Multi-Account Org</option>
              <option value="control-tower" className="bg-[#161e2d]">Preset: Control Tower</option>
            </select>
          </div>
        </div>
      </div>

      {/* Sub-navigation tabs */}
      <nav className="flex items-center gap-1 overflow-x-auto bg-[#161e2d] px-4 py-1.5">
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = activePage === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onNavigate(item.id)}
              className={`flex shrink-0 items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition cursor-pointer ${
                active
                  ? 'bg-[#ff9900] text-[#232f3e] font-bold'
                  : 'text-slate-300 hover:bg-[#232f3e] hover:text-white'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {item.label}
            </button>
          );
        })}
      </nav>

      {/* Account / Identity / Switch Role Modal */}
      {showIdentityModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 text-slate-900">
          <div className="w-full max-w-2xl rounded-lg border border-slate-300 bg-white shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between bg-[#232f3e] px-4 py-3 text-white">
              <div className="flex items-center gap-2 font-bold text-sm">
                <BookOpen className="h-4 w-4 text-[#ff9900]" />
                Identity, Account & STS Switch Role
              </div>
              <button
                onClick={() => setShowIdentityModal(false)}
                className="text-xs text-slate-300 hover:text-white cursor-pointer"
              >
                Close
              </button>
            </div>
            <div className="max-h-[80vh] overflow-y-auto p-4 space-y-4 text-xs">
              <div className="rounded bg-slate-50 border border-slate-200 p-3">
                <div>
                  <strong>Current Principal ARN:</strong>{' '}
                  <span className="font-mono text-[#0972d3]">{ctx.principalArn}</span>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-3">
                  <span>
                    <strong>Account:</strong> {activeAcct?.name} ({ctx.accountId})
                  </span>
                  <span>
                    <strong>Source IP:</strong>{' '}
                    <input
                      value={ctx.sourceIp}
                      onChange={(e) => switchSession({ sourceIp: e.target.value })}
                      className="rounded border border-slate-300 px-1.5 py-0.5 font-mono text-xs w-32"
                    />
                  </span>
                </div>
              </div>

              <div>
                <h3 className="font-bold text-slate-800 mb-2">
                  Sign in directly to an Account (Root User or IAM User)
                </h3>
                <div className="space-y-2">
                  {accountsList.map((acct) => {
                    const isMgmt = state.organization?.managementAccountId === acct.id;
                    const users = Object.values(acct.iam.users);
                    return (
                      <div key={acct.id} className="rounded border border-slate-200 p-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="font-bold text-slate-900">{acct.name}</span>{' '}
                            <span className="font-mono text-slate-500">({acct.id})</span>
                            {isMgmt && (
                              <span className="ml-2 rounded bg-purple-100 px-1.5 py-0.5 text-[10px] font-bold text-purple-800">
                                Management Account
                              </span>
                            )}
                          </div>
                          <button
                            onClick={() =>
                              switchSession({
                                accountId: acct.id,
                                principalType: 'root',
                              })
                            }
                            className="rounded bg-[#232f3e] px-2.5 py-1 text-white hover:bg-slate-700 cursor-pointer"
                          >
                            Use Root User
                          </button>
                        </div>
                        {users.length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1.5">
                            {users.map((u) => (
                              <button
                                key={u.userName}
                                onClick={() =>
                                  switchSession({
                                    accountId: acct.id,
                                    principalType: 'iam-user',
                                    userName: u.userName,
                                  })
                                }
                                className="rounded border border-sky-300 bg-sky-50 px-2 py-1 text-sky-900 hover:bg-sky-100 cursor-pointer"
                              >
                                IAM User: <strong>{u.userName}</strong>
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Real STS Switch Role */}
              <form onSubmit={handleAssumeRole} className="rounded border border-amber-300 bg-amber-50/50 p-3 space-y-2">
                <h3 className="font-bold text-slate-900">
                  STS Switch Role (Evaluates Caller sts:AssumeRole + Target Trust Policy!)
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <select
                    value={switchRoleAcct || ctx.accountId}
                    onChange={(e) => setSwitchRoleAcct(e.target.value)}
                    className="rounded border border-slate-300 bg-white px-2 py-1.5"
                  >
                    {accountsList.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.id})
                      </option>
                    ))}
                  </select>
                  <input
                    value={switchRoleName}
                    onChange={(e) => setSwitchRoleName(e.target.value)}
                    placeholder="Role Name (e.g. OrganizationAccountAccessRole)"
                    className="rounded border border-slate-300 bg-white px-2 py-1.5"
                  />
                  <input
                    value={switchExtId}
                    onChange={(e) => setSwitchExtId(e.target.value)}
                    placeholder="ExternalId (optional)"
                    className="rounded border border-slate-300 bg-white px-2 py-1.5"
                  />
                </div>
                <button
                  type="submit"
                  className="rounded bg-[#ff9900] px-3 py-1.5 font-bold text-[#232f3e] hover:bg-[#ec7211] cursor-pointer"
                >
                  Assume Role via STS
                </button>
              </form>
            </div>
          </div>
        </div>
      )}
    </header>
  );
}
