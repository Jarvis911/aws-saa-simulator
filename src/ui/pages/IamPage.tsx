import { CheckCircle2, Key, Plus, Shield, Sparkles, Terminal, Trash2, Users } from 'lucide-react';
import { useState } from 'react';
import { parseArn } from '../../engine/arn';
import type { AwsState, EvaluationTrace, ManagedPolicy, PolicyDocument } from '../../engine/types';
import { invokeAws, updateSession } from '../api';

interface Props {
  state: AwsState;
  awsManagedPolicies: ManagedPolicy[];
  onStateChange: (s: AwsState) => void;
  onShowError: (msg: string, code?: string, trace?: EvaluationTrace) => void;
  onOpenTrace: (t: EvaluationTrace) => void;
}

type IamTab = 'users' | 'groups' | 'roles' | 'policies' | 'simulator' | 'arn';

const DEFAULT_INLINE_POLICY = JSON.stringify(
  {
    Version: '2012-10-17',
    Statement: [
      {
        Sid: 'AllowListAndReadS3',
        Effect: 'Allow',
        Action: ['s3:ListAllMyBuckets', 's3:ListBucket', 's3:GetObject'],
        Resource: '*',
      },
    ],
  },
  null,
  2
);

const DEFAULT_TRUST_POLICY = JSON.stringify(
  {
    Version: '2012-10-17',
    Statement: [
      {
        Effect: 'Allow',
        Principal: {
          AWS: 'arn:aws:iam::111111111111:root',
          Service: 'ec2.amazonaws.com',
        },
        Action: 'sts:AssumeRole',
      },
    ],
  },
  null,
  2
);

export function IamPage({ state, awsManagedPolicies, onStateChange, onShowError, onOpenTrace }: Props) {
  const [tab, setTab] = useState<IamTab>('users');
  const acct = state.accounts[state.activeContext.accountId];
  const users = Object.values(acct?.iam.users ?? {});
  const groups = Object.values(acct?.iam.groups ?? {});
  const roles = Object.values(acct?.iam.roles ?? {});
  const allPolicies = [...awsManagedPolicies, ...Object.values(acct?.iam.customerPolicies ?? {})];

  // Forms
  const [newUserName, setNewUserName] = useState('');
  const [selectedUser, setSelectedUser] = useState<string>(users[0]?.userName ?? '');
  const [inlineName, setInlineName] = useState('CustomInlinePolicy');
  const [inlineJson, setInlineJson] = useState(DEFAULT_INLINE_POLICY);
  const [attachPolicyArn, setAttachPolicyArn] = useState(awsManagedPolicies[0]?.arn ?? '');
  const [addToGroupName, setAddToGroupName] = useState('');

  const [newGroupName, setNewGroupName] = useState('');
  const [selectedGroup, setSelectedGroup] = useState<string>(groups[0]?.groupName ?? '');
  const [groupPolicyArn, setGroupPolicyArn] = useState('arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess');

  const [newRoleName, setNewRoleName] = useState('');
  const [trustJson, setTrustJson] = useState(DEFAULT_TRUST_POLICY);
  const [slrService, setSlrService] = useState('autoscaling.amazonaws.com');
  const [selectedRole, setSelectedRole] = useState<string>(roles[0]?.roleName ?? '');
  const [rolePolicyArn, setRolePolicyArn] = useState('arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess');

  const [newPolicyName, setNewPolicyName] = useState('');
  const [newPolicyJson, setNewPolicyJson] = useState(DEFAULT_INLINE_POLICY);
  const [viewPolicyArn, setViewPolicyArn] = useState(allPolicies[0]?.arn ?? '');

  // Simulator
  const [simPrincipal, setSimPrincipal] = useState(state.activeContext.principalArn);
  const [simAction, setSimAction] = useState('s3:GetObject');
  const [simResource, setSimResource] = useState('arn:aws:s3:::a4l-shared-assets/*');
  const [simRegion, setSimRegion] = useState(state.activeContext.region);
  const [simMfa, setSimMfa] = useState(false);
  const [simResult, setSimResult] = useState<EvaluationTrace | null>(null);

  // ARN Playground
  const [arnInput, setArnInput] = useState(`arn:aws:s3:::a4l-shared-assets/cat-photos/whiskers.txt`);
  const parsedArn = parseArn(arnInput);

  async function callIam(op: string, params: Record<string, unknown>) {
    const res = await invokeAws('iam', op, params);
    if (res.state) onStateChange(res.state);
    if (!res.ok) {
      onShowError(res.error || 'IAM operation failed', res.errorCode, res.trace);
      return null;
    }
    return res;
  }

  const activeUserObj = acct?.iam.users[selectedUser] ?? users[0];
  const activeGroupObj = acct?.iam.groups[selectedGroup] ?? groups[0];
  const activeRoleObj = acct?.iam.roles[selectedRole] ?? roles[0];
  const viewedPolicy = allPolicies.find((p) => p.arn === viewPolicyArn) ?? allPolicies[0];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#d5dbdb] bg-white p-4">
        <div>
          <h1 className="text-lg font-bold text-[#232f3e]">
            Identity and Access Management (IAM) — Account {acct?.name} ({acct?.id})
          </h1>
          <p className="text-xs text-slate-600">
            Root MFA: <strong>{acct?.rootMfaEnabled ? 'Enabled' : 'Not Enabled'}</strong>
            <button
              onClick={() => callIam('ToggleRootMFA', {})}
              className="ml-2 rounded border border-slate-300 px-2 py-0.5 text-[11px] font-medium hover:bg-slate-100 cursor-pointer"
            >
              Toggle Root MFA
            </button>
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {(['users', 'groups', 'roles', 'policies', 'simulator', 'arn'] as IamTab[]).map((t) => (
            <button
              key={t}
              onClick={() => setTab(t)}
              className={`rounded px-3 py-1.5 text-xs font-semibold capitalize cursor-pointer ${
                tab === t ? 'bg-[#232f3e] text-[#ff9900]' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
              }`}
            >
              {t === 'simulator' ? 'Policy Simulator' : t === 'arn' ? 'ARN Playground' : t}
            </button>
          ))}
        </div>
      </div>

      {/* USERS TAB */}
      {tab === 'users' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-4 space-y-3">
            <h2 className="text-sm font-bold text-slate-800">IAM Users ({users.length})</h2>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!newUserName.trim()) return;
                const ok = await callIam('CreateUser', { UserName: newUserName.trim() });
                if (ok) {
                  setSelectedUser(newUserName.trim());
                  setNewUserName('');
                }
              }}
              className="flex gap-2"
            >
              <input
                value={newUserName}
                onChange={(e) => setNewUserName(e.target.value)}
                placeholder="New username (e.g. bob)"
                className="flex-1 rounded border border-slate-300 px-2.5 py-1.5 text-xs"
              />
              <button
                type="submit"
                className="inline-flex items-center gap-1 rounded bg-[#ff9900] px-3 py-1.5 text-xs font-bold text-[#232f3e] hover:bg-[#ec7211] cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" /> Create
              </button>
            </form>

            <div className="divide-y divide-slate-100 border-t border-slate-200">
              {users.map((u) => (
                <div
                  key={u.userName}
                  onClick={() => setSelectedUser(u.userName)}
                  className={`flex items-center justify-between py-2.5 px-2 cursor-pointer rounded ${
                    activeUserObj?.userName === u.userName ? 'bg-blue-50' : 'hover:bg-slate-50'
                  }`}
                >
                  <div>
                    <div className="text-xs font-bold text-[#0972d3]">{u.userName}</div>
                    <div className="font-mono text-[10px] text-slate-500">{u.arn}</div>
                  </div>
                  <button
                    onClick={async (e) => {
                      e.stopPropagation();
                      const res = await updateSession({
                        accountId: acct.id,
                        principalType: 'iam-user',
                        userName: u.userName,
                      });
                      if (res.ok) onStateChange(res.state);
                    }}
                    className="rounded border border-sky-300 bg-sky-50 px-2 py-0.5 text-[11px] font-medium text-sky-900 hover:bg-sky-100 cursor-pointer"
                  >
                    Sign in as
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-8">
            {!activeUserObj ? (
              <p className="text-xs text-slate-500">Select or create an IAM user.</p>
            ) : (
              <div className="space-y-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
                  <div>
                    <h3 className="text-base font-bold text-slate-900">{activeUserObj.userName}</h3>
                    <div className="font-mono text-[11px] text-slate-500">{activeUserObj.arn}</div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      onClick={() => callIam('ToggleUserMFA', { UserName: activeUserObj.userName })}
                      className="rounded border border-slate-300 px-2.5 py-1 font-medium hover:bg-slate-50 cursor-pointer"
                    >
                      MFA: {activeUserObj.mfaEnabled ? 'Enabled' : 'Disabled'}
                    </button>
                    <button
                      onClick={() => callIam('CreateAccessKey', { UserName: activeUserObj.userName })}
                      className="inline-flex items-center gap-1 rounded border border-slate-300 px-2.5 py-1 font-medium hover:bg-slate-50 cursor-pointer"
                    >
                      <Key className="h-3 w-3" /> Create Access Key ({activeUserObj.accessKeys.length}/2)
                    </button>
                    <button
                      onClick={() => callIam('DeleteUser', { UserName: activeUserObj.userName })}
                      className="inline-flex items-center gap-1 rounded border border-red-300 px-2.5 py-1 text-red-700 hover:bg-red-50 cursor-pointer"
                    >
                      <Trash2 className="h-3 w-3" /> Delete
                    </button>
                  </div>
                </div>

                {/* Access keys */}
                {activeUserObj.accessKeys.length > 0 && (
                  <div className="rounded bg-slate-50 p-2.5">
                    <div className="font-bold text-slate-700 mb-1">Access Keys (AKIA...)</div>
                    {activeUserObj.accessKeys.map((k) => (
                      <div key={k.accessKeyId} className="font-mono text-[11px]">
                        {k.accessKeyId} ({k.status})
                      </div>
                    ))}
                  </div>
                )}

                {/* Groups membership */}
                <div className="rounded border border-slate-200 p-3 space-y-2">
                  <div className="font-bold text-slate-800">IAM Group Memberships</div>
                  <div className="flex flex-wrap gap-1.5">
                    {activeUserObj.groupNames.length === 0 ? (
                      <span className="text-slate-500">Not in any group.</span>
                    ) : (
                      activeUserObj.groupNames.map((g) => (
                        <span
                          key={g}
                          className="inline-flex items-center gap-1.5 rounded bg-purple-100 px-2 py-0.5 font-semibold text-purple-900"
                        >
                          {g}
                          <button
                            onClick={() =>
                              callIam('RemoveUserFromGroup', { UserName: activeUserObj.userName, GroupName: g })
                            }
                            className="text-purple-700 hover:text-red-600 cursor-pointer"
                          >
                            &times;
                          </button>
                        </span>
                      ))
                    )}
                  </div>
                  {groups.length > 0 && (
                    <div className="flex gap-2">
                      <select
                        value={addToGroupName || groups[0]?.groupName}
                        onChange={(e) => setAddToGroupName(e.target.value)}
                        className="rounded border border-slate-300 px-2 py-1"
                      >
                        {groups.map((g) => (
                          <option key={g.groupName} value={g.groupName}>
                            {g.groupName}
                          </option>
                        ))}
                      </select>
                      <button
                        onClick={() =>
                          callIam('AddUserToGroup', {
                            UserName: activeUserObj.userName,
                            GroupName: addToGroupName || groups[0]?.groupName,
                          })
                        }
                        className="rounded bg-[#0972d3] px-2.5 py-1 font-semibold text-white hover:bg-blue-700 cursor-pointer"
                      >
                        Add to Group
                      </button>
                    </div>
                  )}
                </div>

                {/* Attached Managed Policies & Boundary */}
                <div className="rounded border border-slate-200 p-3 space-y-2">
                  <div className="font-bold text-slate-800">Attached Managed Policies</div>
                  <div className="flex flex-wrap gap-1.5">
                    {activeUserObj.attachedPolicyArns.map((arn) => (
                      <span
                        key={arn}
                        className="inline-flex items-center gap-1.5 rounded bg-emerald-100 px-2 py-0.5 font-medium text-emerald-900"
                      >
                        {arn.split('/').pop()}
                        <button
                          onClick={() =>
                            callIam('DetachUserPolicy', { UserName: activeUserObj.userName, PolicyArn: arn })
                          }
                          className="hover:text-red-600 cursor-pointer"
                        >
                          &times;
                        </button>
                      </span>
                    ))}
                    {activeUserObj.attachedPolicyArns.length === 0 && (
                      <span className="text-slate-500">None attached directly.</span>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <select
                      value={attachPolicyArn}
                      onChange={(e) => setAttachPolicyArn(e.target.value)}
                      className="rounded border border-slate-300 px-2 py-1 flex-1 min-w-48"
                    >
                      {allPolicies.map((p) => (
                        <option key={p.arn} value={p.arn}>
                          {p.policyName} ({p.isAwsManaged ? 'AWS' : 'Customer'})
                        </option>
                      ))}
                    </select>
                    <button
                      onClick={() =>
                        callIam('AttachUserPolicy', { UserName: activeUserObj.userName, PolicyArn: attachPolicyArn })
                      }
                      className="rounded bg-[#0972d3] px-3 py-1 font-semibold text-white hover:bg-blue-700 cursor-pointer"
                    >
                      Attach Policy
                    </button>
                    <button
                      onClick={() =>
                        callIam('PutUserPermissionsBoundary', {
                          UserName: activeUserObj.userName,
                          PermissionsBoundary: attachPolicyArn,
                        })
                      }
                      className="rounded border border-amber-400 bg-amber-50 px-2.5 py-1 font-semibold text-amber-900 hover:bg-amber-100 cursor-pointer"
                    >
                      Set as Permission Boundary
                    </button>
                  </div>
                  {activeUserObj.permissionBoundaryArn && (
                    <div className="flex items-center justify-between rounded bg-amber-50 px-2 py-1 text-amber-950">
                      <span>
                        <strong>Permission Boundary:</strong> {activeUserObj.permissionBoundaryArn.split('/').pop()}
                      </span>
                      <button
                        onClick={() =>
                          callIam('PutUserPermissionsBoundary', {
                            UserName: activeUserObj.userName,
                            PermissionsBoundary: null,
                          })
                        }
                        className="text-red-700 underline cursor-pointer"
                      >
                        Remove Boundary
                      </button>
                    </div>
                  )}
                </div>

                {/* Inline Policies */}
                <div className="rounded border border-slate-200 p-3 space-y-2">
                  <div className="font-bold text-slate-800">Inline Policies (User-Specific)</div>
                  {Object.entries(activeUserObj.inlinePolicies).map(([pName, pDoc]) => (
                    <div key={pName} className="rounded border border-slate-200 bg-slate-50 p-2">
                      <div className="flex items-center justify-between font-semibold">
                        <span>{pName}</span>
                        <button
                          onClick={() =>
                            callIam('DeleteUserPolicy', { UserName: activeUserObj.userName, PolicyName: pName })
                          }
                          className="text-red-600 hover:underline cursor-pointer"
                        >
                          Remove
                        </button>
                      </div>
                      <pre className="mt-1 max-h-32 overflow-auto font-mono text-[11px] text-slate-700">
                        {JSON.stringify(pDoc, null, 2)}
                      </pre>
                    </div>
                  ))}
                  <div className="space-y-2 pt-1">
                    <div className="flex items-center gap-2">
                      <input
                        value={inlineName}
                        onChange={(e) => setInlineName(e.target.value)}
                        placeholder="Inline policy name"
                        className="rounded border border-slate-300 px-2 py-1"
                      />
                      <button
                        onClick={() =>
                          setInlineJson(
                            JSON.stringify(
                              {
                                Version: '2012-10-17',
                                Statement: [
                                  {
                                    Sid: 'ExplicitDenyDeleteBucket',
                                    Effect: 'Deny',
                                    Action: 's3:DeleteBucket',
                                    Resource: '*',
                                  },
                                ],
                              },
                              null,
                              2
                            )
                          )
                        }
                        className="rounded border border-red-300 bg-red-50 px-2 py-1 text-[11px] font-medium text-red-800 cursor-pointer"
                      >
                        Load Explicit Deny Template
                      </button>
                    </div>
                    <textarea
                      value={inlineJson}
                      onChange={(e) => setInlineJson(e.target.value)}
                      rows={6}
                      className="w-full rounded border border-slate-300 p-2 font-mono text-[11px]"
                    />
                    <button
                      onClick={() => {
                        try {
                          const doc = JSON.parse(inlineJson) as PolicyDocument;
                          callIam('PutUserPolicy', {
                            UserName: activeUserObj.userName,
                            PolicyName: inlineName,
                            PolicyDocument: doc,
                          });
                        } catch {
                          onShowError('Invalid JSON in inline policy.');
                        }
                      }}
                      className="rounded bg-[#232f3e] px-3 py-1.5 font-semibold text-white hover:bg-slate-700 cursor-pointer"
                    >
                      Add / Update Inline Policy
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* GROUPS TAB */}
      {tab === 'groups' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-4 space-y-3">
            <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
              <Users className="h-4 w-4 text-[#0972d3]" /> IAM Groups ({groups.length})
            </h2>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!newGroupName.trim()) return;
                const ok = await callIam('CreateGroup', { GroupName: newGroupName.trim() });
                if (ok) {
                  setSelectedGroup(newGroupName.trim());
                  setNewGroupName('');
                }
              }}
              className="flex gap-2"
            >
              <input
                value={newGroupName}
                onChange={(e) => setNewGroupName(e.target.value)}
                placeholder="New group (e.g. Developers)"
                className="flex-1 rounded border border-slate-300 px-2.5 py-1.5 text-xs"
              />
              <button
                type="submit"
                className="rounded bg-[#ff9900] px-3 py-1.5 text-xs font-bold text-[#232f3e] cursor-pointer"
              >
                Create
              </button>
            </form>
            <div className="divide-y divide-slate-100">
              {groups.map((g) => (
                <div
                  key={g.groupName}
                  onClick={() => setSelectedGroup(g.groupName)}
                  className={`p-2 rounded cursor-pointer ${
                    activeGroupObj?.groupName === g.groupName ? 'bg-blue-50' : 'hover:bg-slate-50'
                  }`}
                >
                  <div className="text-xs font-bold text-[#0972d3]">{g.groupName}</div>
                  <div className="font-mono text-[10px] text-slate-500">{g.arn}</div>
                </div>
              ))}
            </div>
            <div className="rounded border border-amber-300 bg-amber-50 p-2.5 text-xs text-amber-950">
              <strong>AWS Rule Test:</strong> IAM Groups cannot contain nested groups.
              <button
                onClick={() => callIam('AddGroupToGroup', {})}
                className="mt-1.5 block rounded border border-amber-400 bg-white px-2 py-1 text-[11px] font-semibold hover:bg-amber-100 cursor-pointer"
              >
                Try Nesting a Group (Verify Rejection)
              </button>
            </div>
          </div>

          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-8 text-xs space-y-3">
            {!activeGroupObj ? (
              <p className="text-slate-500">Create or select an IAM group.</p>
            ) : (
              <>
                <div>
                  <h3 className="text-base font-bold text-slate-900">{activeGroupObj.groupName}</h3>
                  <div className="font-mono text-[11px] text-slate-500">{activeGroupObj.arn}</div>
                </div>
                <div className="rounded border border-slate-200 p-3 space-y-2">
                  <div className="font-bold">Attached Policies</div>
                  <div className="flex flex-wrap gap-1.5">
                    {activeGroupObj.attachedPolicyArns.map((arn) => (
                      <span
                        key={arn}
                        className="inline-flex items-center gap-1 rounded bg-emerald-100 px-2 py-0.5 text-emerald-900 font-medium"
                      >
                        {arn.split('/').pop()}
                        <button
                          onClick={() =>
                            callIam('DetachGroupPolicy', { GroupName: activeGroupObj.groupName, PolicyArn: arn })
                          }
                          className="hover:text-red-600 cursor-pointer"
                        >
                          &times;
                        </button>
                      </span>
                    ))}
                  </div>
                  <div className="flex gap-2">
                    <select
                      value={groupPolicyArn}
                      onChange={(e) => setGroupPolicyArn(e.target.value)}
                      className="flex-1 rounded border border-slate-300 px-2 py-1"
                    >
                      {allPolicies.map((p) => (
                        <option key={p.arn} value={p.arn}>
                          {p.policyName}
                        </option>
                      ))}
                    </select>
                    <button
                      onClick={() =>
                        callIam('AttachGroupPolicy', {
                          GroupName: activeGroupObj.groupName,
                          PolicyArn: groupPolicyArn,
                        })
                      }
                      className="rounded bg-[#0972d3] px-3 py-1 font-semibold text-white cursor-pointer"
                    >
                      Attach to Group
                    </button>
                  </div>
                </div>
                <div className="rounded border border-slate-200 p-3">
                  <div className="font-bold mb-1">Users in this Group</div>
                  <div className="flex flex-wrap gap-1.5">
                    {users
                      .filter((u) => u.groupNames.includes(activeGroupObj.groupName))
                      .map((u) => (
                        <span key={u.userName} className="rounded bg-sky-100 px-2 py-0.5 text-sky-900 font-semibold">
                          {u.userName}
                        </span>
                      ))}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* ROLES TAB */}
      {tab === 'roles' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-5 space-y-3 text-xs">
            <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
              <Shield className="h-4 w-4 text-[#ff9900]" /> IAM Roles ({roles.length})
            </h2>
            <div className="divide-y divide-slate-100 border-b border-slate-200 pb-2">
              {roles.map((r) => (
                <div
                  key={r.roleName}
                  onClick={() => setSelectedRole(r.roleName)}
                  className={`p-2 rounded cursor-pointer flex items-center justify-between gap-2 ${
                    activeRoleObj?.roleName === r.roleName ? 'bg-blue-50' : 'hover:bg-slate-50'
                  }`}
                >
                  <div>
                    <div className="font-bold text-[#0972d3]">
                      {r.roleName}
                      {r.isServiceLinkedRole && (
                        <span className="ml-1.5 rounded bg-purple-100 px-1.5 py-0.5 text-[10px] text-purple-800">
                          SLR
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-[10px] text-slate-500 break-all">{r.arn}</div>
                  </div>
                  {!r.isServiceLinkedRole && (
                    <button
                      onClick={async (e) => {
                        e.stopPropagation();
                        const res = await invokeAws<{ Session: { sessionId: string } }>('sts', 'AssumeRole', {
                          RoleArn: r.arn,
                          RoleSessionName: 'iam-role-switch',
                        });
                        if (res.state) onStateChange(res.state);
                        if (!res.ok) {
                          onShowError(res.error || 'AssumeRole failed', res.errorCode, res.trace);
                          return;
                        }
                        if (res.data?.Session?.sessionId) {
                          const sRes = await updateSession({
                            principalType: 'assumed-role',
                            sessionId: res.data.Session.sessionId,
                          });
                          if (sRes.ok) onStateChange(sRes.state);
                        }
                      }}
                      className="shrink-0 rounded bg-[#ff9900] px-2 py-1 text-[11px] font-bold text-[#232f3e] cursor-pointer"
                    >
                      Assume
                    </button>
                  )}
                </div>
              ))}
            </div>

            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!newRoleName.trim()) return;
                try {
                  const doc = JSON.parse(trustJson) as PolicyDocument;
                  const ok = await callIam('CreateRole', {
                    RoleName: newRoleName.trim(),
                    AssumeRolePolicyDocument: doc,
                  });
                  if (ok) {
                    setSelectedRole(newRoleName.trim());
                    setNewRoleName('');
                  }
                } catch {
                  onShowError('Invalid Trust Policy JSON.');
                }
              }}
              className="space-y-2"
            >
              <div className="font-bold text-slate-800">Create Custom IAM Role</div>
              <input
                value={newRoleName}
                onChange={(e) => setNewRoleName(e.target.value)}
                placeholder="Role name (e.g. CrossAccountS3Reader)"
                className="w-full rounded border border-slate-300 px-2 py-1"
              />
              <textarea
                value={trustJson}
                onChange={(e) => setTrustJson(e.target.value)}
                rows={5}
                className="w-full rounded border border-slate-300 p-2 font-mono text-[11px]"
              />
              <button
                type="submit"
                className="rounded bg-[#232f3e] px-3 py-1.5 font-semibold text-white cursor-pointer"
              >
                Create Role
              </button>
            </form>

            <div className="rounded border border-purple-200 bg-purple-50/50 p-2.5 space-y-2">
              <div className="font-bold text-purple-900">Create Service-Linked Role (SLR)</div>
              <div className="flex gap-2">
                <input
                  value={slrService}
                  onChange={(e) => setSlrService(e.target.value)}
                  className="flex-1 rounded border border-slate-300 bg-white px-2 py-1 font-mono"
                />
                <button
                  onClick={() => callIam('CreateServiceLinkedRole', { AWSServiceName: slrService })}
                  className="rounded bg-purple-700 px-2.5 py-1 font-semibold text-white cursor-pointer"
                >
                  Create SLR
                </button>
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-7 text-xs space-y-3">
            {!activeRoleObj ? (
              <p className="text-slate-500">Select a role.</p>
            ) : (
              <>
                <div>
                  <h3 className="text-base font-bold text-slate-900">{activeRoleObj.roleName}</h3>
                  <div className="font-mono text-[11px] text-slate-500">{activeRoleObj.arn}</div>
                  {activeRoleObj.isServiceLinkedRole && (
                    <div className="mt-1.5 rounded bg-purple-50 px-2.5 py-1.5 text-purple-900">
                      <strong>Service-Linked Role:</strong> Permissions are immutable &amp; this role is exempt from SCPs.
                    </div>
                  )}
                </div>

                <div className="rounded border border-slate-200 p-3 space-y-2">
                  <div className="font-bold">1. Permissions Policies (What this Role can do)</div>
                  <div className="flex flex-wrap gap-1.5">
                    {activeRoleObj.attachedPolicyArns.map((arn) => (
                      <span
                        key={arn}
                        className="inline-flex items-center gap-1 rounded bg-emerald-100 px-2 py-0.5 text-emerald-900"
                      >
                        {arn.split('/').pop()}
                        {!activeRoleObj.isServiceLinkedRole && (
                          <button
                            onClick={() =>
                              callIam('DetachRolePolicy', { RoleName: activeRoleObj.roleName, PolicyArn: arn })
                            }
                            className="hover:text-red-600 cursor-pointer"
                          >
                            &times;
                          </button>
                        )}
                      </span>
                    ))}
                  </div>
                  {!activeRoleObj.isServiceLinkedRole && (
                    <div className="flex gap-2">
                      <select
                        value={rolePolicyArn}
                        onChange={(e) => setRolePolicyArn(e.target.value)}
                        className="flex-1 rounded border border-slate-300 px-2 py-1"
                      >
                        {allPolicies.map((p) => (
                          <option key={p.arn} value={p.arn}>
                            {p.policyName}
                          </option>
                        ))}
                      </select>
                      <button
                        onClick={() =>
                          callIam('AttachRolePolicy', {
                            RoleName: activeRoleObj.roleName,
                            PolicyArn: rolePolicyArn,
                          })
                        }
                        className="rounded bg-[#0972d3] px-3 py-1 font-semibold text-white cursor-pointer"
                      >
                        Attach
                      </button>
                    </div>
                  )}
                </div>

                <div className="rounded border border-slate-200 p-3 space-y-2">
                  <div className="font-bold">2. Trust Relationship (AssumeRolePolicyDocument — Who can assume)</div>
                  <pre className="rounded bg-slate-50 p-2.5 font-mono text-[11px] overflow-auto">
                    {JSON.stringify(activeRoleObj.assumeRolePolicyDocument, null, 2)}
                  </pre>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* POLICIES TAB */}
      {tab === 'policies' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 text-xs">
          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-5 space-y-3">
            <h2 className="text-sm font-bold text-slate-800">IAM Policies ({allPolicies.length})</h2>
            <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 border border-slate-200 rounded">
              {allPolicies.map((p) => (
                <button
                  key={p.arn}
                  onClick={() => setViewPolicyArn(p.arn)}
                  className={`w-full px-3 py-2 text-left cursor-pointer ${
                    viewedPolicy?.arn === p.arn ? 'bg-blue-50' : 'hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-[#0972d3]">{p.policyName}</span>
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px]">
                      {p.isAwsManaged ? 'AWS Managed' : 'Customer Managed'}
                    </span>
                  </div>
                </button>
              ))}
            </div>

            <div className="space-y-2 border-t border-slate-200 pt-3">
              <div className="font-bold">Create Customer Managed Policy</div>
              <input
                value={newPolicyName}
                onChange={(e) => setNewPolicyName(e.target.value)}
                placeholder="Policy name"
                className="w-full rounded border border-slate-300 px-2 py-1"
              />
              <textarea
                value={newPolicyJson}
                onChange={(e) => setNewPolicyJson(e.target.value)}
                rows={6}
                className="w-full rounded border border-slate-300 p-2 font-mono text-[11px]"
              />
              <button
                onClick={() => {
                  try {
                    const doc = JSON.parse(newPolicyJson) as PolicyDocument;
                    callIam('CreatePolicy', { PolicyName: newPolicyName, PolicyDocument: doc });
                    setNewPolicyName('');
                  } catch {
                    onShowError('Invalid JSON.');
                  }
                }}
                className="rounded bg-[#ff9900] px-3 py-1.5 font-bold text-[#232f3e] cursor-pointer"
              >
                Create Policy
              </button>
            </div>
          </div>

          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-7 space-y-2">
            {viewedPolicy && (
              <>
                <div className="flex items-center justify-between">
                  <h3 className="text-base font-bold">{viewedPolicy.policyName}</h3>
                  <span className="font-mono text-[11px] text-slate-500">{viewedPolicy.arn}</span>
                </div>
                <p className="text-slate-600">{viewedPolicy.description}</p>
                <pre className="rounded bg-slate-900 p-3 font-mono text-[11px] text-emerald-300 overflow-auto max-h-96">
                  {JSON.stringify(
                    (viewedPolicy.versions.find((v) => v.isDefault) ?? viewedPolicy.versions[0])?.document,
                    null,
                    2
                  )}
                </pre>
              </>
            )}
          </div>
        </div>
      )}

      {/* POLICY SIMULATOR TAB */}
      {tab === 'simulator' && (
        <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 space-y-4 text-xs">
          <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
            <Sparkles className="h-4 w-4 text-[#ff9900]" />
            IAM &amp; SCP Policy Simulator
          </h2>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div>
              <label className="font-semibold block mb-1">Principal ARN</label>
              <select
                value={simPrincipal}
                onChange={(e) => setSimPrincipal(e.target.value)}
                className="w-full rounded border border-slate-300 px-2 py-1.5 font-mono"
              >
                <option value={`arn:aws:iam::${acct.id}:root`}>Root ({acct.id})</option>
                {users.map((u) => (
                  <option key={u.arn} value={u.arn}>
                    User: {u.userName}
                  </option>
                ))}
                {roles.map((r) => (
                  <option key={r.arn} value={r.arn}>
                    Role: {r.roleName}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="font-semibold block mb-1">Action (e.g. s3:GetObject, ec2:RunInstances)</label>
              <input
                value={simAction}
                onChange={(e) => setSimAction(e.target.value)}
                className="w-full rounded border border-slate-300 px-2 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="font-semibold block mb-1">Resource ARN</label>
              <input
                value={simResource}
                onChange={(e) => setSimResource(e.target.value)}
                className="w-full rounded border border-slate-300 px-2 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="font-semibold block mb-1">Requested Region</label>
              <select
                value={simRegion}
                onChange={(e) => setSimRegion(e.target.value)}
                className="w-full rounded border border-slate-300 px-2 py-1.5"
              >
                {['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1'].map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex items-end pb-1.5">
              <label className="flex items-center gap-2 font-semibold cursor-pointer">
                <input type="checkbox" checked={simMfa} onChange={(e) => setSimMfa(e.target.checked)} />
                MFA Authenticated (aws:MultiFactorAuthPresent)
              </label>
            </div>
            <div className="flex items-end">
              <button
                onClick={async () => {
                  const res = await callIam('SimulatePrincipalPolicy', {
                    PrincipalArn: simPrincipal,
                    ActionName: simAction,
                    ResourceArn: simResource,
                    Region: simRegion,
                    MfaAuthenticated: simMfa,
                  });
                  const t = (res?.data as { SimulationTrace?: EvaluationTrace })?.SimulationTrace;
                  if (t) setSimResult(t);
                }}
                className="rounded bg-[#ff9900] px-4 py-1.5 font-bold text-[#232f3e] hover:bg-[#ec7211] cursor-pointer"
              >
                Run Simulation
              </button>
            </div>
          </div>

          {simResult && (
            <div className="rounded border border-slate-300 bg-slate-50 p-3 flex items-center justify-between gap-3">
              <div>
                <div className="font-bold text-sm">
                  Result: {simResult.decision} (Layer: {simResult.deniedByLayer})
                </div>
                <div className="text-slate-700 mt-0.5">{simResult.summary}</div>
              </div>
              <button
                onClick={() => onOpenTrace(simResult)}
                className="rounded bg-[#0972d3] px-3 py-1.5 font-semibold text-white cursor-pointer"
              >
                Open Full Waterfall
              </button>
            </div>
          )}
        </div>
      )}

      {/* ARN PLAYGROUND TAB */}
      {tab === 'arn' && (
        <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 space-y-4 text-xs">
          <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
            <Terminal className="h-4 w-4 text-[#0972d3]" />
            AWS ARN Anatomy Playground
          </h2>
          <div className="flex flex-wrap gap-2">
            {[
              'arn:aws:iam::111111111111:user/alice',
              'arn:aws:iam::111111111111:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoscaling',
              'arn:aws:s3:::a4l-shared-assets/cat-photos/whiskers.txt',
              'arn:aws:ec2:us-east-1:111111111111:instance/*',
              'arn:aws:organizations::111111111111:ou/o-a4l1234567/ou-prod-123',
            ].map((sample) => (
              <button
                key={sample}
                onClick={() => setArnInput(sample)}
                className="rounded border border-slate-300 bg-slate-50 px-2 py-1 font-mono text-[11px] hover:bg-slate-100 cursor-pointer"
              >
                {sample}
              </button>
            ))}
          </div>
          <input
            value={arnInput}
            onChange={(e) => setArnInput(e.target.value)}
            className="w-full rounded border border-slate-300 px-3 py-2 font-mono text-sm"
          />
          {!parsedArn.valid ? (
            <div className="rounded bg-red-50 border border-red-200 p-3 text-red-800">{parsedArn.error}</div>
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-6">
                {[
                  ['Prefix', 'arn'],
                  ['Partition', parsedArn.partition],
                  ['Service', parsedArn.service],
                  ['Region', parsedArn.region || '(blank / global)'],
                  ['Account ID', parsedArn.accountId || '(blank)'],
                  ['Resource', parsedArn.resource],
                ].map(([label, val]) => (
                  <div key={label} className="rounded border border-slate-200 bg-slate-50 p-2.5">
                    <div className="text-[10px] font-bold uppercase text-slate-500">{label}</div>
                    <div className="mt-1 font-mono font-bold text-slate-900 break-all">{val}</div>
                  </div>
                ))}
              </div>
              {parsedArn.notes.length > 0 && (
                <div className="rounded border border-emerald-200 bg-emerald-50 p-3 space-y-1">
                  {parsedArn.notes.map((n, i) => (
                    <div key={i} className="flex items-center gap-1.5 text-emerald-900">
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" /> {n}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
