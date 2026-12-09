import { Activity, Eye, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import { useState } from 'react';
import type { AwsState, CloudTrailEvent, CloudTrailTrail, EvaluationTrace } from '../../engine/types';
import { invokeAws } from '../api';

interface Props {
  state: AwsState;
  onStateChange: (s: AwsState) => void;
  onShowError: (msg: string, code?: string, trace?: EvaluationTrace) => void;
}

export function CloudTrailPage({ state, onStateChange, onShowError }: Props) {
  const [tab, setTab] = useState<'history' | 'trails' | 'insights'>('history');
  const [eventFilter, setEventFilter] = useState('');
  const [onlyErrors, setOnlyErrors] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<CloudTrailEvent | null>(null);

  const acct = state.accounts[state.activeContext.accountId];
  const buckets = Object.values(acct?.s3Buckets ?? {});
  const logGroups = Object.values(acct?.cwLogGroups ?? {});

  const [trailName, setTrailName] = useState('org-audit-trail');
  const [s3Bucket, setS3Bucket] = useState(buckets[0]?.name ?? '');
  const [cwLogGroupArn, setCwLogGroupArn] = useState(logGroups[0]?.arn ?? '');
  const [isOrgTrail, setIsOrgTrail] = useState(true);
  const [isMultiRegion, setIsMultiRegion] = useState(true);
  const [includeS3Data, setIncludeS3Data] = useState(false);

  const visibleEvents = (acct?.cloudTrailEvents ?? []).filter((e) => {
    if (onlyErrors && !e.errorCode) return false;
    if (eventFilter) {
      const q = eventFilter.toLowerCase();
      return (
        e.eventName.toLowerCase().includes(q) ||
        e.eventSource.toLowerCase().includes(q) ||
        (e.userIdentity.userName || e.userIdentity.arn).toLowerCase().includes(q)
      );
    }
    return true;
  });

  // Combine local trails + read-only Organizational Trails from Management Account
  const localTrails = Object.values(acct?.cloudTrailTrails ?? {}).map((t) => ({
    ...t,
    readOnlyMember: false,
  }));
  const orgTrails: Array<CloudTrailTrail & { readOnlyMember: boolean }> = [];
  if (state.organization && state.organization.managementAccountId !== acct?.id) {
    const mgmt = state.accounts[state.organization.managementAccountId];
    for (const t of Object.values(mgmt?.cloudTrailTrails ?? {})) {
      if (t.isOrganizationTrail) orgTrails.push({ ...t, readOnlyMember: true });
    }
  }
  const allTrails = [...localTrails, ...orgTrails];

  async function callCt(op: string, params: Record<string, unknown>) {
    const res = await invokeAws('cloudtrail', op, params);
    if (res.state) onStateChange(res.state);
    if (!res.ok) {
      onShowError(res.error || 'CloudTrail error', res.errorCode, res.trace);
      return null;
    }
    return res;
  }

  const deniedCount = (acct?.cloudTrailEvents ?? []).filter((e) => e.errorCode).length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#d5dbdb] bg-white p-4">
        <div>
          <h1 className="text-lg font-bold text-[#232f3e] flex items-center gap-2">
            <Activity className="h-5 w-5 text-[#ff9900]" />
            AWS CloudTrail — Account {acct?.name} ({acct?.id})
          </h1>
          <p className="text-xs text-slate-600">
            Default Event History records Management events (90 days). S3 Data Events &amp; Organizational delivery require a Trail.
          </p>
        </div>
        <div className="flex gap-1.5">
          {(['history', 'trails', 'insights'] as const).map((t) => (
            <button
              key={t}
              onClick={() => setTab(t)}
              className={`rounded px-3 py-1.5 text-xs font-semibold capitalize cursor-pointer ${
                tab === t ? 'bg-[#232f3e] text-[#ff9900]' : 'bg-slate-100 text-slate-700'
              }`}
            >
              {t === 'history' ? 'Event History' : t === 'trails' ? 'Trails' : 'CloudTrail Insights'}
            </button>
          ))}
        </div>
      </div>

      {tab === 'history' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 text-xs">
          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-7 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <input
                value={eventFilter}
                onChange={(e) => setEventFilter(e.target.value)}
                placeholder="Filter by EventName, Source, or User..."
                className="flex-1 min-w-48 rounded border border-slate-300 px-2.5 py-1.5"
              />
              <label className="flex items-center gap-1.5 font-semibold cursor-pointer">
                <input
                  type="checkbox"
                  checked={onlyErrors}
                  onChange={(e) => setOnlyErrors(e.target.checked)}
                />
                AccessDenied / Errors only
              </label>
            </div>
            <div className="max-h-[28rem] overflow-y-auto divide-y divide-slate-100 border border-slate-200 rounded">
              {visibleEvents.length === 0 ? (
                <div className="p-4 text-slate-500">No Management events matching filter.</div>
              ) : (
                visibleEvents.map((ev) => (
                  <button
                    key={ev.eventId}
                    onClick={() => setSelectedEvent(ev)}
                    className={`w-full px-3 py-2 text-left hover:bg-slate-50 cursor-pointer ${
                      selectedEvent?.eventId === ev.eventId ? 'bg-blue-50' : ''
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-[#0972d3]">{ev.eventName}</span>
                      <div className="flex items-center gap-1.5">
                        {ev.errorCode && (
                          <span className="rounded bg-red-100 px-1.5 py-0.5 text-[10px] font-bold text-red-800">
                            {ev.errorCode}
                          </span>
                        )}
                        <span className="text-[11px] text-slate-500">{ev.awsRegion}</span>
                      </div>
                    </div>
                    <div className="mt-0.5 flex items-center justify-between text-[11px] text-slate-600">
                      <span>{ev.userIdentity.userName || ev.userIdentity.arn}</span>
                      <span>{new Date(ev.eventTime).toLocaleTimeString()}</span>
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>

          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-5">
            <h2 className="text-sm font-bold text-slate-800 mb-2 flex items-center gap-1.5">
              <Eye className="h-4 w-4 text-[#0972d3]" />
              Event Record (v1.08 JSON)
            </h2>
            {selectedEvent ? (
              <pre className="max-h-[28rem] overflow-auto rounded bg-slate-900 p-3 font-mono text-[11px] text-emerald-300">
                {JSON.stringify(selectedEvent, null, 2)}
              </pre>
            ) : (
              <p className="text-slate-500">Click an event on the left to inspect its full CloudTrail JSON.</p>
            )}
          </div>
        </div>
      )}

      {tab === 'trails' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 text-xs">
          <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-7 space-y-3">
            <h2 className="text-sm font-bold text-slate-800">Configured Trails ({allTrails.length})</h2>
            {allTrails.length === 0 ? (
              <p className="text-slate-500">No Trails configured yet.</p>
            ) : (
              allTrails.map((t) => (
                <div key={t.arn} className="rounded border border-slate-200 p-3 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-bold text-slate-900 text-sm">{t.name}</span>
                      {t.isOrganizationTrail && (
                        <span className="ml-2 rounded bg-purple-100 px-2 py-0.5 text-[10px] font-bold text-purple-900">
                          Organizational Trail
                        </span>
                      )}
                      {t.readOnlyMember && (
                        <span className="ml-1 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-900">
                          Read-only (Managed by {t.ownerAccountId})
                        </span>
                      )}
                    </div>
                    <div className="flex gap-1.5">
                      <button
                        onClick={() => callCt(t.isLogging ? 'StopLogging' : 'StartLogging', { Name: t.name })}
                        className="rounded border border-slate-300 px-2 py-0.5 font-medium hover:bg-slate-100 cursor-pointer"
                      >
                        {t.isLogging ? 'Logging: ON (Stop)' : 'Logging: OFF (Start)'}
                      </button>
                      <button
                        onClick={() => callCt('DeleteTrail', { Name: t.name })}
                        className="inline-flex items-center gap-1 rounded border border-red-300 px-2 py-0.5 text-red-700 hover:bg-red-50 cursor-pointer"
                      >
                        <Trash2 className="h-3 w-3" /> Delete
                      </button>
                    </div>
                  </div>
                  <div className="text-slate-600">
                    S3 Bucket: <span className="font-mono font-semibold">{t.s3BucketName}</span> • Multi-Region:{' '}
                    <strong>{String(t.isMultiRegionTrail)}</strong> • S3 Data Events:{' '}
                    <strong>{String(t.includeS3DataEvents)}</strong>
                  </div>
                  {t.cloudWatchLogsLogGroupArn && (
                    <div className="font-mono text-[11px] text-slate-500">
                      CW Log Group: {t.cloudWatchLogsLogGroupArn}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              await callCt('CreateTrail', {
                Name: trailName,
                S3BucketName: s3Bucket || buckets[0]?.name,
                CloudWatchLogsLogGroupArn: cwLogGroupArn || undefined,
                IsOrganizationTrail: isOrgTrail,
                IsMultiRegionTrail: isMultiRegion,
                IncludeManagementEvents: true,
                IncludeS3DataEvents: includeS3Data,
              });
            }}
            className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-5 space-y-2.5"
          >
            <h3 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
              <Plus className="h-4 w-4 text-[#ff9900]" /> Create Trail
            </h3>
            <div>
              <label className="font-semibold block mb-1">Trail Name</label>
              <input
                value={trailName}
                onChange={(e) => setTrailName(e.target.value)}
                className="w-full rounded border border-slate-300 px-2 py-1.5"
              />
            </div>
            <div>
              <label className="font-semibold block mb-1">Target S3 Bucket</label>
              {buckets.length > 0 ? (
                <select
                  value={s3Bucket || buckets[0]?.name}
                  onChange={(e) => setS3Bucket(e.target.value)}
                  className="w-full rounded border border-slate-300 px-2 py-1.5"
                >
                  {buckets.map((b) => (
                    <option key={b.name} value={b.name}>
                      {b.name}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  value={s3Bucket}
                  onChange={(e) => setS3Bucket(e.target.value)}
                  placeholder="Create an S3 bucket first!"
                  className="w-full rounded border border-slate-300 px-2 py-1.5"
                />
              )}
            </div>
            <div>
              <label className="font-semibold block mb-1">CloudWatch Logs Group (Optional)</label>
              <select
                value={cwLogGroupArn}
                onChange={(e) => setCwLogGroupArn(e.target.value)}
                className="w-full rounded border border-slate-300 px-2 py-1.5"
              >
                <option value="">None (S3 only)</option>
                {logGroups.map((lg) => (
                  <option key={lg.name} value={lg.arn}>
                    {lg.name}
                  </option>
                ))}
              </select>
            </div>
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={isOrgTrail} onChange={(e) => setIsOrgTrail(e.target.checked)} />
              <span>Enable for all accounts in AWS Organization (Organizational Trail)</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={isMultiRegion} onChange={(e) => setIsMultiRegion(e.target.checked)} />
              <span>Multi-region Trail</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={includeS3Data} onChange={(e) => setIncludeS3Data(e.target.checked)} />
              <span>Log S3 Data Events (GetObject / PutObject / DeleteObject)</span>
            </label>
            <button
              type="submit"
              className="w-full rounded bg-[#ff9900] py-2 font-bold text-[#232f3e] hover:bg-[#ec7211] cursor-pointer"
            >
              Create Trail
            </button>
          </form>
        </div>
      )}

      {tab === 'insights' && (
        <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 text-xs space-y-2">
          <h2 className="text-sm font-bold text-slate-800 flex items-center gap-1.5">
            <ShieldAlert className="h-4 w-4 text-amber-600" />
            CloudTrail Insights (Anomaly Detection)
          </h2>
          {deniedCount >= 3 ? (
            <div className="rounded border border-amber-300 bg-amber-50 p-3 text-amber-950">
              <strong>ApiErrorRateInsight Triggered:</strong> Detected {deniedCount} denied API calls in this account&apos;s
              Event History.
            </div>
          ) : (
            <p className="text-slate-600">
              No unusual API call or error-rate bursts detected yet (currently {deniedCount} error event(s); threshold 3).
            </p>
          )}
        </div>
      )}
    </div>
  );
}
