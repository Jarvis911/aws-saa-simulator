import { Bell, FileText, Filter, Plus } from 'lucide-react';
import { useState } from 'react';
import { matchesLogFilterPattern } from '../../engine/services/auditAndDelivery';
import type { AwsState, EvaluationTrace } from '../../engine/types';
import { invokeAws } from '../api';

interface Props {
  state: AwsState;
  onStateChange: (s: AwsState) => void;
  onShowError: (msg: string, code?: string, trace?: EvaluationTrace) => void;
}

export function CloudWatchLogsPage({ state, onStateChange, onShowError }: Props) {
  const acct = state.accounts[state.activeContext.accountId];
  const logGroups = Object.values(acct?.cwLogGroups ?? {});
  const alarms = Object.values(acct?.cwAlarms ?? {});

  const [newLgName, setNewLgName] = useState('/aws/cloudtrail/org-trail');
  const [selectedLgName, setSelectedLgName] = useState(logGroups[0]?.name ?? '');
  const [filterPattern, setFilterPattern] = useState('{ $.errorCode = "AccessDenied" }');
  const [mfName, setMfName] = useState('AccessDeniedMetric');
  const [mfMetric, setMfMetric] = useState('AccessDeniedCount');
  const [mfThreshold, setMfThreshold] = useState(1);
  const [sampleMsg, setSampleMsg] = useState('{"eventName":"ListBuckets","errorCode":"AccessDenied"}');

  const activeLg = acct?.cwLogGroups[selectedLgName] ?? logGroups[0];

  async function callLogs(op: string, params: Record<string, unknown>) {
    const res = await invokeAws('logs', op, params);
    if (res.state) onStateChange(res.state);
    if (!res.ok) {
      onShowError(res.error || 'CloudWatch Logs error', res.errorCode, res.trace);
      return null;
    }
    return res;
  }

  const allEvents = activeLg
    ? Object.values(activeLg.streams)
        .flatMap((s) =>
          s.events.map((e) => ({
            stream: s.logStreamName,
            ...e,
          }))
        )
        .sort((a, b) => b.timestamp - a.timestamp)
    : [];

  const filteredEvents = allEvents.filter((e) => matchesLogFilterPattern(filterPattern, e.message));

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-[#232f3e] flex items-center gap-2">
            <FileText className="h-5 w-5 text-[#ff9900]" />
            Amazon CloudWatch Logs &amp; Alarms — {acct?.name} ({acct?.id})
          </h1>
          <p className="text-xs text-slate-600">
            Manage Log Groups, Retention policies, JSON Metric Filters (e.g.{' '}
            <code>{'{ $.errorCode = "AccessDenied" }'}</code>), and CloudWatch Alarms.
          </p>
        </div>
      </div>

      {/* Alarms Strip */}
      {alarms.length > 0 && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3 text-xs">
          {alarms.map((al) => (
            <div
              key={al.alarmName}
              className={`rounded-lg border p-3 ${
                al.state === 'ALARM' ? 'border-red-400 bg-red-50' : 'border-emerald-300 bg-emerald-50/50'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-bold flex items-center gap-1.5">
                  <Bell className="h-3.5 w-3.5" /> {al.alarmName}
                </span>
                <span
                  className={`rounded px-2 py-0.5 text-[10px] font-bold ${
                    al.state === 'ALARM' ? 'bg-red-600 text-white' : 'bg-emerald-600 text-white'
                  }`}
                >
                  {al.state}
                </span>
              </div>
              <div className="mt-1 text-slate-700">{al.stateReason}</div>
            </div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 text-xs">
        {/* Log Groups List */}
        <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-4 space-y-3">
          <h2 className="text-sm font-bold text-slate-800">Log Groups ({logGroups.length})</h2>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const ok = await callLogs('CreateLogGroup', { LogGroupName: newLgName, RetentionInDays: 30 });
              if (ok) setSelectedLgName(newLgName);
            }}
            className="flex gap-2"
          >
            <input
              value={newLgName}
              onChange={(e) => setNewLgName(e.target.value)}
              className="flex-1 rounded border border-slate-300 px-2 py-1 font-mono"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1 rounded bg-[#ff9900] px-2.5 py-1 font-bold text-[#232f3e] cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" /> Create
            </button>
          </form>

          <div className="divide-y divide-slate-100 border border-slate-200 rounded">
            {logGroups.length === 0 ? (
              <div className="p-3 text-slate-500">No log groups yet.</div>
            ) : (
              logGroups.map((lg) => (
                <button
                  key={lg.name}
                  onClick={() => setSelectedLgName(lg.name)}
                  className={`w-full px-3 py-2 text-left cursor-pointer ${
                    activeLg?.name === lg.name ? 'bg-blue-50' : 'hover:bg-slate-50'
                  }`}
                >
                  <div className="font-mono font-bold text-[#0972d3] break-all">{lg.name}</div>
                  <div className="text-[11px] text-slate-500">
                    Retention: {lg.retentionInDays ? `${lg.retentionInDays} days` : 'Never expire'} •{' '}
                    {Object.keys(lg.streams).length} stream(s) • {lg.metricFilters.length} filter(s)
                  </div>
                </button>
              ))
            )}
          </div>
        </div>

        {/* Selected Log Group Details */}
        <div className="rounded-lg border border-[#d5dbdb] bg-white p-4 lg:col-span-8 space-y-4">
          {!activeLg ? (
            <p className="text-slate-500">Select or create a Log Group.</p>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
                <div>
                  <h3 className="font-mono text-sm font-bold text-slate-900">{activeLg.name}</h3>
                  <div className="font-mono text-[10px] text-slate-500">{activeLg.arn}</div>
                </div>
                <select
                  aria-label="Retention policy"
                  value={activeLg.retentionInDays ?? 'never'}
                  onChange={(e) =>
                    callLogs('PutRetentionPolicy', {
                      LogGroupName: activeLg.name,
                      RetentionInDays: e.target.value === 'never' ? null : Number(e.target.value),
                    })
                  }
                  className="rounded border border-slate-300 px-2 py-1"
                >
                  <option value="never">Retention: Never expire</option>
                  <option value="7">Retention: 7 days</option>
                  <option value="30">Retention: 30 days</option>
                  <option value="90">Retention: 90 days</option>
                  <option value="365">Retention: 365 days</option>
                </select>
              </div>

              {/* Metric Filter Creator */}
              <div className="rounded border border-slate-200 bg-slate-50 p-3 space-y-2">
                <div className="font-bold text-slate-800 flex items-center gap-1.5">
                  <Filter className="h-3.5 w-3.5 text-[#0972d3]" />
                  Metric Filters &amp; Live Pattern Tester
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                  <input
                    value={filterPattern}
                    onChange={(e) => setFilterPattern(e.target.value)}
                    placeholder='Filter pattern e.g. { $.errorCode = "AccessDenied" }'
                    className="sm:col-span-2 rounded border border-slate-300 bg-white px-2 py-1 font-mono"
                  />
                  <input
                    value={mfName}
                    onChange={(e) => setMfName(e.target.value)}
                    placeholder="Filter name"
                    className="rounded border border-slate-300 bg-white px-2 py-1"
                  />
                  <input
                    value={mfMetric}
                    onChange={(e) => setMfMetric(e.target.value)}
                    placeholder="Metric name"
                    className="rounded border border-slate-300 bg-white px-2 py-1"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <label className="flex items-center gap-1">
                    Alarm threshold &ge;
                    <input
                      type="number"
                      min={1}
                      value={mfThreshold}
                      onChange={(e) => setMfThreshold(Number(e.target.value) || 1)}
                      className="w-16 rounded border border-slate-300 bg-white px-2 py-0.5"
                    />
                  </label>
                  <button
                    onClick={() =>
                      callLogs('PutMetricFilter', {
                        LogGroupName: activeLg.name,
                        FilterName: mfName,
                        FilterPattern: filterPattern,
                        MetricName: mfMetric,
                        MetricNamespace: 'CloudTrailMetrics',
                        AlarmThreshold: mfThreshold,
                      })
                    }
                    className="rounded bg-[#0972d3] px-3 py-1 font-semibold text-white cursor-pointer"
                  >
                    Create Metric Filter + Alarm
                  </button>
                </div>
                {activeLg.metricFilters.length > 0 && (
                  <div className="flex flex-wrap gap-2 pt-1">
                    {activeLg.metricFilters.map((mf) => (
                      <span key={mf.filterName} className="rounded bg-white border border-slate-200 px-2 py-1">
                        <strong>{mf.filterName}</strong>: <code>{mf.filterPattern}</code> &rarr;{' '}
                        <strong>{mf.matchCount} match(es)</strong>
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Manual test event */}
              <div className="flex gap-2">
                <input
                  value={sampleMsg}
                  onChange={(e) => setSampleMsg(e.target.value)}
                  className="flex-1 rounded border border-slate-300 px-2 py-1 font-mono"
                />
                <button
                  onClick={() =>
                    callLogs('PutLogEvents', {
                      LogGroupName: activeLg.name,
                      LogStreamName: 'manual-test-stream',
                      Message: sampleMsg,
                    })
                  }
                  className="rounded border border-slate-300 px-3 py-1 font-semibold hover:bg-slate-50 cursor-pointer"
                >
                  PutLogEvents
                </button>
              </div>

              {/* Filtered Log Events */}
              <div>
                <div className="font-bold text-slate-700 mb-1">
                  Matching Log Events ({filteredEvents.length} of {allEvents.length})
                </div>
                <div className="max-h-72 overflow-y-auto space-y-1.5 rounded border border-slate-200 bg-slate-900 p-2.5 font-mono text-[11px] text-slate-200">
                  {filteredEvents.length === 0 ? (
                    <div className="text-slate-400">No log events match current filter pattern.</div>
                  ) : (
                    filteredEvents.map((ev, idx) => (
                      <div key={idx} className="border-b border-slate-800 pb-1">
                        <span className="text-amber-400">[{ev.stream}]</span> {ev.message}
                      </div>
                    ))
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
