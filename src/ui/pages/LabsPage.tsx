import { ArrowRight, CheckCircle2, CheckSquare, Circle, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { LabStatus } from '../../engine/labs';
import { fetchLabs } from '../api';
import type { PageId } from '../components/TopNav';

interface Props {
  traceCount: number;
  onNavigate: (p: PageId) => void;
}

export function LabsPage({ traceCount, onNavigate }: Props) {
  const [labs, setLabs] = useState<LabStatus[]>([]);

  async function refresh() {
    const res = await fetchLabs();
    if (res.ok) setLabs(res.labs);
  }

  useEffect(() => {
    refresh();
  }, [traceCount]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#d5dbdb] bg-white p-4">
        <div>
          <h1 className="text-lg font-bold text-[#232f3e] flex items-center gap-2">
            <CheckSquare className="h-5 w-5 text-[#ff9900]" />
            7 Guided Demo Labs (Matching Cantrill SAA-C03 Lectures)
          </h1>
          <p className="text-xs text-slate-600">
            Perform each step in the Console or CLI — verification updates automatically from live simulator state.
          </p>
        </div>
        <button
          onClick={refresh}
          className="inline-flex items-center gap-1.5 rounded border border-slate-300 px-3 py-1.5 text-xs font-semibold hover:bg-slate-50 cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Re-check All Labs
        </button>
      </div>

      <div className="space-y-4">
        {labs.map((lab) => {
          const allDone = lab.completedCount === lab.totalCount;
          return (
            <div
              key={lab.id}
              className={`rounded-lg border bg-white p-4 shadow-sm ${
                allDone ? 'border-emerald-400' : 'border-[#d5dbdb]'
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-[#0972d3]">
                    {lab.lectureRef}
                  </div>
                  <h2 className="text-base font-bold text-slate-900">{lab.title}</h2>
                  <p className="mt-0.5 text-xs text-slate-600">{lab.description}</p>
                </div>
                <span
                  className={`rounded-full px-3 py-1 text-xs font-bold ${
                    allDone ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-100 text-slate-700'
                  }`}
                >
                  {lab.completedCount} / {lab.totalCount} Completed
                </span>
              </div>

              <div className="mt-3 space-y-2">
                {lab.steps.map((s) => (
                  <div
                    key={s.id}
                    className={`flex flex-wrap items-center justify-between gap-3 rounded border p-2.5 text-xs ${
                      s.passed ? 'border-emerald-200 bg-emerald-50/60' : 'border-slate-200 bg-slate-50'
                    }`}
                  >
                    <div className="flex items-start gap-2.5">
                      {s.passed ? (
                        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                      ) : (
                        <Circle className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                      )}
                      <div>
                        <div className="font-bold text-slate-900">{s.title}</div>
                        <div className="text-slate-600">{s.instruction}</div>
                        <div className={`mt-0.5 font-medium ${s.passed ? 'text-emerald-800' : 'text-amber-800'}`}>
                          {s.detail}
                        </div>
                      </div>
                    </div>
                    <button
                      onClick={() => onNavigate(s.targetPage as PageId)}
                      className="inline-flex shrink-0 items-center gap-1 rounded border border-[#0972d3] bg-white px-2.5 py-1 font-semibold text-[#0972d3] hover:bg-blue-50 cursor-pointer"
                    >
                      Go <ArrowRight className="h-3 w-3" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
