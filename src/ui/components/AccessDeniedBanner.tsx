import { AlertTriangle, Microscope } from 'lucide-react';
import type { EvaluationTrace } from '../../engine/types';

interface Props {
  errorCode?: string;
  message: string;
  trace?: EvaluationTrace;
  onInspectTrace: (trace: EvaluationTrace) => void;
  onDismiss?: () => void;
}

export function AccessDeniedBanner({ errorCode, message, trace, onInspectTrace, onDismiss }: Props) {
  return (
    <div className="mb-4 rounded border border-red-300 bg-red-50 p-4 text-sm text-red-900 shadow-sm">
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-red-600" />
          <div>
            <div className="font-semibold">
              {errorCode || 'AccessDenied'} {trace ? `(${trace.decision} at ${trace.deniedByLayer})` : ''}
            </div>
            <p className="mt-1 text-red-800">{message}</p>
            {trace?.examNote && (
              <p className="mt-1.5 rounded bg-amber-100/80 px-2.5 py-1 text-xs text-amber-950">
                <strong>SAA-C03 Note:</strong> {trace.examNote}
              </p>
            )}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {trace && (
            <button
              onClick={() => onInspectTrace(trace)}
              className="inline-flex items-center gap-1.5 rounded bg-red-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-800 cursor-pointer"
            >
              <Microscope className="h-3.5 w-3.5" />
              Inspect Policy Trace
            </button>
          )}
          {onDismiss && (
            <button
              onClick={onDismiss}
              className="rounded border border-red-300 bg-white px-2.5 py-1 text-xs font-medium text-red-800 hover:bg-red-100 cursor-pointer"
            >
              Dismiss
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
