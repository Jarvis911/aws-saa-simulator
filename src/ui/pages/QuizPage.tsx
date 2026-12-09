import { CheckCircle2, HelpCircle, RotateCcw, XCircle } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { QuizQuestion } from '../../engine/quiz';
import { fetchQuiz } from '../api';

export function QuizPage() {
  const [questions, setQuestions] = useState<QuizQuestion[]>([]);
  const [answers, setAnswers] = useState<Record<string, number>>({});
  const [topicFilter, setTopicFilter] = useState('ALL');

  useEffect(() => {
    fetchQuiz().then((res) => {
      if (res.ok) setQuestions(res.questions);
    });
  }, []);

  const topics = ['ALL', ...Array.from(new Set(questions.map((q) => q.topic)))];
  const visible = topicFilter === 'ALL' ? questions : questions.filter((q) => q.topic === topicFilter);
  const answeredCount = Object.keys(answers).length;
  const correctCount = questions.filter((q) => answers[q.id] === q.correctIndex).length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#d5dbdb] bg-white p-4">
        <div>
          <h1 className="text-lg font-bold text-[#232f3e] flex items-center gap-2">
            <HelpCircle className="h-5 w-5 text-[#ff9900]" />
            IAM, Accounts &amp; Organizations Section Quiz ({questions.length} SAA-C03 Scenarios)
          </h1>
          <p className="text-xs text-slate-600">
            Score: <strong>{correctCount}</strong> / {answeredCount} answered ({questions.length} total)
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={topicFilter}
            onChange={(e) => setTopicFilter(e.target.value)}
            className="rounded border border-slate-300 px-2.5 py-1.5 text-xs"
          >
            {topics.map((t) => (
              <option key={t} value={t}>
                Topic: {t}
              </option>
            ))}
          </select>
          <button
            onClick={() => setAnswers({})}
            className="inline-flex items-center gap-1 rounded border border-slate-300 px-3 py-1.5 text-xs font-semibold hover:bg-slate-50 cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" /> Reset Answers
          </button>
        </div>
      </div>

      <div className="space-y-3">
        {visible.map((q, idx) => {
          const picked = answers[q.id];
          const isAnswered = picked !== undefined;
          const isCorrect = picked === q.correctIndex;
          return (
            <div key={q.id} className="rounded-lg border border-[#d5dbdb] bg-white p-4 text-xs space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="rounded bg-slate-100 px-2 py-0.5 text-[11px] font-bold text-slate-700">
                  {q.topic}
                </span>
                <span className="text-slate-400 font-mono">Q{idx + 1}</span>
              </div>
              <p className="text-sm font-semibold text-slate-900 leading-snug">{q.question}</p>
              <div className="space-y-1.5">
                {q.options.map((opt, optIdx) => {
                  const chosen = picked === optIdx;
                  const right = q.correctIndex === optIdx;
                  let style = 'border-slate-200 bg-white hover:bg-slate-50';
                  if (isAnswered) {
                    if (right) style = 'border-emerald-400 bg-emerald-50 text-emerald-950 font-semibold';
                    else if (chosen) style = 'border-red-400 bg-red-50 text-red-900';
                  }
                  return (
                    <button
                      key={optIdx}
                      onClick={() => setAnswers((prev) => ({ ...prev, [q.id]: optIdx }))}
                      className={`flex w-full items-center justify-between rounded border px-3 py-2 text-left transition cursor-pointer ${style}`}
                    >
                      <span>
                        <strong className="mr-2">{String.fromCharCode(65 + optIdx)}.</strong>
                        {opt}
                      </span>
                      {isAnswered && right && <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0" />}
                      {isAnswered && chosen && !right && <XCircle className="h-4 w-4 text-red-600 shrink-0" />}
                    </button>
                  );
                })}
              </div>
              {isAnswered && (
                <div
                  className={`rounded p-2.5 ${
                    isCorrect ? 'bg-emerald-50 text-emerald-950' : 'bg-amber-50 text-amber-950'
                  }`}
                >
                  <strong>{isCorrect ? 'Correct!' : 'Explanation:'}</strong> {q.explanation}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
