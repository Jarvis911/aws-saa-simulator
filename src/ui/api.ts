import { AWS_MANAGED_POLICIES, SCP_TEMPLATES } from '../engine/awsManagedPolicies';
import { evaluateLabs, type LabStatus } from '../engine/labs';
import { QUIZ_QUESTIONS, type QuizQuestion } from '../engine/quiz';
import { createSeedState } from '../engine/seedState';
import { AwsSimulator } from '../engine/simulator';
import type {
  AwsState,
  EvaluationTrace,
  ManagedPolicy,
  PolicyDocument,
  PresetName,
  RequestContext,
} from '../engine/types';

export interface StateResponse {
  ok: boolean;
  state: AwsState;
  awsManagedPolicies: ManagedPolicy[];
  scpTemplates: Record<string, { name: string; description: string; document: PolicyDocument }>;
}

export interface ActionResponse<T = Record<string, unknown>> {
  ok: boolean;
  data?: T;
  errorCode?: string;
  error?: string;
  trace?: EvaluationTrace;
  state?: AwsState;
}

const STORAGE_KEY = 'aws-saa-sim-state-v1';
let backendAvailable: boolean | null = null;
let browserSim: AwsSimulator | null = null;

function getBrowserSimulator(): AwsSimulator {
  if (browserSim) return browserSim;
  let initial: AwsState | undefined;
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) initial = JSON.parse(raw) as AwsState;
  } catch {
    initial = undefined;
  }
  browserSim = new AwsSimulator(initial ?? createSeedState('starter'));
  saveBrowserState(browserSim.state);
  return browserSim;
}

function saveBrowserState(state: AwsState): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // ignore quota errors
  }
}

async function hasBackend(): Promise<boolean> {
  if (backendAvailable !== null) return backendAvailable;
  try {
    const res = await fetch('/api/health');
    if (!res.ok) {
      backendAvailable = false;
      return false;
    }
    const json = (await res.json()) as { ok?: boolean; service?: string };
    backendAvailable = Boolean(json.ok && json.service === 'aws-saa-simulator');
  } catch {
    backendAvailable = false;
  }
  return backendAvailable;
}

export async function fetchState(): Promise<StateResponse> {
  if (await hasBackend()) {
    const res = await fetch('/api/state');
    return res.json();
  }
  const sim = getBrowserSimulator();
  return {
    ok: true,
    state: structuredClone(sim.state),
    awsManagedPolicies: Object.values(AWS_MANAGED_POLICIES),
    scpTemplates: SCP_TEMPLATES,
  };
}

export async function updateSession(partial: Partial<RequestContext>): Promise<{ ok: boolean; state: AwsState }> {
  if (await hasBackend()) {
    const res = await fetch('/api/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(partial),
    });
    return res.json();
  }
  const sim = getBrowserSimulator();
  sim.setActiveContext(partial);
  saveBrowserState(sim.state);
  return { ok: true, state: structuredClone(sim.state) };
}

export async function resetPreset(preset: PresetName): Promise<{ ok: boolean; state: AwsState }> {
  if (await hasBackend()) {
    const res = await fetch('/api/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preset }),
    });
    return res.json();
  }
  const sim = getBrowserSimulator();
  sim.reset(preset);
  saveBrowserState(sim.state);
  return { ok: true, state: structuredClone(sim.state) };
}

export async function invokeAws<T = Record<string, unknown>>(
  service: string,
  operation: string,
  params: Record<string, unknown> = {}
): Promise<ActionResponse<T>> {
  if (await hasBackend()) {
    const res = await fetch(`/api/aws/${service}/${operation}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ params }),
    });
    return res.json();
  }
  const sim = getBrowserSimulator();
  const result = sim.executeAction(service, operation, params);
  saveBrowserState(sim.state);
  return {
    ...(result as ActionResponse<T>),
    state: structuredClone(sim.state),
  };
}

export async function fetchLabs(): Promise<{ ok: boolean; labs: LabStatus[] }> {
  if (await hasBackend()) {
    const res = await fetch('/api/labs');
    return res.json();
  }
  const sim = getBrowserSimulator();
  return { ok: true, labs: evaluateLabs(sim.state) };
}

export async function fetchQuiz(): Promise<{ ok: boolean; questions: QuizQuestion[] }> {
  if (await hasBackend()) {
    const res = await fetch('/api/quiz');
    return res.json();
  }
  return { ok: true, questions: QUIZ_QUESTIONS };
}
