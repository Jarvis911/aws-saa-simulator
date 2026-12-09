import cors from 'cors';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { AWS_MANAGED_POLICIES, SCP_TEMPLATES } from '../src/engine/awsManagedPolicies';
import { evaluateLabs } from '../src/engine/labs';
import { QUIZ_QUESTIONS } from '../src/engine/quiz';
import { createSeedState } from '../src/engine/seedState';
import { AwsSimulator } from '../src/engine/simulator';
import { AwsState, PresetName, RequestContext } from '../src/engine/types';

const PORT = Number(process.env.PORT || 3001);
const DATA_DIR = path.resolve(process.cwd(), 'data');
const STATE_FILE = path.join(DATA_DIR, 'state.json');

function loadOrCreateState(): AwsState {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = fs.readFileSync(STATE_FILE, 'utf-8');
      return JSON.parse(raw) as AwsState;
    }
  } catch (err) {
    console.warn('Could not load saved state, resetting to starter preset:', err);
  }
  return createSeedState('starter');
}

function saveState(state: AwsState): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf-8');
}

const simulator = new AwsSimulator(loadOrCreateState());
saveState(simulator.state);

const app = express();
app.use(cors());
app.use(express.json({ limit: '5mb' }));

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'aws-saa-simulator' });
});

app.get('/api/state', (_req, res) => {
  res.json({
    ok: true,
    state: simulator.state,
    awsManagedPolicies: Object.values(AWS_MANAGED_POLICIES),
    scpTemplates: SCP_TEMPLATES,
  });
});

app.post('/api/session', (req, res) => {
  const partial = req.body as Partial<RequestContext>;
  const updated = simulator.setActiveContext(partial);
  saveState(simulator.state);
  res.json({ ok: true, activeContext: updated, state: simulator.state });
});

app.post('/api/reset', (req, res) => {
  const preset = (req.body?.preset as PresetName) || 'starter';
  const next = simulator.reset(preset);
  saveState(next);
  res.json({ ok: true, state: next });
});

app.post('/api/aws/:service/:operation', (req, res) => {
  const { service, operation } = req.params;
  const params = (req.body?.params ?? req.body ?? {}) as Record<string, unknown>;
  const ctxOverride = req.body?.context as Partial<RequestContext> | undefined;

  const result = simulator.executeAction(service, operation, params, ctxOverride);
  saveState(simulator.state);
  res.json({
    ...result,
    state: simulator.state,
  });
});

app.get('/api/labs', (_req, res) => {
  res.json({ ok: true, labs: evaluateLabs(simulator.state) });
});

app.get('/api/quiz', (_req, res) => {
  res.json({ ok: true, questions: QUIZ_QUESTIONS });
});

// Serve built production UI if dist exists
const distDir = path.resolve(process.cwd(), 'dist');
if (fs.existsSync(distDir)) {
  app.use(express.static(distDir));
  app.get('/{*splat}', (_req, res) => {
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

app.listen(PORT, () => {
  console.log(`[aws-sim-server] Listening on http://localhost:${PORT}`);
});
