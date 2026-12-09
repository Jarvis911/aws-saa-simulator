import { useEffect, useState } from 'react';
import type { AwsState, EvaluationTrace, ManagedPolicy, PolicyDocument } from '../engine/types';
import { fetchState } from './api';
import { AccessDeniedBanner } from './components/AccessDeniedBanner';
import { PolicyTraceDrawer } from './components/PolicyTraceDrawer';
import { PageId, TopNav } from './components/TopNav';
import { CloudTrailPage } from './pages/CloudTrailPage';
import { CloudWatchLogsPage } from './pages/CloudWatchLogsPage';
import { ControlTowerPage } from './pages/ControlTowerPage';
import { DashboardPage } from './pages/DashboardPage';
import { IamPage } from './pages/IamPage';
import { LabsPage } from './pages/LabsPage';
import { OrganizationsPage } from './pages/OrganizationsPage';
import { QuizPage } from './pages/QuizPage';
import { TestServicesPage } from './pages/TestServicesPage';

export function App() {
  const [state, setState] = useState<AwsState | null>(null);
  const [awsManagedPolicies, setAwsManagedPolicies] = useState<ManagedPolicy[]>([]);
  const [scpTemplates, setScpTemplates] = useState<
    Record<string, { name: string; description: string; document: PolicyDocument }>
  >({});
  const [page, setPage] = useState<PageId>('dashboard');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [selectedTrace, setSelectedTrace] = useState<EvaluationTrace | null>(null);
  const [bannerError, setBannerError] = useState<{
    message: string;
    code?: string;
    trace?: EvaluationTrace;
  } | null>(null);

  useEffect(() => {
    fetchState().then((res) => {
      if (res.ok) {
        setState(res.state);
        setAwsManagedPolicies(res.awsManagedPolicies);
        setScpTemplates(res.scpTemplates);
      }
    });
  }, []);

  function handleShowError(message: string, code?: string, trace?: EvaluationTrace) {
    setBannerError({ message, code, trace });
    if (trace) setSelectedTrace(trace);
  }

  function handleOpenTraceDrawer(trace?: EvaluationTrace) {
    if (trace) setSelectedTrace(trace);
    setDrawerOpen(true);
  }

  if (!state) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#f2f3f3] text-sm text-slate-600">
        Connecting to local AWS SAA-C03 Simulator...
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#f2f3f3] flex flex-col">
      <TopNav
        state={state}
        activePage={page}
        onNavigate={(p) => {
          setPage(p);
          setBannerError(null);
        }}
        onStateChange={(s) => setState(s)}
        onOpenTraceDrawer={handleOpenTraceDrawer}
        onShowError={handleShowError}
      />

      <main className="mx-auto w-full max-w-7xl flex-1 p-4 md:p-6">
        {bannerError && (
          <AccessDeniedBanner
            errorCode={bannerError.code}
            message={bannerError.message}
            trace={bannerError.trace}
            onInspectTrace={(t) => handleOpenTraceDrawer(t)}
            onDismiss={() => setBannerError(null)}
          />
        )}

        {page === 'dashboard' && (
          <DashboardPage state={state} onNavigate={setPage} onStateChange={setState} />
        )}
        {page === 'iam' && (
          <IamPage
            state={state}
            awsManagedPolicies={awsManagedPolicies}
            onStateChange={setState}
            onShowError={handleShowError}
            onOpenTrace={handleOpenTraceDrawer}
          />
        )}
        {page === 'organizations' && (
          <OrganizationsPage
            state={state}
            scpTemplates={scpTemplates}
            onStateChange={setState}
            onShowError={handleShowError}
          />
        )}
        {page === 'cloudtrail' && (
          <CloudTrailPage state={state} onStateChange={setState} onShowError={handleShowError} />
        )}
        {page === 'logs' && (
          <CloudWatchLogsPage state={state} onStateChange={setState} onShowError={handleShowError} />
        )}
        {page === 'controltower' && (
          <ControlTowerPage state={state} onStateChange={setState} onShowError={handleShowError} />
        )}
        {page === 'services' && (
          <TestServicesPage state={state} onStateChange={setState} onShowError={handleShowError} />
        )}
        {page === 'labs' && <LabsPage traceCount={state.traces.length} onNavigate={setPage} />}
        {page === 'quiz' && <QuizPage />}
      </main>

      <PolicyTraceDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        traces={state.traces}
        selectedTrace={selectedTrace}
        onSelectTrace={setSelectedTrace}
      />
    </div>
  );
}
export default App;
