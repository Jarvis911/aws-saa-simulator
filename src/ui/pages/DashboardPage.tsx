import {
  Activity,
  Boxes,
  CheckSquare,
  FileText,
  HelpCircle,
  KeyRound,
  Network,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { AwsState, PresetName } from '../../engine/types';
import { resetPreset } from '../api';
import type { PageId } from '../components/TopNav';

interface Props {
  state: AwsState;
  onNavigate: (p: PageId) => void;
  onStateChange: (s: AwsState) => void;
}

export function DashboardPage({ state, onNavigate, onStateChange }: Props) {
  const acct = state.accounts[state.activeContext.accountId];
  const cards: Array<{ id: PageId; title: string; desc: string; icon: typeof KeyRound; badge: string }> = [
    {
      id: 'iam',
      title: 'IAM (Identity & Access Management)',
      desc: 'Users, ARNs, Groups, Managed & Inline Policies, Roles, Trust Policies, PassRole, Service-Linked Roles, Policy Simulator.',
      icon: KeyRound,
      badge: `${Object.keys(acct?.iam.users ?? {}).length} users • ${Object.keys(acct?.iam.roles ?? {}).length} roles`,
    },
    {
      id: 'organizations',
      title: 'AWS Organizations & SCPs',
      desc: 'Multi-account OU tree, Create/Move accounts, OrganizationAccountAccessRole, Service Control Policies & Intersection Path.',
      icon: Network,
      badge: state.organization ? `${Object.keys(state.accounts).length} accounts` : 'Not created',
    },
    {
      id: 'cloudtrail',
      title: 'AWS CloudTrail',
      desc: '90-day Management Event History, Trails, S3 Data Events, Organizational Trails delivering to S3 & CloudWatch Logs.',
      icon: Activity,
      badge: `${acct?.cloudTrailEvents.length ?? 0} events`,
    },
    {
      id: 'logs',
      title: 'Amazon CloudWatch Logs & Alarms',
      desc: 'Log Groups & Streams, Retention Policies, JSON Filter Pattern tester, Metric Filters & CloudWatch Alarms.',
      icon: FileText,
      badge: `${Object.keys(acct?.cwLogGroups ?? {}).length} log groups`,
    },
    {
      id: 'controltower',
      title: 'AWS Control Tower 101',
      desc: 'Landing Zone (Security OU: Log Archive & Audit, Sandbox OU), Account Factory, Preventive/Detective/Proactive Guardrails.',
      icon: ShieldCheck,
      badge: state.controlTower.isDeployed ? 'Deployed' : 'Not deployed',
    },
    {
      id: 'services',
      title: 'Test Targets: S3, EC2 & Lambda',
      desc: 'Live resources to test IAM/SCP/Bucket policies, cross-account S3 access, iam:PassRole, EC2 IMDSv2 & Lambda logs.',
      icon: Boxes,
      badge: `${Object.keys(acct?.s3Buckets ?? {}).length} buckets`,
    },
    {
      id: 'labs',
      title: '7 Guided Hands-On Demo Labs',
      desc: 'Step-by-step interactive labs matching every [DEMO] lecture with live automatic verification.',
      icon: CheckSquare,
      badge: 'Live Auto-Graded',
    },
    {
      id: 'quiz',
      title: 'IAM & Orgs SAA-C03 Quiz',
      desc: '20 exam-style scenario questions covering every topic in the section with detailed explanations.',
      icon: HelpCircle,
      badge: '20 Questions',
    },
  ];

  async function switchPreset(p: PresetName) {
    const res = await resetPreset(p);
    if (res.ok) onStateChange(res.state);
  }

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-[#d5dbdb] bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-xl font-bold text-[#232f3e]">
              AWS SAA-C03 Local 1:1 Simulator — IAM, Accounts, Organizations & Governance
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Replicates AWS policy evaluation, SCP hierarchies, STS AssumeRole, iam:PassRole, Service-Linked Roles,
              CloudTrail, CloudWatch Logs, and Control Tower locally on your machine.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {(['starter', 'multi-account-org', 'control-tower'] as PresetName[]).map((p) => (
              <button
                key={p}
                onClick={() => switchPreset(p)}
                className={`rounded border px-3 py-1.5 text-xs font-semibold cursor-pointer ${
                  state.preset === p
                    ? 'border-[#ff9900] bg-amber-50 text-[#232f3e]'
                    : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                Load {p}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <div className="font-semibold text-slate-500">ACTIVE ACCOUNT</div>
            <div className="mt-1 font-bold text-slate-900">
              {acct?.name} ({state.activeContext.accountId})
            </div>
          </div>
          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <div className="font-semibold text-slate-500">ACTIVE PRINCIPAL ARN</div>
            <div className="mt-1 font-mono font-bold text-[#0972d3] break-all">
              {state.activeContext.principalArn}
            </div>
          </div>
          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <div className="font-semibold text-slate-500">REGION & MFA</div>
            <div className="mt-1 font-bold text-slate-900">
              {state.activeContext.region} • MFA {state.activeContext.mfaAuthenticated ? 'Enabled' : 'Off'}
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <button
              key={c.id}
              onClick={() => onNavigate(c.id)}
              className="flex flex-col justify-between rounded-lg border border-[#d5dbdb] bg-white p-4 text-left shadow-sm transition hover:border-[#0972d3] hover:shadow cursor-pointer"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <div className="rounded-md bg-[#232f3e] p-2 text-[#ff9900]">
                    <Icon className="h-5 w-5" />
                  </div>
                  <span className="rounded bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700">
                    {c.badge}
                  </span>
                </div>
                <h2 className="mt-3 text-sm font-bold text-[#0972d3]">{c.title}</h2>
                <p className="mt-1 text-xs text-slate-600 leading-relaxed">{c.desc}</p>
              </div>
              <div className="mt-3 text-xs font-semibold text-[#232f3e]">Open Service &rarr;</div>
            </button>
          );
        })}
      </div>

      <div className="rounded-lg border border-[#d5dbdb] bg-[#232f3e] p-4 text-slate-200">
        <div className="flex items-center gap-2 text-sm font-bold text-[#ff9900]">
          <Terminal className="h-4 w-4" />
          Local CLI Quick Reference (shares live state with this Console!)
        </div>
        <pre className="mt-2 overflow-x-auto rounded bg-[#161e2d] p-3 font-mono text-xs text-emerald-300">
{`npm run cli -- sts get-caller-identity --trace
npm run cli -- s3 ls --user alice --trace
npm run cli -- iam attach-user-policy --user-name alice --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
npm run cli -- ec2 run-instances --name app1 --role-arn arn:aws:iam::111111111111:role/AdminEscalationRole --user alice --trace
npm run cli -- organizations list-accounts`}
        </pre>
      </div>
    </div>
  );
}
