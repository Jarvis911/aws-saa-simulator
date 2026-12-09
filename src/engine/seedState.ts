import { DEFAULT_CONTROL_TOWER_GUARDRAILS, handleControlTowerOperation } from './services/controlTowerService';
import { createEmptyAccount, handleOrganizationsOperation } from './services/organizationsService';
import { AwsState, PresetName, RequestContext } from './types';

function makeStarterState(): AwsState {
  const mgmtId = '111111111111';
  const mgmt = createEmptyAccount(mgmtId, 'animals4life-general', 'aws+general@animals4life.org', 'root');

  // Seed one sample IAM user (alice) with NO permissions yet (ready for Lecture 3 Demo)
  mgmt.iam.users['alice'] = {
    arn: `arn:aws:iam::${mgmtId}:user/alice`,
    userId: 'AIDAALICE1234567890',
    userName: 'alice',
    path: '/',
    accountId: mgmtId,
    createdAt: '2026-01-01T00:00:00Z',
    hasConsoleAccess: true,
    mfaEnabled: false,
    accessKeys: [
      {
        accessKeyId: 'AKIAALICE00000000001',
        secretAccessKey: 'alice-local-secret-key-demo',
        status: 'Active',
        createdAt: '2026-01-01T00:00:00Z',
      },
    ],
    attachedPolicyArns: [],
    inlinePolicies: {},
    groupNames: [],
    tags: { Team: 'Learning' },
  };

  // Seed sample S3 bucket
  mgmt.s3Buckets['a4l-shared-assets'] = {
    name: 'a4l-shared-assets',
    accountId: mgmtId,
    region: 'us-east-1',
    createdAt: '2026-01-01T00:00:00Z',
    publicAccessBlocked: true,
    versioningEnabled: false,
    encryptionEnabled: true,
    objects: {
      'cat-photos/whiskers.txt': {
        key: 'cat-photos/whiskers.txt',
        content: 'Animals4Life sample S3 object content.',
        contentType: 'text/plain',
        lastModified: '2026-01-01T00:00:00Z',
        size: 38,
      },
    },
  };

  // Seed two roles for testing AssumeRole & iam:PassRole
  mgmt.iam.roles['AppS3ReadRole'] = {
    arn: `arn:aws:iam::${mgmtId}:role/AppS3ReadRole`,
    roleId: 'AROAAPPS3READ0001',
    roleName: 'AppS3ReadRole',
    path: '/',
    accountId: mgmtId,
    createdAt: '2026-01-01T00:00:00Z',
    description: 'Allows EC2/Lambda or account users to read S3 buckets.',
    assumeRolePolicyDocument: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: {
            Service: ['ec2.amazonaws.com', 'lambda.amazonaws.com'],
            AWS: `arn:aws:iam::${mgmtId}:root`,
          },
          Action: 'sts:AssumeRole',
        },
      ],
    },
    attachedPolicyArns: ['arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess'],
    inlinePolicies: {},
    maxSessionDuration: 3600,
    isServiceLinkedRole: false,
    tags: {},
  };

  mgmt.iam.roles['AdminEscalationRole'] = {
    arn: `arn:aws:iam::${mgmtId}:role/AdminEscalationRole`,
    roleId: 'AROAADMINESC00002',
    roleName: 'AdminEscalationRole',
    path: '/',
    accountId: mgmtId,
    createdAt: '2026-01-01T00:00:00Z',
    description: 'High-privilege Admin role to demonstrate why iam:PassRole prevents privilege escalation.',
    assumeRolePolicyDocument: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { Service: ['ec2.amazonaws.com', 'lambda.amazonaws.com'] },
          Action: 'sts:AssumeRole',
        },
      ],
    },
    attachedPolicyArns: ['arn:aws:iam::aws:policy/AdministratorAccess'],
    inlinePolicies: {},
    maxSessionDuration: 3600,
    isServiceLinkedRole: false,
    tags: {},
  };

  const rootCtx: RequestContext = {
    accountId: mgmtId,
    principalType: 'root',
    principalArn: `arn:aws:iam::${mgmtId}:root`,
    region: 'us-east-1',
    sourceIp: '198.51.100.10',
    mfaAuthenticated: false,
  };

  return {
    version: 1,
    preset: 'starter',
    accounts: { [mgmtId]: mgmt },
    organization: null,
    stsSessions: {},
    controlTower: {
      isDeployed: false,
      homeRegion: 'us-east-1',
      governedRegions: ['us-east-1'],
      landingZoneVersion: '3.3',
      guardrails: DEFAULT_CONTROL_TOWER_GUARDRAILS.map((g) => ({ ...g, enabledOuIds: [] })),
      complianceResults: [],
    },
    activeContext: rootCtx,
    traces: [],
  };
}

function makeMultiAccountOrgState(): AwsState {
  const state = makeStarterState();
  state.preset = 'multi-account-org';
  const mgmtId = '111111111111';
  const rootCtx = state.activeContext;

  handleOrganizationsOperation(state, 'CreateOrganization', { FeatureSet: 'ALL' }, rootCtx);
  handleOrganizationsOperation(state, 'EnablePolicyType', {}, rootCtx);

  const org = state.organization!;
  const prodRes = handleOrganizationsOperation(
    state,
    'CreateOrganizationalUnit',
    { Name: 'Production', ParentId: org.root.id },
    rootCtx
  );
  const devRes = handleOrganizationsOperation(
    state,
    'CreateOrganizationalUnit',
    { Name: 'Development', ParentId: org.root.id },
    rootCtx
  );
  const prodOuId = (prodRes.data as { OrganizationalUnit: { id: string } }).OrganizationalUnit.id;
  const devOuId = (devRes.data as { OrganizationalUnit: { id: string } }).OrganizationalUnit.id;

  // Deterministic member accounts for predictable testing
  const prodAcct = createEmptyAccount('222222222222', 'animals4life-prod', 'aws+prod@animals4life.org', prodOuId);
  const devAcct = createEmptyAccount('333333333333', 'animals4life-dev', 'aws+dev@animals4life.org', devOuId);

  for (const member of [prodAcct, devAcct]) {
    member.iam.roles['OrganizationAccountAccessRole'] = {
      arn: `arn:aws:iam::${member.id}:role/OrganizationAccountAccessRole`,
      roleId: `AROAORG${member.id.slice(0, 6)}`,
      roleName: 'OrganizationAccountAccessRole',
      path: '/',
      accountId: member.id,
      createdAt: new Date().toISOString(),
      description: 'Cross-account admin role trusting Management Account',
      assumeRolePolicyDocument: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: { AWS: `arn:aws:iam::${mgmtId}:root` },
            Action: 'sts:AssumeRole',
          },
        ],
      },
      attachedPolicyArns: ['arn:aws:iam::aws:policy/AdministratorAccess'],
      inlinePolicies: {},
      maxSessionDuration: 3600,
      isServiceLinkedRole: false,
      tags: {},
    };
    state.accounts[member.id] = member;
    org.scpAttachments[member.id] = ['p-FullAWSAccess'];
  }

  // Add sample group & user in management account
  const mgmt = state.accounts[mgmtId];
  mgmt.iam.groups['Developers'] = {
    arn: `arn:aws:iam::${mgmtId}:group/Developers`,
    groupId: 'AGPADEV00001',
    groupName: 'Developers',
    path: '/',
    accountId: mgmtId,
    createdAt: new Date().toISOString(),
    attachedPolicyArns: ['arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess'],
    inlinePolicies: {},
  };
  mgmt.iam.users['sally'] = {
    arn: `arn:aws:iam::${mgmtId}:user/sally`,
    userId: 'AIDASALLY0001',
    userName: 'sally',
    path: '/',
    accountId: mgmtId,
    createdAt: new Date().toISOString(),
    hasConsoleAccess: true,
    mfaEnabled: true,
    accessKeys: [],
    attachedPolicyArns: [],
    inlinePolicies: {},
    groupNames: ['Developers'],
    tags: { Role: 'Developer' },
  };

  // Sample central CloudTrail S3 bucket + CW Log Group
  mgmt.s3Buckets['a4l-org-cloudtrail-logs'] = {
    name: 'a4l-org-cloudtrail-logs',
    accountId: mgmtId,
    region: 'us-east-1',
    createdAt: new Date().toISOString(),
    publicAccessBlocked: true,
    versioningEnabled: true,
    encryptionEnabled: true,
    objects: {},
  };
  mgmt.cwLogGroups['/aws/cloudtrail/org-trail'] = {
    name: '/aws/cloudtrail/org-trail',
    arn: `arn:aws:logs:us-east-1:${mgmtId}:log-group:/aws/cloudtrail/org-trail:*`,
    accountId: mgmtId,
    region: 'us-east-1',
    retentionInDays: 30,
    createdAt: new Date().toISOString(),
    streams: {},
    metricFilters: [],
  };

  return state;
}

function makeControlTowerState(): AwsState {
  const state = makeStarterState();
  state.preset = 'control-tower';
  handleControlTowerOperation(state, 'SetupLandingZone', { HomeRegion: 'us-east-1' }, state.activeContext);
  return state;
}

export function createSeedState(preset: PresetName = 'starter'): AwsState {
  if (preset === 'multi-account-org') return makeMultiAccountOrgState();
  if (preset === 'control-tower') return makeControlTowerState();
  return makeStarterState();
}
