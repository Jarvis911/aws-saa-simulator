export type PolicyEffect = 'Allow' | 'Deny';

export type PrincipalSpec =
  | '*'
  | {
      AWS?: string | string[];
      Service?: string | string[];
      Federated?: string | string[];
    };

export type ConditionBlock = Record<string, Record<string, string | string[]>>;

export interface PolicyStatement {
  Sid?: string;
  Effect: PolicyEffect;
  Principal?: PrincipalSpec;
  NotPrincipal?: PrincipalSpec;
  Action?: string | string[];
  NotAction?: string | string[];
  Resource?: string | string[];
  NotResource?: string | string[];
  Condition?: ConditionBlock;
}

export interface PolicyDocument {
  Version: string;
  Statement: PolicyStatement[];
}

export interface PolicyVersion {
  versionId: string;
  document: PolicyDocument;
  isDefault: boolean;
  createDate: string;
}

export interface ManagedPolicy {
  arn: string;
  policyId: string;
  policyName: string;
  isAwsManaged: boolean;
  path: string;
  description: string;
  versions: PolicyVersion[];
}

export interface AccessKey {
  accessKeyId: string;
  secretAccessKey: string;
  status: 'Active' | 'Inactive';
  createdAt: string;
}

export interface IAMUser {
  arn: string;
  userId: string;
  userName: string;
  path: string;
  accountId: string;
  createdAt: string;
  hasConsoleAccess: boolean;
  mfaEnabled: boolean;
  accessKeys: AccessKey[];
  attachedPolicyArns: string[];
  inlinePolicies: Record<string, PolicyDocument>;
  groupNames: string[];
  permissionBoundaryArn?: string;
  tags: Record<string, string>;
}

export interface IAMGroup {
  arn: string;
  groupId: string;
  groupName: string;
  path: string;
  accountId: string;
  createdAt: string;
  attachedPolicyArns: string[];
  inlinePolicies: Record<string, PolicyDocument>;
}

export interface IAMRole {
  arn: string;
  roleId: string;
  roleName: string;
  path: string;
  accountId: string;
  createdAt: string;
  description: string;
  assumeRolePolicyDocument: PolicyDocument;
  attachedPolicyArns: string[];
  inlinePolicies: Record<string, PolicyDocument>;
  maxSessionDuration: number;
  isServiceLinkedRole: boolean;
  serviceLinkedService?: string;
  permissionBoundaryArn?: string;
  tags: Record<string, string>;
}

export interface STSSession {
  sessionId: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
  assumedRoleArn: string;
  roleArn: string;
  roleName: string;
  accountId: string;
  sessionName: string;
  sourcePrincipalArn: string;
  sourceAccountId: string;
  expiration: string;
  mfaAuthenticated: boolean;
  externalId?: string;
  federatedProvider?: string;
}

export interface S3ObjectItem {
  key: string;
  content: string;
  contentType: string;
  lastModified: string;
  size: number;
}

export interface S3Bucket {
  name: string;
  accountId: string;
  region: string;
  createdAt: string;
  policy?: PolicyDocument;
  publicAccessBlocked: boolean;
  versioningEnabled: boolean;
  encryptionEnabled: boolean;
  objects: Record<string, S3ObjectItem>;
}

export interface EC2Instance {
  instanceId: string;
  name: string;
  accountId: string;
  region: string;
  instanceType: string;
  state: 'running' | 'stopped' | 'terminated';
  iamRoleArn?: string;
  launchedBy: string;
  createdAt: string;
}

export interface LambdaFunction {
  functionName: string;
  arn: string;
  accountId: string;
  region: string;
  runtime: string;
  roleArn: string;
  handler: string;
  codeSummary: string;
  createdAt: string;
}

export interface CloudTrailUserIdentity {
  type: 'Root' | 'IAMUser' | 'AssumedRole' | 'AWSService';
  principalId: string;
  arn: string;
  accountId: string;
  userName?: string;
  accessKeyId?: string;
  sessionContext?: {
    sessionIssuer?: {
      type: 'Role';
      principalId: string;
      arn: string;
      accountId: string;
      userName: string;
    };
    attributes?: {
      mfaAuthenticated: string;
      creationDate: string;
    };
  };
}

export interface CloudTrailEvent {
  eventVersion: '1.08';
  eventId: string;
  eventTime: string;
  eventSource: string;
  eventName: string;
  awsRegion: string;
  sourceIPAddress: string;
  userAgent: string;
  userIdentity: CloudTrailUserIdentity;
  requestParameters: Record<string, unknown>;
  responseElements: Record<string, unknown> | null;
  errorCode?: string;
  errorMessage?: string;
  readOnly: boolean;
  eventCategory: 'Management' | 'Data';
  recipientAccountId: string;
  resources?: Array<{ ARN?: string; accountId?: string; type?: string }>;
}

export interface CloudTrailTrail {
  name: string;
  arn: string;
  homeRegion: string;
  ownerAccountId: string;
  isMultiRegionTrail: boolean;
  isOrganizationTrail: boolean;
  isLogging: boolean;
  s3BucketName: string;
  s3KeyPrefix: string;
  cloudWatchLogsLogGroupArn?: string;
  cloudWatchLogsRoleArn?: string;
  includeManagementEvents: boolean;
  includeS3DataEvents: boolean;
  insightsEnabled: boolean;
  createdAt: string;
}

export interface CWLogEvent {
  timestamp: number;
  ingestionTime: number;
  message: string;
}

export interface CWLogStream {
  logStreamName: string;
  creationTime: number;
  events: CWLogEvent[];
}

export interface CWMetricFilter {
  filterName: string;
  filterPattern: string;
  metricName: string;
  metricNamespace: string;
  metricValue: number;
  matchCount: number;
}

export interface CWLogGroup {
  name: string;
  arn: string;
  accountId: string;
  region: string;
  retentionInDays: number | null;
  createdAt: string;
  streams: Record<string, CWLogStream>;
  metricFilters: CWMetricFilter[];
}

export interface CWAlarm {
  alarmName: string;
  accountId: string;
  region: string;
  metricName: string;
  namespace: string;
  threshold: number;
  comparisonOperator: 'GreaterThanOrEqualToThreshold' | 'GreaterThanThreshold';
  state: 'OK' | 'ALARM' | 'INSUFFICIENT_DATA';
  stateReason: string;
  currentValue: number;
  updatedAt: string;
}

export interface AccountMonthlyUsage {
  s3StorageGb: number;
  ec2Hours: number;
  lambdaInvocations: number;
  cloudTrailEvents: number;
  estimatedCostUsd: number;
}

export interface AwsAccount {
  id: string;
  name: string;
  email: string;
  status: 'ACTIVE' | 'SUSPENDED';
  parentId: string;
  joinedMethod: 'CREATED' | 'INVITED';
  joinedTimestamp: string;
  rootMfaEnabled: boolean;
  iam: {
    users: Record<string, IAMUser>;
    groups: Record<string, IAMGroup>;
    roles: Record<string, IAMRole>;
    customerPolicies: Record<string, ManagedPolicy>;
  };
  s3Buckets: Record<string, S3Bucket>;
  ec2Instances: Record<string, EC2Instance>;
  lambdaFunctions: Record<string, LambdaFunction>;
  cloudTrailEvents: CloudTrailEvent[];
  cloudTrailTrails: Record<string, CloudTrailTrail>;
  cwLogGroups: Record<string, CWLogGroup>;
  cwAlarms: Record<string, CWAlarm>;
  monthlyUsage: AccountMonthlyUsage;
}

export interface OrganizationalUnit {
  id: string;
  name: string;
  parentId: string;
  arn: string;
}

export interface ServiceControlPolicy {
  id: string;
  arn: string;
  name: string;
  description: string;
  type: 'SERVICE_CONTROL_POLICY';
  awsManaged: boolean;
  document: PolicyDocument;
}

export interface OrgInvitation {
  handshakeId: string;
  targetAccountId: string;
  targetEmail: string;
  state: 'OPEN' | 'ACCEPTED' | 'DECLINED';
  createdAt: string;
}

export interface Organization {
  id: string;
  arn: string;
  managementAccountId: string;
  featureSet: 'ALL' | 'CONSOLIDATED_BILLING';
  root: {
    id: string;
    arn: string;
    name: string;
    scpEnabled: boolean;
  };
  ous: Record<string, OrganizationalUnit>;
  scps: Record<string, ServiceControlPolicy>;
  scpAttachments: Record<string, string[]>;
  pendingInvitations: OrgInvitation[];
}

export type GuardrailCategory = 'PREVENTIVE' | 'DETECTION' | 'PROACTIVE';
export type GuardrailGuidance = 'MANDATORY' | 'STRONGLY_RECOMMENDED' | 'ELECTIVE';

export interface ControlTowerGuardrail {
  id: string;
  name: string;
  description: string;
  category: GuardrailCategory;
  guidance: GuardrailGuidance;
  enabledOuIds: string[];
  scpTemplateKey?: string;
  scpId?: string;
  checkKey?: string;
}

export interface ComplianceFinding {
  guardrailId: string;
  guardrailName: string;
  accountId: string;
  accountName: string;
  ouId: string;
  status: 'COMPLIANT' | 'NON_COMPLIANT';
  detail: string;
  remediationHint?: string;
}

export interface ControlTowerState {
  isDeployed: boolean;
  deployedAt?: string;
  homeRegion: string;
  governedRegions: string[];
  securityOuId?: string;
  sandboxOuId?: string;
  logArchiveAccountId?: string;
  auditAccountId?: string;
  landingZoneVersion: string;
  guardrails: ControlTowerGuardrail[];
  complianceResults: ComplianceFinding[];
  lastScanAt?: string;
}

export type PrincipalType = 'root' | 'iam-user' | 'assumed-role' | 'service-linked-role';

export interface RequestContext {
  accountId: string;
  principalType: PrincipalType;
  principalArn: string;
  userName?: string;
  roleArn?: string;
  sessionId?: string;
  region: string;
  sourceIp: string;
  mfaAuthenticated: boolean;
  externalId?: string;
}

export interface MatchedStatementDetail {
  policyName: string;
  policySource: string;
  sid?: string;
  effect: PolicyEffect;
  reason: string;
}

export interface ScpNodeEvaluation {
  nodeId: string;
  nodeName: string;
  nodeType: 'ROOT' | 'OU' | 'ACCOUNT';
  attachedScps: Array<{ id: string; name: string }>;
  decision: 'ALLOW' | 'EXPLICIT_DENY' | 'IMPLICIT_DENY';
  matchedStatements: MatchedStatementDetail[];
  reason: string;
}

export interface ScpLayerTrace {
  applicable: boolean;
  decision: 'ALLOW' | 'EXPLICIT_DENY' | 'IMPLICIT_DENY' | 'NOT_APPLICABLE';
  reason: string;
  nodes: ScpNodeEvaluation[];
}

export interface PolicyLayerTrace {
  evaluated: boolean;
  decision: 'ALLOW' | 'EXPLICIT_DENY' | 'IMPLICIT_DENY' | 'NOT_APPLICABLE';
  reason: string;
  matchedAllow: MatchedStatementDetail[];
  matchedDeny: MatchedStatementDetail[];
}

export interface EvaluationTrace {
  id: string;
  timestamp: string;
  service: string;
  operation: string;
  action: string;
  resource: string;
  requestContext: RequestContext;
  targetAccountId: string;
  isCrossAccount: boolean;
  decision: 'ALLOW' | 'EXPLICIT_DENY' | 'IMPLICIT_DENY';
  deniedByLayer: 'NONE' | 'SCP' | 'BOUNDARY' | 'IDENTITY' | 'RESOURCE' | 'TRUST' | 'PASSROLE';
  scpTrace: ScpLayerTrace;
  targetScpTrace?: ScpLayerTrace;
  identityTrace: PolicyLayerTrace;
  boundaryTrace: PolicyLayerTrace;
  resourceTrace: PolicyLayerTrace;
  passRoleTrace?: EvaluationTrace;
  summary: string;
  examNote?: string;
}

export type PresetName = 'starter' | 'multi-account-org' | 'control-tower';

export interface AwsState {
  version: number;
  preset: PresetName;
  accounts: Record<string, AwsAccount>;
  organization: Organization | null;
  stsSessions: Record<string, STSSession>;
  controlTower: ControlTowerState;
  activeContext: RequestContext;
  traces: EvaluationTrace[];
}
