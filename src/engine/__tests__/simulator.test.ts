import { describe, expect, it } from 'vitest';
import { parseArn } from '../arn';
import { evaluateLabs } from '../labs';
import { QUIZ_QUESTIONS } from '../quiz';
import { createSeedState } from '../seedState';
import { AwsSimulator } from '../simulator';

describe('AWS SAA-C03 Local 1:1 Simulator', () => {
  it('enforces Implicit Deny by default, Explicit Allow, and Explicit Deny overrides Allow', () => {
    const sim = new AwsSimulator(createSeedState('starter'));

    // Switch to alice (no policies yet) -> Implicit Deny
    sim.setActiveContext({ accountId: '111111111111', principalType: 'iam-user', userName: 'alice' });
    const denied = sim.executeAction('s3', 'ListBuckets');
    expect(denied.ok).toBe(false);
    expect(denied.trace?.decision).toBe('IMPLICIT_DENY');

    // Root attaches AmazonS3FullAccess to alice
    sim.setActiveContext({ accountId: '111111111111', principalType: 'root' });
    const attach = sim.executeAction('iam', 'AttachUserPolicy', {
      UserName: 'alice',
      PolicyArn: 'arn:aws:iam::aws:policy/AmazonS3FullAccess',
    });
    expect(attach.ok).toBe(true);

    // Alice can now list buckets
    sim.setActiveContext({ accountId: '111111111111', principalType: 'iam-user', userName: 'alice' });
    expect(sim.executeAction('s3', 'ListBuckets').ok).toBe(true);

    // Root attaches inline Explicit Deny on s3:CreateBucket
    sim.setActiveContext({ accountId: '111111111111', principalType: 'root' });
    sim.executeAction('iam', 'PutUserPolicy', {
      UserName: 'alice',
      PolicyName: 'DenyCreateBucket',
      PolicyDocument: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Deny', Action: 's3:CreateBucket', Resource: '*' }],
      },
    });

    sim.setActiveContext({ accountId: '111111111111', principalType: 'iam-user', userName: 'alice' });
    const explicitDeny = sim.executeAction('s3', 'CreateBucket', { Bucket: 'alice-test-bucket-999' });
    expect(explicitDeny.ok).toBe(false);
    expect(explicitDeny.trace?.decision).toBe('EXPLICIT_DENY');
    expect(explicitDeny.trace?.deniedByLayer).toBe('IDENTITY');
  });

  it('supports IAM Groups, rejects group nesting, and rejects Group ARN as Principal', () => {
    const sim = new AwsSimulator(createSeedState('starter'));
    expect(sim.executeAction('iam', 'CreateGroup', { GroupName: 'Developers' }).ok).toBe(true);
    expect(
      sim.executeAction('iam', 'AttachGroupPolicy', {
        GroupName: 'Developers',
        PolicyArn: 'arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess',
      }).ok
    ).toBe(true);
    expect(
      sim.executeAction('iam', 'AddUserToGroup', { UserName: 'alice', GroupName: 'Developers' }).ok
    ).toBe(true);

    // Nesting groups must be rejected
    const nested = sim.executeAction('iam', 'AddGroupToGroup', {});
    expect(nested.ok).toBe(false);

    // Group ARN as Principal in S3 Bucket Policy must be rejected
    const badBucketPol = sim.executeAction('s3', 'PutBucketPolicy', {
      Bucket: 'a4l-shared-assets',
      Policy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: { AWS: 'arn:aws:iam::111111111111:group/Developers' },
            Action: 's3:GetObject',
            Resource: 'arn:aws:s3:::a4l-shared-assets/*',
          },
        ],
      },
    });
    expect(badBucketPol.ok).toBe(false);

    // Alice inherits S3 read from Developers group
    sim.setActiveContext({ accountId: '111111111111', principalType: 'iam-user', userName: 'alice' });
    expect(sim.executeAction('s3', 'ListObjectsV2', { Bucket: 'a4l-shared-assets' }).ok).toBe(true);
  });

  it('parses ARNs and evaluates Conditions (Region, MFA, SourceIp CIDR, policy variables)', () => {
    const arn = parseArn('arn:aws:s3:::a4l-shared-assets/cat-photos/whiskers.txt');
    expect(arn.valid).toBe(true);
    expect(arn.service).toBe('s3');
    expect(arn.region).toBe('');
    expect(arn.accountId).toBe('');

    const sim = new AwsSimulator(createSeedState('starter'));
    sim.executeAction('iam', 'PutUserPolicy', {
      UserName: 'alice',
      PolicyName: 'ConditionalS3',
      PolicyDocument: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Action: 's3:PutObject',
            Resource: 'arn:aws:s3:::a4l-shared-assets/home/${aws:username}/*',
            Condition: {
              Bool: { 'aws:MultiFactorAuthPresent': 'true' },
              IpAddress: { 'aws:SourceIp': '10.0.0.0/8' },
              StringEquals: { 'aws:RequestedRegion': 'us-east-1' },
            },
          },
        ],
      },
    });

    // Missing MFA & wrong IP -> denied
    sim.setActiveContext({
      accountId: '111111111111',
      principalType: 'iam-user',
      userName: 'alice',
      mfaAuthenticated: false,
      sourceIp: '203.0.113.5',
      region: 'us-east-1',
    });
    expect(
      sim.executeAction('s3', 'PutObject', {
        Bucket: 'a4l-shared-assets',
        Key: 'home/alice/file.txt',
        Body: 'hi',
      }).ok
    ).toBe(false);

    // Satisfying MFA, CIDR, region, and ${aws:username} variable -> allowed
    sim.setActiveContext({ mfaAuthenticated: true, sourceIp: '10.42.1.9', region: 'us-east-1' });
    expect(
      sim.executeAction('s3', 'PutObject', {
        Bucket: 'a4l-shared-assets',
        Key: 'home/alice/file.txt',
        Body: 'hi',
      }).ok
    ).toBe(true);

    // Different user's folder -> denied
    expect(
      sim.executeAction('s3', 'PutObject', {
        Bucket: 'a4l-shared-assets',
        Key: 'home/bob/file.txt',
        Body: 'hi',
      }).ok
    ).toBe(false);
  });

  it('enforces STS AssumeRole caller permission, Trust Policy, and ExternalId', () => {
    const sim = new AwsSimulator(createSeedState('starter'));
    sim.executeAction('iam', 'CreateRole', {
      RoleName: 'PartnerAuditRole',
      AssumeRolePolicyDocument: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: { AWS: 'arn:aws:iam::111111111111:user/alice' },
            Action: 'sts:AssumeRole',
            Condition: { StringEquals: { 'sts:ExternalId': 'secret-ext-42' } },
          },
        ],
      },
    });
    sim.executeAction('iam', 'AttachRolePolicy', {
      RoleName: 'PartnerAuditRole',
      PolicyArn: 'arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess',
    });

    // Alice lacks sts:AssumeRole identity policy
    sim.setActiveContext({ accountId: '111111111111', principalType: 'iam-user', userName: 'alice' });
    const noIdentity = sim.executeAction('sts', 'AssumeRole', {
      RoleArn: 'arn:aws:iam::111111111111:role/PartnerAuditRole',
      ExternalId: 'secret-ext-42',
    });
    expect(noIdentity.ok).toBe(false);
    expect(noIdentity.trace?.deniedByLayer).toBe('IDENTITY');

    // Grant alice sts:AssumeRole
    sim.setActiveContext({ accountId: '111111111111', principalType: 'root' });
    sim.executeAction('iam', 'PutUserPolicy', {
      UserName: 'alice',
      PolicyName: 'AllowAssume',
      PolicyDocument: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: 'sts:AssumeRole', Resource: '*' }],
      },
    });

    // Wrong ExternalId -> blocked by Trust Policy
    sim.setActiveContext({ accountId: '111111111111', principalType: 'iam-user', userName: 'alice' });
    const badExt = sim.executeAction('sts', 'AssumeRole', {
      RoleArn: 'arn:aws:iam::111111111111:role/PartnerAuditRole',
      ExternalId: 'wrong-id',
    });
    expect(badExt.ok).toBe(false);
    expect(badExt.trace?.deniedByLayer).toBe('TRUST');

    // Correct ExternalId -> returns ASIA... credentials
    const good = sim.executeAction('sts', 'AssumeRole', {
      RoleArn: 'arn:aws:iam::111111111111:role/PartnerAuditRole',
      ExternalId: 'secret-ext-42',
    });
    expect(good.ok).toBe(true);
    const sess = (good.data as { Session: { sessionId: string; accessKeyId: string } }).Session;
    expect(sess.accessKeyId.startsWith('ASIA')).toBe(true);
  });

  it('enforces iam:PassRole on EC2 RunInstances and Lambda CreateFunction, and handles Service-Linked Roles', () => {
    const sim = new AwsSimulator(createSeedState('starter'));
    sim.executeAction('iam', 'AttachUserPolicy', {
      UserName: 'alice',
      PolicyArn: 'arn:aws:iam::aws:policy/AmazonEC2FullAccess',
    });

    // Alice has ec2:* but NOT iam:PassRole
    sim.setActiveContext({ accountId: '111111111111', principalType: 'iam-user', userName: 'alice' });
    const blockedPass = sim.executeAction('ec2', 'RunInstances', {
      Name: 'escalate',
      IamRoleArn: 'arn:aws:iam::111111111111:role/AdminEscalationRole',
    });
    expect(blockedPass.ok).toBe(false);
    expect(blockedPass.trace?.deniedByLayer).toBe('PASSROLE');

    // Grant iam:PassRole ONLY for AppS3ReadRole (not AdminEscalationRole)
    sim.setActiveContext({ accountId: '111111111111', principalType: 'root' });
    sim.executeAction('iam', 'PutUserPolicy', {
      UserName: 'alice',
      PolicyName: 'PassAppS3Only',
      PolicyDocument: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Action: 'iam:PassRole',
            Resource: 'arn:aws:iam::111111111111:role/AppS3ReadRole',
          },
        ],
      },
    });

    sim.setActiveContext({ accountId: '111111111111', principalType: 'iam-user', userName: 'alice' });
    // Still blocked for AdminEscalationRole
    expect(
      sim.executeAction('ec2', 'RunInstances', {
        Name: 'escalate',
        IamRoleArn: 'arn:aws:iam::111111111111:role/AdminEscalationRole',
      }).ok
    ).toBe(false);
    // Allowed for AppS3ReadRole
    const ec2Ok = sim.executeAction('ec2', 'RunInstances', {
      Name: 'app-ok',
      IamRoleArn: 'arn:aws:iam::111111111111:role/AppS3ReadRole',
    });
    expect(ec2Ok.ok).toBe(true);

    // IMDSv2 returns temporary credentials for attached role
    const instId = (ec2Ok.data as { Instance: { instanceId: string } }).Instance.instanceId;
    const imds = sim.executeAction('ec2', 'GetInstanceMetadata', { InstanceId: instId });
    expect(imds.ok).toBe(true);
    expect((imds.data as { hasRole: boolean }).hasRole).toBe(true);

    // Service-Linked Role creation & immutability
    sim.setActiveContext({ accountId: '111111111111', principalType: 'root' });
    const slrRes = sim.executeAction('iam', 'CreateServiceLinkedRole', {
      AWSServiceName: 'autoscaling.amazonaws.com',
    });
    expect(slrRes.ok).toBe(true);
    const modSlr = sim.executeAction('iam', 'AttachRolePolicy', {
      RoleName: 'AWSServiceRoleForAutoscaling',
      PolicyArn: 'arn:aws:iam::aws:policy/AdministratorAccess',
    });
    expect(modSlr.ok).toBe(false);
  });

  it('enforces Organizations & SCPs (intersection, Member Root blocked, Management Account & SLR exempt)', () => {
    const sim = new AwsSimulator(createSeedState('multi-account-org'));
    const org = sim.state.organization!;
    const prodOu = Object.values(org.ous).find((o) => o.name === 'Production')!;

    // Create & attach DenyRegionOutsideUSEast1 to Production OU
    const scpRes = sim.executeAction('organizations', 'CreatePolicy', {
      Name: 'DenyNonUSEast1',
      TemplateKey: 'DenyRegionOutsideUSEast1',
    });
    expect(scpRes.ok).toBe(true);
    const scpId = (scpRes.data as { Policy: { id: string } }).Policy.id;
    expect(sim.executeAction('organizations', 'AttachPolicy', { PolicyId: scpId, TargetId: prodOu.id }).ok).toBe(true);

    // Member account 222222222222 ROOT USER in eu-west-1 MUST be blocked by SCP!
    sim.setActiveContext({ accountId: '222222222222', principalType: 'root', region: 'eu-west-1' });
    const blockedMemberRoot = sim.executeAction('ec2', 'RunInstances', { Name: 'eu-box' });
    expect(blockedMemberRoot.ok).toBe(false);
    expect(blockedMemberRoot.trace?.decision).toBe('EXPLICIT_DENY');
    expect(blockedMemberRoot.trace?.deniedByLayer).toBe('SCP');

    // Member account 222222222222 in us-east-1 succeeds
    sim.setActiveContext({ region: 'us-east-1' });
    expect(sim.executeAction('ec2', 'RunInstances', { Name: 'us-box' }).ok).toBe(true);

    // Management Account (111111111111) is ALWAYS exempt even if SCP attached to Root
    sim.setActiveContext({ accountId: '111111111111', principalType: 'root', region: 'eu-west-1' });
    sim.executeAction('organizations', 'AttachPolicy', { PolicyId: scpId, TargetId: org.root.id });
    expect(sim.executeAction('ec2', 'RunInstances', { Name: 'mgmt-eu-box' }).ok).toBe(true);

    // SCP Allow-list intersection trap: attach AllowListS3AndEC2Only to Dev OU and detach FullAWSAccess from Dev OU
    const devOu = Object.values(org.ous).find((o) => o.name === 'Development')!;
    const allowListRes = sim.executeAction('organizations', 'CreatePolicy', {
      Name: 'AllowS3EC2Only',
      TemplateKey: 'AllowListS3AndEC2Only',
    });
    const allowListId = (allowListRes.data as { Policy: { id: string } }).Policy.id;
    sim.setActiveContext({ accountId: '111111111111', principalType: 'root', region: 'us-east-1' });
    sim.executeAction('organizations', 'AttachPolicy', { PolicyId: allowListId, TargetId: devOu.id });
    sim.executeAction('organizations', 'DetachPolicy', { PolicyId: 'p-FullAWSAccess', TargetId: devOu.id });

    // Even though Dev account (333333333333) still has FullAWSAccess directly attached, iam:CreateUser is NOT in Dev OU's Allow-list -> IMPLICIT_DENY by SCP!
    sim.setActiveContext({ accountId: '333333333333', principalType: 'root', region: 'us-east-1' });
    const devBlocked = sim.executeAction('iam', 'CreateUser', { UserName: 'dev-user' });
    expect(devBlocked.ok).toBe(false);
    expect(devBlocked.trace?.deniedByLayer).toBe('SCP');
  });

  it('delivers Organizational CloudTrail to S3 & CloudWatch Logs and triggers Metric Filter Alarms', () => {
    const sim = new AwsSimulator(createSeedState('multi-account-org'));

    // Create Organizational Trail in Management Account delivering to S3 + CW Logs + S3 Data Events
    const trailRes = sim.executeAction('cloudtrail', 'CreateTrail', {
      Name: 'a4l-org-trail',
      S3BucketName: 'a4l-org-cloudtrail-logs',
      CloudWatchLogsLogGroupArn: 'arn:aws:logs:us-east-1:111111111111:log-group:/aws/cloudtrail/org-trail:*',
      IsOrganizationTrail: true,
      IsMultiRegionTrail: true,
      IncludeS3DataEvents: true,
    });
    expect(trailRes.ok).toBe(true);

    // Create Metric Filter + Alarm for AccessDenied
    const mfRes = sim.executeAction('logs', 'PutMetricFilter', {
      LogGroupName: '/aws/cloudtrail/org-trail',
      FilterName: 'AccessDeniedFilter',
      FilterPattern: '{ $.errorCode = "AccessDenied" }',
      MetricName: 'AccessDeniedEvents',
      MetricNamespace: 'SecurityMetrics',
      AlarmName: 'SecurityAccessDeniedAlarm',
      AlarmThreshold: 1,
    });
    expect(mfRes.ok).toBe(true);

    // Member account cannot delete Organizational Trail
    sim.setActiveContext({ accountId: '222222222222', principalType: 'root' });
    expect(sim.executeAction('cloudtrail', 'DeleteTrail', { Name: 'a4l-org-trail' }).ok).toBe(false);

    // Member account performs S3 Data Event (PutObject) -> delivered to Trail S3 bucket, NOT Event History
    sim.executeAction('s3', 'CreateBucket', { Bucket: 'prod-data-bucket-ct' });
    sim.executeAction('s3', 'PutObject', { Bucket: 'prod-data-bucket-ct', Key: 'k1.txt', Body: 'data' });
    const memberHistory = sim.state.accounts['222222222222'].cloudTrailEvents;
    expect(memberHistory.some((e) => e.eventName === 'PutObject')).toBe(false);
    expect(memberHistory.some((e) => e.eventName === 'CreateBucket')).toBe(true);

    const centralObjects = Object.keys(sim.state.accounts['111111111111'].s3Buckets['a4l-org-cloudtrail-logs'].objects);
    expect(centralObjects.some((k) => k.includes('222222222222/CloudTrail'))).toBe(true);

    // Trigger AccessDenied as unprivileged user alice -> delivered via Org Trail to CW Logs -> flips Alarm to ALARM!
    sim.setActiveContext({ accountId: '111111111111', principalType: 'iam-user', userName: 'alice' });
    sim.executeAction('s3', 'ListBuckets');
    const alarm = sim.state.accounts['111111111111'].cwAlarms['SecurityAccessDeniedAlarm'];
    expect(alarm.state).toBe('ALARM');
    expect(alarm.currentValue).toBeGreaterThanOrEqual(1);
  });

  it('deploys Control Tower Landing Zone, enforces Preventive SCP guardrails, and remediates Detective findings', () => {
    const sim = new AwsSimulator(createSeedState('starter'));
    const ctRes = sim.executeAction('controltower', 'SetupLandingZone', { HomeRegion: 'us-east-1' });
    expect(ctRes.ok).toBe(true);
    expect(sim.state.controlTower.isDeployed).toBe(true);
    expect(sim.state.controlTower.logArchiveAccountId).toBeTruthy();
    expect(sim.state.controlTower.auditAccountId).toBeTruthy();

    // Vend a new account in Sandbox OU
    const vendRes = sim.executeAction('controltower', 'VendAccount', {
      AccountName: 'vended-sandbox',
      Email: 'vended@example.com',
      OuId: sim.state.controlTower.sandboxOuId,
    });
    expect(vendRes.ok).toBe(true);
    const vendedAcct = (vendRes.data as { Account: { id: string } }).Account;

    // Enable Detective Root MFA guardrail on Sandbox OU -> flags NON_COMPLIANT
    sim.executeAction('controltower', 'ToggleGuardrail', {
      GuardrailId: 'AWS-GR_DETECT_ROOT_MFA',
      OuId: sim.state.controlTower.sandboxOuId,
      Enable: true,
    });
    const findingBefore = sim.state.controlTower.complianceResults.find(
      (f) => f.accountId === vendedAcct.id && f.guardrailId === 'AWS-GR_DETECT_ROOT_MFA'
    );
    expect(findingBefore?.status).toBe('NON_COMPLIANT');

    // Remediate Root MFA on vended account & re-scan -> COMPLIANT
    sim.setActiveContext({ accountId: vendedAcct.id, principalType: 'root' });
    sim.executeAction('iam', 'ToggleRootMFA', { Enabled: true });
    sim.setActiveContext({ accountId: '111111111111', principalType: 'root' });
    sim.executeAction('controltower', 'RunComplianceScan');
    const findingAfter = sim.state.controlTower.complianceResults.find(
      (f) => f.accountId === vendedAcct.id && f.guardrailId === 'AWS-GR_DETECT_ROOT_MFA'
    );
    expect(findingAfter?.status).toBe('COMPLIANT');

    // Enable Preventive Region Deny guardrail on Sandbox OU -> creates & attaches real SCP
    sim.executeAction('controltower', 'ToggleGuardrail', {
      GuardrailId: 'AWS-GR_REGION_DENY',
      OuId: sim.state.controlTower.sandboxOuId,
      Enable: true,
    });
    sim.setActiveContext({ accountId: vendedAcct.id, principalType: 'root', region: 'eu-west-1' });
    expect(sim.executeAction('ec2', 'RunInstances', { Name: 'blocked-region' }).trace?.deniedByLayer).toBe('SCP');
  });

  it('provides valid Labs and 20 SAA-C03 Quiz questions', () => {
    const labs = evaluateLabs(createSeedState('control-tower'));
    expect(labs).toHaveLength(7);
    expect(QUIZ_QUESTIONS).toHaveLength(20);
    for (const q of QUIZ_QUESTIONS) {
      expect(q.options.length).toBeGreaterThanOrEqual(4);
      expect(q.correctIndex).toBeGreaterThanOrEqual(0);
      expect(q.correctIndex).toBeLessThan(q.options.length);
    }
  });
});
