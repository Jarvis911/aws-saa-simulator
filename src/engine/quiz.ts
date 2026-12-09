export interface QuizQuestion {
  id: string;
  topic: string;
  question: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export const QUIZ_QUESTIONS: QuizQuestion[] = [
  {
    id: 'q1',
    topic: 'IAM Policy Evaluation',
    question:
      'An IAM user belongs to the "Developers" group which has AmazonS3FullAccess attached. The user also has an inline policy directly attached that contains an Explicit Deny for s3:DeleteBucket. What happens when the user tries to delete an S3 bucket?',
    options: [
      'Allowed, because group permissions override inline user policies',
      'Allowed, because AmazonS3FullAccess includes s3:*',
      'Denied, because an Explicit Deny always overrides any Allow',
      'Denied only if the S3 bucket has Versioning enabled',
    ],
    correctIndex: 2,
    explanation:
      'In AWS IAM policy evaluation, an Explicit Deny in any applicable policy (user inline, group, SCP, boundary, or resource policy) ALWAYS wins over any Allow.',
  },
  {
    id: 'q2',
    topic: 'IAM Users & ARNs',
    question:
      'Which ARN format is valid for referencing an IAM User named "alice" in AWS account 123456789012?',
    options: [
      'arn:aws:iam:us-east-1:123456789012:user/alice',
      'arn:aws:iam::123456789012:user/alice',
      'arn:aws:iam::123456789012:alice',
      'arn:aws:s3::123456789012:user/alice',
    ],
    correctIndex: 1,
    explanation:
      'IAM is a global service, so the region segment in the ARN is left blank (`::`). The resource type `user/` precedes the username.',
  },
  {
    id: 'q3',
    topic: 'IAM Groups',
    question: 'Which statement about IAM Groups is FALSE?',
    options: [
      'A single IAM user can belong to multiple IAM groups',
      'Inline and managed policies can be attached to an IAM group',
      'An IAM group can be nested inside another IAM group to build a hierarchy',
      'IAM groups cannot be referenced as a Principal in an S3 Bucket Policy',
    ],
    correctIndex: 2,
    explanation:
      'AWS IAM does NOT support nesting groups inside other groups. Also, groups are not true IAM identities so they cannot be used in a Principal element.',
  },
  {
    id: 'q4',
    topic: 'IAM Groups & Principals',
    question:
      'You try to add `"Principal": { "AWS": "arn:aws:iam::111111111111:group/Developers" }` to an S3 Bucket Policy. What happens?',
    options: [
      'All members of the Developers group gain access to the bucket',
      'AWS rejects the policy because IAM Groups cannot be a Principal',
      'Only the first user added to the group gets access',
      'Access is granted only within us-east-1',
    ],
    correctIndex: 1,
    explanation:
      'IAM Groups are collections of users for attaching identity policies, NOT principals. Resource and Trust policies can only list accounts, users, roles, or federated/service principals.',
  },
  {
    id: 'q5',
    topic: 'IAM Roles - The Tech',
    question: 'Every IAM Role has two distinct policy components. What are they?',
    options: [
      'An ACL and a Bucket Policy',
      'A Trust Policy (who can assume it) and Permissions Policies (what it can do)',
      'An SCP and a Permission Boundary',
      'A Password Policy and an Access Key Policy',
    ],
    correctIndex: 1,
    explanation:
      'The Trust Policy (AssumeRolePolicyDocument) defines which principals can call sts:AssumeRole, while attached/inline Permissions Policies define what actions the assumed role session can perform.',
  },
  {
    id: 'q6',
    topic: 'When to use IAM Roles',
    question:
      'An application running on an Amazon EC2 instance needs to read objects from an S3 bucket. What is the AWS best practice?',
    options: [
      'Store an IAM User Access Key and Secret Key in /etc/environment on the EC2 instance',
      'Attach an IAM Role (Instance Profile) to the EC2 instance so it fetches temporary STS credentials via IMDS',
      'Make the S3 bucket public and restrict by IP',
      'Use the AWS Account Root User credentials on the instance',
    ],
    correctIndex: 1,
    explanation:
      'Attaching an IAM Role to the EC2 instance eliminates long-term static credentials; EC2 automatically rotates short-lived STS credentials via the Instance Metadata Service (169.254.169.254).',
  },
  {
    id: 'q7',
    topic: 'STS Temporary Credentials',
    question:
      'How can you immediately distinguish STS temporary credentials from a long-term IAM User Access Key ID?',
    options: [
      'STS Access Key IDs start with AKIA; IAM User keys start with ASIA',
      'STS Access Key IDs start with ASIA and require a SessionToken; IAM User keys start with AKIA',
      'STS credentials never expire',
      'STS credentials only work in Organizations Management Accounts',
    ],
    correctIndex: 1,
    explanation:
      'Long-term IAM User access keys begin with AKIA, whereas temporary STS credentials (AssumeRole, AssumeRoleWithWebIdentity, IMDS) begin with ASIA and include an X-Amz-Security-Token.',
  },
  {
    id: 'q8',
    topic: 'iam:PassRole',
    question:
      'A developer has `ec2:RunInstances` permission, and tries to launch an EC2 instance attached to `AdminRole`. The call fails with AccessDenied. Which permission is the developer missing?',
    options: [
      'sts:AssumeRole on AdminRole',
      'iam:CreateRole on AdminRole',
      'iam:PassRole on AdminRole',
      'ec2:AssociateIamInstanceProfile only',
    ],
    correctIndex: 2,
    explanation:
      'Passing a role to an AWS service (EC2, Lambda, ECS, etc.) requires `iam:PassRole` on that specific Role ARN to prevent a low-privilege user from launching an instance with an Admin role and escalating privileges.',
  },
  {
    id: 'q9',
    topic: 'Service-Linked Roles',
    question: 'Which statement is TRUE about AWS Service-Linked Roles (SLRs)?',
    options: [
      'You can freely edit their permissions policies in IAM',
      'They are predefined by an AWS service, live under /aws-service-role/, and are exempt from SCPs',
      'They are assumed directly by IAM human users via Switch Role',
      'They can be deleted while the AWS service is still actively using them',
    ],
    correctIndex: 1,
    explanation:
      'Service-Linked Roles have service-defined immutable permissions, reside under `/aws-service-role/<service>/`, and are explicitly exempt from AWS Organizations SCP restrictions.',
  },
  {
    id: 'q10',
    topic: 'Cross-Account Access',
    question:
      'In Account A, User Bob has `s3:GetObject` allowed on all resources. Bucket `shared-data` lives in Account B with NO Bucket Policy. What happens when Bob tries `s3:GetObject` on `shared-data`?',
    options: [
      'Allowed, because Bob has an Identity Allow',
      'Denied, because cross-account access requires BOTH an Identity Policy Allow in Account A AND a Resource Policy Allow in Account B',
      'Allowed if both accounts are in the same AWS Organization',
      'Allowed only via S3 Console',
    ],
    correctIndex: 1,
    explanation:
      'Same-account access uses Identity OR Resource policy. Cross-account access requires Identity AND Resource policy to both Allow.',
  },
  {
    id: 'q11',
    topic: 'AWS Organizations',
    question:
      'What is the difference between "Consolidated Billing" mode and "All Features" mode in AWS Organizations?',
    options: [
      'Consolidated Billing includes Service Control Policies (SCPs)',
      'All Features is required to use SCPs, Organizational Trails, and full centralized governance',
      'Consolidated Billing creates OrganizationAccountAccessRole automatically, All Features does not',
      'You can downgrade from All Features back to Consolidated Billing at any time',
    ],
    correctIndex: 1,
    explanation:
      'SCPs and Organizational CloudTrail trails require Organizations "All Features" mode. Consolidated Billing only provides unified billing and volume discounts.',
  },
  {
    id: 'q12',
    topic: 'AWS Organizations',
    question:
      'When you create a brand-new Member Account from AWS Organizations, what IAM role is automatically created inside the new account?',
    options: [
      'AWSServiceRoleForOrganizations',
      'OrganizationAccountAccessRole trusting the Management Account',
      'AdministratorAccessRole trusting all OUs',
      'RootSwitchRole trusting only IAM users named admin',
    ],
    correctIndex: 1,
    explanation:
      'AWS Organizations provisions `OrganizationAccountAccessRole` (with AdministratorAccess) in the created member account, trusting the Management Account so admins can switch into it.',
  },
  {
    id: 'q13',
    topic: 'Service Control Policies (SCPs)',
    question:
      'An SCP denying `s3:DeleteBucket` is attached to the Production OU. Which identity in a member account inside the Production OU CAN still delete an S3 bucket?',
    options: [
      'The Member Account Root User',
      'An IAM User with AdministratorAccess in that Member Account',
      'None of the identities in the Member Account — even the Member Account Root User is blocked by SCPs!',
      'Any Assumed Role created by the Member Account Root User',
    ],
    correctIndex: 2,
    explanation:
      'SCPs set the permission guardrail for ALL principals in a member account, INCLUDING the Member Account Root User. Only the Management Account (and Service-Linked Roles) are exempt from SCPs.',
  },
  {
    id: 'q14',
    topic: 'Service Control Policies (SCPs)',
    question:
      'You attach a custom SCP allowing `s3:*` to the `Dev` OU, and you detach `FullAWSAccess` from the `Dev` OU. The `Prod` Account inside `Dev` OU still has `FullAWSAccess` attached directly to it. Can a user in `Prod` Account launch an EC2 instance?',
    options: [
      'Yes, because FullAWSAccess is attached directly to the account',
      'No! Because SCPs form an intersection from Root -> OU -> Account; the Dev OU SCP did not allow ec2:*, so ec2:* is implicitly denied',
      'Yes, if the user has AdministratorAccess',
      'Yes, in us-east-1 only',
    ],
    correctIndex: 1,
    explanation:
      'SCP evaluation requires an explicit Allow at EVERY level in the hierarchy (Root AND every parent OU AND the Account). Missing an Allow at the Dev OU level causes an Implicit Deny.',
  },
  {
    id: 'q15',
    topic: 'Service Control Policies (SCPs)',
    question:
      'An Explicit Deny SCP is attached at the Organization Root. Does it restrict the Root User of the Management Account?',
    options: [
      'Yes, Root SCPs affect every account including the Management Account',
      'No — the Management Account is completely exempt from SCPs',
      'Only if MFA is not enabled on the Management Account Root User',
      'Only for IAM and Billing actions',
    ],
    correctIndex: 1,
    explanation:
      'SCPs NEVER restrict the Management Account (its Root user, IAM users, or roles). That is why best practice is to keep minimal workloads in the Management Account.',
  },
  {
    id: 'q16',
    topic: 'CloudTrail',
    question:
      'By default (with no custom Trail created), what does the CloudTrail Event History show?',
    options: [
      'Nothing — you must create a Trail first to see any events',
      'All Management AND S3 Data events for 365 days',
      'Management events in the current region for the last 90 days',
      'Only AccessDenied events across all accounts in the Organization',
    ],
    correctIndex: 2,
    explanation:
      'CloudTrail Event History is enabled by default for free and stores 90 days of Management events per region. S3/Lambda Data events and S3/CW Logs delivery require creating a Trail.',
  },
  {
    id: 'q17',
    topic: 'Organizational Trails',
    question:
      'You create an Organizational Trail in the Management Account. Can an Administrator in a Member Account stop logging or delete that Organizational Trail?',
    options: [
      'Yes, if they have AdministratorAccess in the Member Account',
      'No — Member Accounts see Organizational Trails as read-only and cannot modify or delete them',
      'Yes, unless MFA Delete is turned on',
      'Only the Member Account Root User can delete it',
    ],
    correctIndex: 1,
    explanation:
      'Organizational Trails are owned by the Management Account (or delegated administrator). Member accounts cannot disable, modify, or delete them.',
  },
  {
    id: 'q18',
    topic: 'CloudWatch Logs',
    question:
      'You want to receive an immediate email/alert whenever any unauthorized `AccessDenied` API call occurs across your Organization. Which architecture works?',
    options: [
      'Use CloudTrail Event History alone without a Trail',
      'Configure an Organizational Trail to deliver logs to CloudWatch Logs, create a Metric Filter for `{ $.errorCode = "AccessDenied" }`, and attach a CloudWatch Alarm',
      'Attach an S3 Bucket Policy to block CloudTrail',
      'Enable IAM Permission Boundaries on all groups',
    ],
    correctIndex: 1,
    explanation:
      'Streaming CloudTrail to CloudWatch Logs allows Metric Filters to parse JSON fields like `$.errorCode` and increment a custom CloudWatch Metric that triggers an Alarm.',
  },
  {
    id: 'q19',
    topic: 'AWS Control Tower',
    question:
      'What core accounts does AWS Control Tower automatically provision inside the "Security" OU when setting up a Landing Zone?',
    options: [
      'Sandbox and Production accounts',
      'Log Archive and Audit accounts',
      'Billing and Network accounts',
      'IAM and DNS accounts',
    ],
    correctIndex: 1,
    explanation:
      'A Control Tower Landing Zone creates a Security OU (Foundational OU) containing the Log Archive account (central immutable logs) and Audit account (security/compliance access), plus a Sandbox/Additional OU.',
  },
  {
    id: 'q20',
    topic: 'AWS Control Tower Guardrails',
    question:
      'How does AWS Control Tower implement Preventive vs Detective vs Proactive controls (guardrails)?',
    options: [
      'All three are implemented exclusively using IAM User policies',
      'Preventive = AWS Organizations SCPs; Detective = AWS Config rules; Proactive = AWS CloudFormation hooks',
      'Preventive = CloudWatch Alarms; Detective = SCPs; Proactive = CloudTrail',
      'Preventive = AWS Config; Detective = SCPs; Proactive = S3 Bucket Policies',
    ],
    correctIndex: 1,
    explanation:
      'Control Tower Preventive guardrails enforce hard blocks via SCPs, Detective guardrails monitor compliance continuously via AWS Config, and Proactive guardrails validate resources before provisioning via CloudFormation hooks.',
  },
];
