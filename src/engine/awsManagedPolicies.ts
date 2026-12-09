import { ManagedPolicy, PolicyDocument } from './types';

function makeAwsPolicy(
  policyName: string,
  description: string,
  document: PolicyDocument
): ManagedPolicy {
  return {
    arn: `arn:aws:iam::aws:policy/${policyName}`,
    policyId: `ANPA${policyName.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 16)}`,
    policyName,
    isAwsManaged: true,
    path: '/',
    description,
    versions: [
      {
        versionId: 'v1',
        document,
        isDefault: true,
        createDate: '2024-01-01T00:00:00Z',
      },
    ],
  };
}

export const AWS_MANAGED_POLICIES: Record<string, ManagedPolicy> = {
  'arn:aws:iam::aws:policy/AdministratorAccess': makeAwsPolicy(
    'AdministratorAccess',
    'Provides full access to AWS services and resources.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/PowerUserAccess': makeAwsPolicy(
    'PowerUserAccess',
    'Provides full access to AWS services and resources, but does not allow management of Users and groups.',
    {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          NotAction: ['iam:*', 'organizations:*'],
          Resource: '*',
        },
        {
          Effect: 'Allow',
          Action: ['iam:CreateServiceLinkedRole', 'iam:DeleteServiceLinkedRole', 'iam:ListRoles', 'organizations:DescribeOrganization'],
          Resource: '*',
        },
      ],
    }
  ),
  'arn:aws:iam::aws:policy/ReadOnlyAccess': makeAwsPolicy(
    'ReadOnlyAccess',
    'Provides read-only access to AWS services and resources.',
    {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Action: [
            'iam:Get*',
            'iam:List*',
            'iam:Simulate*',
            's3:Get*',
            's3:List*',
            'ec2:Describe*',
            'lambda:Get*',
            'lambda:List*',
            'organizations:Describe*',
            'organizations:List*',
            'cloudtrail:Describe*',
            'cloudtrail:Get*',
            'cloudtrail:List*',
            'cloudtrail:LookupEvents',
            'logs:Describe*',
            'logs:FilterLogEvents',
            'logs:Get*',
            'cloudwatch:Describe*',
            'sts:GetCallerIdentity',
          ],
          Resource: '*',
        },
      ],
    }
  ),
  'arn:aws:iam::aws:policy/AmazonS3FullAccess': makeAwsPolicy(
    'AmazonS3FullAccess',
    'Provides full access to all buckets via the AWS Management Console and CLI.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: ['s3:*'], Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess': makeAwsPolicy(
    'AmazonS3ReadOnlyAccess',
    'Provides read only access to all buckets via the AWS Management Console.',
    {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Action: ['s3:Get*', 's3:List*', 's3:Describe*'],
          Resource: '*',
        },
      ],
    }
  ),
  'arn:aws:iam::aws:policy/AmazonEC2FullAccess': makeAwsPolicy(
    'AmazonEC2FullAccess',
    'Provides full access to Amazon EC2.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: 'ec2:*', Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/AmazonEC2ReadOnlyAccess': makeAwsPolicy(
    'AmazonEC2ReadOnlyAccess',
    'Provides read-only access to Amazon EC2.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: 'ec2:Describe*', Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/IAMFullAccess': makeAwsPolicy(
    'IAMFullAccess',
    'Provides full access to IAM.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: ['iam:*', 'sts:GetCallerIdentity'], Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/IAMReadOnlyAccess': makeAwsPolicy(
    'IAMReadOnlyAccess',
    'Provides read-only access to IAM.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: ['iam:Get*', 'iam:List*', 'iam:Simulate*'], Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/AWSLambda_FullAccess': makeAwsPolicy(
    'AWSLambda_FullAccess',
    'Grants full access to AWS Lambda.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: ['lambda:*', 'logs:Describe*', 'logs:FilterLogEvents'], Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/CloudWatchLogsFullAccess': makeAwsPolicy(
    'CloudWatchLogsFullAccess',
    'Provides full access to CloudWatch Logs.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: ['logs:*', 'cloudwatch:DescribeAlarms'], Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/AWSCloudTrail_FullAccess': makeAwsPolicy(
    'AWSCloudTrail_FullAccess',
    'Provides full access to AWS CloudTrail.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: 'cloudtrail:*', Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/AWSOrganizationsFullAccess': makeAwsPolicy(
    'AWSOrganizationsFullAccess',
    'Provides full access to AWS Organizations.',
    {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: 'organizations:*', Resource: '*' }],
    }
  ),
  'arn:aws:iam::aws:policy/aws-service-role/AWSServiceRoleForControlTower': makeAwsPolicy(
    'AWSServiceRoleForControlTower',
    'Service-linked role policy used by AWS Control Tower to manage governed accounts.',
    {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Action: ['organizations:Describe*', 'organizations:List*', 'cloudtrail:DescribeTrails', 's3:GetBucketPolicy'],
          Resource: '*',
        },
      ],
    }
  ),
};

export const FULL_AWS_ACCESS_SCP_ID = 'p-FullAWSAccess';

export const SCP_TEMPLATES: Record<
  string,
  { name: string; description: string; document: PolicyDocument }
> = {
  DenyRegionOutsideUSEast1: {
    name: 'DenyRegionsOutsideUSEast1',
    description: 'Denies all actions outside us-east-1 (except global IAM, STS, Organizations, S3 list).',
    document: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'DenyAllOutsideUSEast1',
          Effect: 'Deny',
          NotAction: ['iam:*', 'organizations:*', 'sts:*', 's3:ListAllMyBuckets'],
          Resource: '*',
          Condition: {
            StringNotEquals: {
              'aws:RequestedRegion': ['us-east-1'],
            },
          },
        },
      ],
    },
  },
  DenyLeaveOrganization: {
    name: 'DenyLeaveOrganization',
    description: 'Prevents member accounts (including their Root Users) from leaving the Organization.',
    document: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'DenyLeaveOrg',
          Effect: 'Deny',
          Action: ['organizations:LeaveOrganization'],
          Resource: '*',
        },
      ],
    },
  },
  DenyRootUserActions: {
    name: 'DenyRootUserActions',
    description: 'Blocks all API calls made by the Account Root User in member accounts.',
    document: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'DenyRootUser',
          Effect: 'Deny',
          Action: '*',
          Resource: '*',
          Condition: {
            StringLike: {
              'aws:PrincipalArn': ['arn:aws:iam::*:root'],
            },
          },
        },
      ],
    },
  },
  DenyS3DeleteBucket: {
    name: 'DenyS3DeleteBucket',
    description: 'Preventive guardrail: blocks deleting S3 buckets or CloudTrail trails.',
    document: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'DenyDeleteS3AndTrail',
          Effect: 'Deny',
          Action: ['s3:DeleteBucket', 'cloudtrail:DeleteTrail', 'cloudtrail:StopLogging'],
          Resource: '*',
        },
      ],
    },
  },
  AllowListS3AndEC2Only: {
    name: 'AllowListS3AndEC2Only',
    description: 'Allow-list SCP pattern: only permits S3, EC2, IAM read, and STS (must replace FullAWSAccess to restrict!).',
    document: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'AllowOnlyS3EC2',
          Effect: 'Allow',
          Action: ['s3:*', 'ec2:*', 'sts:*', 'iam:Get*', 'iam:List*'],
          Resource: '*',
        },
      ],
    },
  },
  RequireT2MicroEC2Only: {
    name: 'RequireT2MicroEC2Only',
    description: 'Blocks launching EC2 instances other than t2.micro or t3.micro.',
    document: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'DenyLargeEC2',
          Effect: 'Deny',
          Action: ['ec2:RunInstances'],
          Resource: '*',
          Condition: {
            StringNotEquals: {
              'ec2:InstanceType': ['t2.micro', 't3.micro'],
            },
          },
        },
      ],
    },
  },
};
