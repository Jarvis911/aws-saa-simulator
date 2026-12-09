import { evaluatePolicy } from '../policyEvaluator';
import { AwsState, PolicyDocument, RequestContext, S3Bucket } from '../types';
import { ServiceResult } from './iamService';

function findBucket(state: AwsState, bucketName: string): S3Bucket | undefined {
  for (const acct of Object.values(state.accounts)) {
    if (acct.s3Buckets[bucketName]) return acct.s3Buckets[bucketName];
  }
  return undefined;
}

function hasGroupPrincipal(doc: PolicyDocument): boolean {
  for (const stmt of doc.Statement) {
    if (!stmt.Principal || typeof stmt.Principal !== 'object') continue;
    const aws = stmt.Principal.AWS;
    const list = Array.isArray(aws) ? aws : aws ? [aws] : [];
    if (list.some((p) => /^arn:aws:iam::\d{12}:group\//.test(p))) return true;
  }
  return false;
}

export function handleS3Operation(
  state: AwsState,
  operation: string,
  params: Record<string, unknown>,
  ctx: RequestContext
): ServiceResult {
  const callerAcct = state.accounts[ctx.accountId];
  if (!callerAcct) {
    return { ok: false, errorCode: 'InvalidAccount', error: `Account ${ctx.accountId} not found.` };
  }

  switch (operation) {
    case 'ListBuckets': {
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:ListAllMyBuckets',
        resource: 'arn:aws:s3:::*',
        ctx,
        targetAccountId: ctx.accountId,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      return { ok: true, data: { Buckets: Object.values(callerAcct.s3Buckets) }, trace };
    }

    case 'CreateBucket': {
      const bucketName = String(params.Bucket || '').trim().toLowerCase();
      if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucketName)) {
        return {
          ok: false,
          errorCode: 'InvalidBucketName',
          error: 'Bucket name must be 3-63 lowercase letters, numbers, dots, or hyphens.',
        };
      }
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:CreateBucket',
        resource: `arn:aws:s3:::${bucketName}`,
        ctx,
        targetAccountId: ctx.accountId,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (findBucket(state, bucketName)) {
        return {
          ok: false,
          errorCode: 'BucketAlreadyExists',
          error: `Bucket name "${bucketName}" is already taken globally across AWS accounts.`,
          trace,
        };
      }
      const bucket: S3Bucket = {
        name: bucketName,
        accountId: ctx.accountId,
        region: ctx.region,
        createdAt: new Date().toISOString(),
        publicAccessBlocked: params.PublicAccessBlocked !== false,
        versioningEnabled: Boolean(params.VersioningEnabled),
        encryptionEnabled: params.EncryptionEnabled !== false,
        objects: {},
      };
      callerAcct.s3Buckets[bucketName] = bucket;
      return { ok: true, data: { Bucket: bucket }, trace };
    }

    case 'DeleteBucket': {
      const bucketName = String(params.Bucket || '');
      const bucket = findBucket(state, bucketName);
      const targetAcctId = bucket?.accountId ?? ctx.accountId;
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:DeleteBucket',
        resource: `arn:aws:s3:::${bucketName}`,
        ctx,
        targetAccountId: targetAcctId,
        resourcePolicy: bucket?.policy,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!bucket) return { ok: false, errorCode: 'NoSuchBucket', error: `Bucket ${bucketName} not found.`, trace };
      if (Object.keys(bucket.objects).length > 0) {
        return { ok: false, errorCode: 'BucketNotEmpty', error: 'Bucket must be empty before deletion.', trace };
      }
      delete state.accounts[bucket.accountId].s3Buckets[bucketName];
      return { ok: true, data: { deleted: bucketName }, trace };
    }

    case 'ListObjectsV2': {
      const bucketName = String(params.Bucket || '');
      const bucket = findBucket(state, bucketName);
      const targetAcctId = bucket?.accountId ?? ctx.accountId;
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:ListBucket',
        resource: `arn:aws:s3:::${bucketName}`,
        ctx,
        targetAccountId: targetAcctId,
        resourcePolicy: bucket?.policy,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!bucket) return { ok: false, errorCode: 'NoSuchBucket', error: `Bucket ${bucketName} not found.`, trace };
      return {
        ok: true,
        data: { Bucket: bucketName, OwnerAccountId: bucket.accountId, Contents: Object.values(bucket.objects) },
        trace,
      };
    }

    case 'PutObject': {
      const bucketName = String(params.Bucket || '');
      const key = String(params.Key || '').replace(/^\/+/, '');
      const content = String(params.Body ?? '');
      const bucket = findBucket(state, bucketName);
      const targetAcctId = bucket?.accountId ?? ctx.accountId;
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:PutObject',
        resource: `arn:aws:s3:::${bucketName}/${key}`,
        ctx,
        targetAccountId: targetAcctId,
        resourcePolicy: bucket?.policy,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!bucket) return { ok: false, errorCode: 'NoSuchBucket', error: `Bucket ${bucketName} not found.`, trace };
      if (!key) return { ok: false, errorCode: 'ValidationError', error: 'Object Key is required.', trace };
      const obj = {
        key,
        content,
        contentType: String(params.ContentType || 'text/plain'),
        lastModified: new Date().toISOString(),
        size: content.length,
      };
      bucket.objects[key] = obj;
      return { ok: true, data: { Object: obj }, trace };
    }

    case 'GetObject': {
      const bucketName = String(params.Bucket || '');
      const key = String(params.Key || '').replace(/^\/+/, '');
      const bucket = findBucket(state, bucketName);
      const targetAcctId = bucket?.accountId ?? ctx.accountId;
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:GetObject',
        resource: `arn:aws:s3:::${bucketName}/${key}`,
        ctx,
        targetAccountId: targetAcctId,
        resourcePolicy: bucket?.policy,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!bucket) return { ok: false, errorCode: 'NoSuchBucket', error: `Bucket ${bucketName} not found.`, trace };
      const obj = bucket.objects[key];
      if (!obj) return { ok: false, errorCode: 'NoSuchKey', error: `Key ${key} not found in ${bucketName}.`, trace };
      return { ok: true, data: { Object: obj }, trace };
    }

    case 'DeleteObject': {
      const bucketName = String(params.Bucket || '');
      const key = String(params.Key || '').replace(/^\/+/, '');
      const bucket = findBucket(state, bucketName);
      const targetAcctId = bucket?.accountId ?? ctx.accountId;
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:DeleteObject',
        resource: `arn:aws:s3:::${bucketName}/${key}`,
        ctx,
        targetAccountId: targetAcctId,
        resourcePolicy: bucket?.policy,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!bucket) return { ok: false, errorCode: 'NoSuchBucket', error: `Bucket ${bucketName} not found.`, trace };
      delete bucket.objects[key];
      return { ok: true, data: { deleted: key }, trace };
    }

    case 'GetBucketPolicy': {
      const bucketName = String(params.Bucket || '');
      const bucket = findBucket(state, bucketName);
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:GetBucketPolicy',
        resource: `arn:aws:s3:::${bucketName}`,
        ctx,
        targetAccountId: bucket?.accountId ?? ctx.accountId,
        resourcePolicy: bucket?.policy,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!bucket) return { ok: false, errorCode: 'NoSuchBucket', error: `Bucket ${bucketName} not found.`, trace };
      return { ok: true, data: { Policy: bucket.policy ?? null }, trace };
    }

    case 'PutBucketPolicy': {
      const bucketName = String(params.Bucket || '');
      const policy = params.Policy as PolicyDocument | null;
      const bucket = findBucket(state, bucketName);
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:PutBucketPolicy',
        resource: `arn:aws:s3:::${bucketName}`,
        ctx,
        targetAccountId: bucket?.accountId ?? ctx.accountId,
        resourcePolicy: bucket?.policy,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!bucket) return { ok: false, errorCode: 'NoSuchBucket', error: `Bucket ${bucketName} not found.`, trace };
      if (policy === null) {
        delete bucket.policy;
        return { ok: true, data: { Bucket: bucket }, trace };
      }
      if (!policy?.Statement) {
        return { ok: false, errorCode: 'MalformedPolicy', error: 'Invalid Bucket Policy JSON.', trace };
      }
      if (hasGroupPrincipal(policy)) {
        return {
          ok: false,
          errorCode: 'MalformedPolicy',
          error: 'Invalid Principal in Bucket Policy: IAM Groups CANNOT be used as a Principal in S3 Bucket Policies!',
          trace,
        };
      }
      bucket.policy = policy;
      return { ok: true, data: { Bucket: bucket }, trace };
    }

    case 'PutBucketSettings': {
      const bucketName = String(params.Bucket || '');
      const bucket = findBucket(state, bucketName);
      const trace = evaluatePolicy(state, {
        service: 's3',
        operation,
        action: 's3:PutBucketPublicAccessBlock',
        resource: `arn:aws:s3:::${bucketName}`,
        ctx,
        targetAccountId: bucket?.accountId ?? ctx.accountId,
      });
      if (trace.decision !== 'ALLOW') {
        return { ok: false, errorCode: 'AccessDenied', error: trace.summary, trace };
      }
      if (!bucket) return { ok: false, errorCode: 'NoSuchBucket', error: `Bucket ${bucketName} not found.`, trace };
      if (params.PublicAccessBlocked !== undefined) bucket.publicAccessBlocked = Boolean(params.PublicAccessBlocked);
      if (params.EncryptionEnabled !== undefined) bucket.encryptionEnabled = Boolean(params.EncryptionEnabled);
      if (params.VersioningEnabled !== undefined) bucket.versioningEnabled = Boolean(params.VersioningEnabled);
      return { ok: true, data: { Bucket: bucket }, trace };
    }

    default:
      return { ok: false, errorCode: 'UnsupportedOperation', error: `Unsupported S3 operation: ${operation}` };
  }
}
