import type { Counter } from '@opentelemetry/api';
import { MetricNames } from './names.js';
import { HkdfGuardTelemetry } from './telemetry.js';

/**
 * Cache component instruments, on the Cache meter. The counter is resolved from the current global
 * meter provider on each access; providers cache instruments by name, so repeated access returns
 * the same instrument.
 */
export const CacheMetrics = {
  /**
   * Counts every protected-cache add/addOrUpdate, every decrypt of a cache that encrypts its own
   * values (not a file cache's, nor a collection's), and every fetch a populating cache (a
   * RemoteSecretCache, such as the AWS Secrets Manager, Azure Key Vault, Google Secret Manager and
   * HashiCorp Vault caches) makes on a miss, tagged with AttributeNames.operationName (which cache
   * span ran) and AttributeNames.result ("success" or "error", or "not_found" for a decrypt or
   * fetch of a name with no value).
   */
  get operations(): Counter {
    return HkdfGuardTelemetry.cache.meter.createCounter(MetricNames.cacheOperations, {
      unit: '{operation}',
      description: 'Number of ProtectedCache operations, tagged by operation and result.',
    });
  },
};
