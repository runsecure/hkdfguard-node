// When and how often a VaultClient retries, and how fast it may send: vault-client-go's
// RetryConfiguration and rate limiter.
import { randomInt } from 'node:crypto';
import { delay } from '@runsecure/hkdfguard-abstractions/internal';

/** The attempt a {@link RetryPolicy} is asked about. */
export interface RetryAttempt {
  /** The request's method: GET, PUT, POST, DELETE... */
  readonly method: string;
  /** The request's API path, /v1/... - without the address's path prefix or the query. */
  readonly path: string;
  /**
   * Whether the request may have reached Vault: false only when the attempt failed before a
   * connection was made (refused, unresolvable, unreachable, or the TLS handshake failed), true once
   * it was - or for an answer.
   */
  readonly mayHaveReachedVault: boolean;
}

/**
 * Whether to retry an attempt: called with the status Vault answered with (0 if no answer came),
 * what the attempt failed with when no answer came (undefined otherwise), and the attempt's method
 * and path. A policy that wraps {@link defaultRetryPolicy} passes all three along.
 */
export type RetryPolicy = (statusCode: number, failure: unknown, attempt: RetryAttempt) => boolean;

// Methods that read. A read's replay changes nothing Vault holds - except a read that issues
// something (see isIssuingRead), which is retried as a write is.
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'LIST']);
// Path segments of the reads that issue a new credential, and a lease on it, each time: <engine>/creds/<role>
// (database, AWS, Azure, Consul, Nomad, RabbitMQ, LDAP, AliCloud, MongoDB Atlas, Terraform...),
// aws/sts/<role>, and Google Cloud's key and token reads: roleset/<name>/key, static-account/<name>/token,
// impersonated-account/<name>/token, and the deprecated key/<roleset> and token/<roleset> Vault
// still serves. Matched anywhere in the path, as an engine can be mounted at any path - so a read
// whose second-to-last segment is key or token counts, whatever comes before it (security review
// L38): over-matching a KV path such as secret/data/key/x only gives up a retry.
const ISSUING_SEGMENTS = new Set(['creds', 'sts']);
const ISSUING_GCP_PARENTS = new Set(['roleset', 'static-account', 'impersonated-account']);
const ISSUING_GCP_LEAVES = new Set(['key', 'token']);
// A wrapping token can be unwrapped, or rewrapped, once: a replay after a lost answer fails as if it
// had been stolen. Vault serves both under any namespace path too (/v1/ns1/sys/wrapping/unwrap), and
// under the address's own path prefix.
// The legacy cubbyhole/response read takes a wrapping token too, and works once just as unwrap does.
const SINGLE_USE_ENDINGS = ['/sys/wrapping/unwrap', '/sys/wrapping/rewrap', '/cubbyhole/response'];

/**
 * How long to wait before a retry, in milliseconds: called with
 * {@link VaultRetryOptions.retryWaitMinMs} and {@link VaultRetryOptions.retryWaitMaxMs}, the attempt
 * that failed (0 for the first) and the status it was answered with (0 if none).
 */
export type Backoff = (minimumMs: number, maximumMs: number, attempt: number, statusCode: number) => number;

// The codes Node's TLS gives a server certificate it refuses.
const CERTIFICATE_FAILURE = /^(ERR_TLS_CERT_ALTNAME_INVALID|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_(GET_ISSUER_CERT(_LOCALLY)?|VERIFY_LEAF_SIGNATURE|DECRYPT_CERT_SIGNATURE)|CERT_[A-Z_]+|ERR_TLS_CERT_[A-Z_]+|HOSTNAME_MISMATCH)$/;

/**
 * go-retryablehttp's default policy, made safe for writes:
 *
 *  - A read (GET, HEAD, LIST) is retried when no answer came - unless the server's certificate was
 *    refused, which another attempt would meet again - and on 412 (which Vault answers when an
 *    X-Vault-Index state isn't there yet), 429, and any 5xx but 501.
 *  - Except a read that issues a credential each time - a path with a `creds` or `sts` segment, or
 *    a Google Cloud `roleset`, `static-account` or `impersonated-account` `key` or `token` - which
 *    is retried as a write: a replay after a lost answer would leave a live credential nobody holds
 *    until its lease runs out. Mount paths are free, so the segments are matched anywhere, and a KV
 *    secret whose path has a `creds` segment is retried as a write too. A dynamic-secret engine with
 *    other paths isn't recognised: pass a {@link RetryPolicy} of your own that treats them as writes.
 *  - Any other request (a write: PUT, POST, DELETE...) only when Vault provably didn't act on it:
 *    the attempt failed before a connection was made, or Vault answered 412 or 429. A write whose
 *    answer was lost, or answered any 5xx - a proxy answers 502, 503 or 504 when it loses Vault's
 *    answer - may have been made: a replay could create a second token or secret ID, or rotate a key twice.
 *  - `sys/wrapping/unwrap`, `sys/wrapping/rewrap` and the legacy `cubbyhole/response` are never
 *    retried, under any namespace path: a wrapping token can be used once.
 *
 * Without `attempt` (a policy of its own that doesn't pass it along), every request is treated as
 * a write.
 */
export function defaultRetryPolicy(statusCode: number, failure: unknown, attempt?: RetryAttempt): boolean {
  if (failure !== undefined && isCertificateFailure(failure)) return false;
  if (attempt !== undefined && isUnwrap(attempt.path)) return false;
  const read = attempt !== undefined && typeof attempt.method === 'string' && READ_METHODS.has(attempt.method.toUpperCase()) && !isIssuingRead(attempt.path);
  if (failure !== undefined) return read || attempt?.mayHaveReachedVault === false;
  if (statusCode === 412 || statusCode === 429) return true;
  return read && (statusCode === 0 || (statusCode >= 500 && statusCode !== 501));
}

/**
 * go-retryablehttp's LinearJitterBackoff: a random wait between `minimumMs` and `maximumMs`, times
 * the number of attempts made so far - spread out so clients retrying together don't all arrive
 * together.
 */
export function linearJitterBackoff(minimumMs: number, maximumMs: number, attempt: number, _statusCode: number): number {
  const attempts = attempt + 1;
  if (maximumMs <= minimumMs) return minimumMs * attempts;
  const span = Math.min(Math.floor(maximumMs - minimumMs), 2 ** 47);
  return (minimumMs + (span > 0 ? randomInt(0, span) : 0)) * attempts;
}

/**
 * When and how often a {@link VaultClient} retries a failed request: vault-client-go's
 * RetryConfiguration (its go-retryablehttp client). Retries happen within the request's timeout,
 * and the request is sent whole each time - its body is held in memory for that. Every member is
 * optional.
 */
export interface VaultRetryOptions {
  /** The least time to wait before a retry, in milliseconds - VAULT_RETRY_WAIT_MIN. Default 1000. */
  readonly retryWaitMinMs?: number;
  /** The most time to wait before a retry, in milliseconds - VAULT_RETRY_WAIT_MAX. Default 1500. */
  readonly retryWaitMaxMs?: number;
  /**
   * How many times to retry - VAULT_MAX_RETRIES. Zero or less for none. Default 2: three tries in
   * all. A whole number up to {@link VaultRetryOptions.MAX_RETRY_MAX}: a larger one, or one that
   * isn't a whole number (NaN), is refused, as with no request timeout it could retry forever.
   */
  readonly retryMax?: number;
  /** Whether to retry; omitted for {@link defaultRetryPolicy}, which retries a write only when Vault provably didn't act on it. */
  readonly checkRetry?: RetryPolicy;
  /** How long to wait before a retry; omitted for {@link linearJitterBackoff}. */
  readonly backoff?: Backoff;
}

/** The defaults of {@link VaultRetryOptions}. */
export const VaultRetryOptions = {
  DEFAULT_RETRY_WAIT_MIN_MS: 1000,
  DEFAULT_RETRY_WAIT_MAX_MS: 1500,
  DEFAULT_RETRY_MAX: 2,
  /** The most retries {@link VaultRetryOptions.retryMax} may ask for. */
  MAX_RETRY_MAX: 100,
} as const;

/**
 * A token bucket, as Go's rate.Limiter: up to {@link burst} requests at once, then
 * {@link requestsPerSecond}. A request waits for its turn rather than failing. Several clients may
 * share one.
 */
export class VaultRateLimiter {
  readonly #requestsPerSecond: number;
  readonly #burst: number;
  #tokens: number;
  #updated: number;

  /**
   * @param requestsPerSecond how many requests a second, once the burst is spent; may be fractional
   * @param burst how many requests may go at once
   * @throws RangeError requestsPerSecond isn't a positive number, or burst isn't a positive integer
   */
  constructor(requestsPerSecond: number, burst: number) {
    if (typeof requestsPerSecond !== 'number' || !Number.isFinite(requestsPerSecond) || requestsPerSecond <= 0) {
      throw new RangeError(`The rate must be a positive number; it is ${requestsPerSecond}.`);
    }
    if (!Number.isInteger(burst) || burst < 1) throw new RangeError(`The burst must be at least 1; it is ${burst}.`);
    this.#requestsPerSecond = requestsPerSecond;
    this.#burst = burst;
    this.#tokens = burst;
    this.#updated = performance.now();
  }

  /** Requests a second, once the burst is spent. */
  get requestsPerSecond(): number {
    return this.#requestsPerSecond;
  }

  /** Requests that may go at once. */
  get burst(): number {
    return this.#burst;
  }

  /**
   * Waits until a request may be sent, and counts it - unless the wait would take longer than
   * `maxWaitMs`, when it resolves false at once without counting it. Rejects with `signal`'s reason
   * if it is aborted meanwhile, giving the turn back.
   */
  async acquire(maxWaitMs: number, signal?: AbortSignal): Promise<boolean> {
    const now = performance.now();
    this.#tokens = Math.min(this.#burst, this.#tokens + ((now - this.#updated) / 1000) * this.#requestsPerSecond);
    this.#updated = now;
    const waitMs = this.#tokens >= 1 ? 0 : ((1 - this.#tokens) / this.#requestsPerSecond) * 1000;
    if (waitMs > maxWaitMs) return false;
    // Reserved now, waited for after: a request behind it waits for its own turn as well.
    this.#tokens -= 1;
    if (waitMs <= 0) return true;
    try {
      await delay(waitMs, signal);
    } catch (error) {
      // The request won't be sent: give its turn back.
      this.#tokens = Math.min(this.#burst, this.#tokens + 1);
      throw error;
    }
    return true;
  }
}

// The path as Vault routes it: percent-decoded, its repeated and trailing slashes dropped.
function routed(path: string): string {
  let decoded = path.split('?', 1)[0]!;
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    // Not percent-encoding Vault would read: compared as it is.
  }
  // Once repeated slashes are one, at most one trails.
  return decoded.replace(/\/{2,}/g, '/').replace(/\/$/, '');
}

// The path is sys/wrapping/unwrap's or rewrap's, or cubbyhole/response's, under any prefix.
function isUnwrap(path: unknown): boolean {
  if (typeof path !== 'string') return false;
  const normalized = routed(path);
  return SINGLE_USE_ENDINGS.some((ending) => normalized.endsWith(ending));
}

// The path is a read that issues a new credential each time it is made (see ISSUING_SEGMENTS).
// Anything that isn't a string is taken to be one: retried as a write, the safe side.
function isIssuingRead(path: unknown): boolean {
  if (typeof path !== 'string') return true;
  const segments = routed(path).split('/');
  return segments.some((segment, index) => ISSUING_SEGMENTS.has(segment)
    || (ISSUING_GCP_LEAVES.has(segment) && index >= 2 && ISSUING_GCP_PARENTS.has(segments[index - 2]!)))
    || (segments.length >= 2 && ISSUING_GCP_LEAVES.has(segments[segments.length - 2]!));
}

function isCertificateFailure(failure: unknown): boolean {
  for (let error = failure, depth = 0; typeof error === 'object' && error !== null && depth < 16; depth++) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string' && CERTIFICATE_FAILURE.test(code)) return true;
    error = (error as { cause?: unknown }).cause;
  }
  return false;
}
