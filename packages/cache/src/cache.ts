import {
  AlreadyExistsError, cacheMatchKey, wipe, type KeyRing, type KeyTrackingValue, type ProtectedCache as ProtectedCacheContract,
  type ProtectedReadOnlyCache,
} from '@runsecure/hkdfguard-abstractions';
import {
  AttributeNames, CacheMetrics, HkdfGuardLog, HkdfGuardTelemetry, recordException, Results, SpanNames, type Logger,
} from '@runsecure/hkdfguard-diagnostics';
import { Store, type CacheSource } from './store.js';

/** Options for a {@link ProtectedCache}. */
export interface ProtectedCacheOptions {
  /** Receives each failed operation, and - while sensitive logging is enabled - each value added, once it is stored, and each name fetched from the source. */
  logger?: Logger;
  /** Consulted when a name asked for isn't stored yet. */
  source?: CacheSource;
}

/**
 * The read/write protected cache: values are encrypted under the key ring's current key when
 * stored and bound to their names; names match ignoring ASCII case only. Nothing here holds
 * plaintext beyond a single call. The key ring is the caller's: the cache never closes keys.
 *
 * When the ring rotates, the cache re-encrypts every value under the new key while the old one still
 * decrypts (KeyRing.addRotationCallback), so values outlive the key they were stored under. A value
 * that fails to re-encrypt is logged, keeps its old key, and expires once that key is retired.
 */
// Set by ProtectedCache's static block.
let entriesOf: (cache: ProtectedCache) => Map<string, KeyTrackingValue>;

/**
 * Tests only: a cache's entries, for tests that tamper with them. Exported from this module for the
 * package's own tests, never from the package index - the exports map keeps it out of reach.
 */
export function cacheEntriesForTests(cache: ProtectedCache): Map<string, KeyTrackingValue> {
  return entriesOf(cache);
}

export class ProtectedCache implements ProtectedCacheContract {
  readonly #store: Store;
  readonly #logger: Logger | undefined;
  // Held here: the ring holds its callbacks weakly, so this lives exactly as long as the cache.
  readonly #onRotated = (): void => this.#reEncryptAfterRotation();

  constructor(ring: KeyRing, options: ProtectedCacheOptions = {}) {
    this.#store = new Store(ring, options.source, options.logger);
    this.#logger = options.logger;
    ring.addRotationCallback?.(this.#onRotated);
  }

  #reEncryptAfterRotation(): void {
    const telemetry = HkdfGuardTelemetry.cache;
    const operation = SpanNames.cache.reEncrypt;
    let failures: { error: unknown; matchKey?: string }[] = [];
    telemetry.withSpan(operation, (span) => {
      failures = this.#store.reEncryptUnderCurrentKey();
      for (const { error, matchKey } of failures) {
        const failure = telemetry.loggedError(error, ...(matchKey === undefined ? [] : [matchKey]));
        try { recordException(span, failure); } catch { /* the application's tracer */ }
        try { HkdfGuardLog.operationFailed(this.#logger, operation, failure); } catch { /* the application's logger */ }
      }
    });
    try {
      CacheMetrics.operations.add(1, { [AttributeNames.operationName]: operation, [AttributeNames.result]: failures.length === 0 ? Results.success : Results.error });
    } catch { /* the application's meter */ }
  }

  /**
   * Encrypts `plaintext` and stores it under `name`; `plaintext` is zeroed whatever happens. A value
   * whose key the ring has retired has expired, so it no longer holds the name.
   * @throws AlreadyExistsError a value is already stored under `name`, in any ASCII case.
   * @throws EmptyValueError, InvalidCacheNameError
   */
  add(name: string, plaintext: Uint8Array): void {
    this.#write(SpanNames.cache.add, name, plaintext, (key, entry) => {
      if (this.#store.cached(key) !== undefined) { // an expired entry no longer holds the name
        throw new AlreadyExistsError(`An item with the name '${name}' has already been added.`);
      }
      this.#store.entries.set(key, entry);
    });
  }

  /** Encrypts `plaintext` and stores it under `name`, replacing any value there; `plaintext` is zeroed. */
  addOrUpdate(name: string, plaintext: Uint8Array): void {
    this.#write(SpanNames.cache.addOrUpdate, name, plaintext, (key, entry) => {
      this.#store.entries.set(key, entry);
    });
  }

  #write(operation: string, name: string, plaintext: Uint8Array, put: (key: string, entry: KeyTrackingValue) => void): void {
    const telemetry = HkdfGuardTelemetry.cache;
    let result: string = Results.success;
    try {
      telemetry.withSpan(operation, (span) => {
        if (telemetry.enableSensitiveLogging) {
          telemetry.logSensitiveOperation(span, operation, { [AttributeNames.name]: name, [AttributeNames.plaintextLength]: plaintext.length });
        }
        put(cacheMatchKey(name), this.#store.encrypt(name, plaintext));
      }, () => [name]);
    } catch (error) {
      result = Results.error;
      HkdfGuardLog.operationFailed(this.#logger, operation, telemetry.loggedError(error, name));
      throw error;
    } finally {
      // Zeroed on every path, not only once encrypted: a name that isn't one fails before the store sees the plaintext.
      if (plaintext instanceof Uint8Array) wipe(plaintext);
      CacheMetrics.operations.add(1, { [AttributeNames.operationName]: operation, [AttributeNames.result]: result });
    }
    // Only now: a record that says "completed" must not precede the outcome.
    if (telemetry.enableSensitiveLogging) {
      try { HkdfGuardLog.sensitiveOperationLogged(this.#logger, operation, name); } catch { /* the application's logger: the value is stored */ }
    }
  }

  /** Decrypts the value stored under `name` into `result`, resolving to the bytes written, or 0 if none is stored. */
  decrypt(name: string, result: Uint8Array, signal?: AbortSignal): Promise<number> {
    return this.#store.decrypt(name, result, signal);
  }

  /** An upper bound on how many bytes decrypt writes for `name`, or undefined if nothing is stored. */
  maxDecryptedLength(name: string, signal?: AbortSignal): Promise<number | undefined> {
    return this.#store.maxDecryptedLength(name, signal);
  }

  static {
    entriesOf = (cache) => cache.#store.entries;
  }
}

/**
 * A read-only protected cache filled from its {@link CacheSource}: each name is fetched the first
 * time it is asked for, encrypted, and served from the cache after that. The building block for
 * caches backed by an external secret store - the backend implements CacheSource, and encryption,
 * name binding and telemetry stay here.
 */
export class ReadOnlyProtectedCache implements ProtectedReadOnlyCache {
  readonly #store: Store;

  /** @param options `logger` receives each failed fetch and each failure to decrypt a stored value, and - while
   *   sensitive logging is enabled - each name fetched */
  constructor(ring: KeyRing, source: CacheSource, options: Pick<ProtectedCacheOptions, 'logger'> = {}) {
    this.#store = new Store(ring, source, options.logger);
  }

  decrypt(name: string, result: Uint8Array, signal?: AbortSignal): Promise<number> {
    return this.#store.decrypt(name, result, signal);
  }

  maxDecryptedLength(name: string, signal?: AbortSignal): Promise<number | undefined> {
    return this.#store.maxDecryptedLength(name, signal);
  }
}
