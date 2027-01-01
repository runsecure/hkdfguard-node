import {
  aeadMaxPlaintextLength, cacheAad, cacheMatchKey, HkdfGuardError, wipe, type KeyRing, type KeyTrackingValue,
} from '@runsecure/hkdfguard-abstractions';
import {
  AttributeNames, CacheMetrics, HkdfGuardLog, HkdfGuardTelemetry, loggedNames, Results, SpanNames, type Logger,
} from '@runsecure/hkdfguard-diagnostics';

/** An attempt to cache an empty value: decrypt reports a missing name as 0 bytes, so it would be indistinguishable from none. */
export class EmptyValueError extends HkdfGuardError {
  constructor() {
    super('ERR_HKDFGUARD_EMPTY_VALUE', 'An empty value cannot be cached: decrypt reports a missing name as 0 bytes.');
  }
}

/**
 * Supplies values a cache doesn't hold yet - a client for a remote secret store, say. On a miss the
 * cache calls fetch, encrypts what it returns under the requested name, stores it, and zeroes the
 * returned plaintext. A backend (HashiCorp Vault, Azure Key Vault, ...) implements only this.
 */
export interface CacheSource {
  /** The plaintext value for `name`, or undefined when the source has none. The cache takes ownership of the bytes and zeroes them. */
  fetch(name: string, signal?: AbortSignal): Promise<Uint8Array | undefined>;
}

/**
 * The plumbing every cache here shares: a key ring to encrypt and decrypt through, the encrypted
 * entries keyed by name, and an optional source consulted on a miss.
 *
 * Entries are keyed by the name's ASCII-upper-cased form - exactly the rule cacheAad applies - so
 * every spelling that reaches an entry also authenticates against it. Each is encrypted under the
 * ring's current key and records that version, so the cache follows rotation.
 *
 * An entry expires with its key: once the ring has retired the version it was encrypted under, the
 * entry is dropped and the name is a miss - fetched again from the source, if there is one, under
 * the current key. A version the ring never had (one above the current version) is not expired but
 * reported as KeyNotFoundError, since retirement only ever removes superseded versions.
 */
export class Store {
  readonly entries = new Map<string, KeyTrackingValue>();

  constructor(
    private readonly ring: KeyRing,
    private readonly source?: CacheSource,
    private readonly logger?: Logger,
  ) {}

  /** Encrypts `plaintext` bound to `name` under the current key; `plaintext` is zeroed whatever happens. */
  encrypt(name: string, plaintext: Uint8Array): KeyTrackingValue {
    try {
      if (plaintext.length === 0) throw new EmptyValueError();
      const aad = cacheAad(name);
      // Resolved on every call, so a value stored after a rotation uses the new key.
      const { version, key } = this.ring.getCurrent();
      return { keyVersion: version, value: key.encrypt(plaintext, aad) };
    } finally {
      wipe(plaintext); // normally the key's job; this covers a failure before it got that far
    }
  }

  /** The entry for `name`, populating it on a miss (see {@link populate}); undefined when nothing has it. */
  async lookup(name: string, signal?: AbortSignal): Promise<KeyTrackingValue | undefined> {
    const key = cacheMatchKey(name);
    const cached = this.cached(key);
    if (cached !== undefined) return cached;
    return (await this.populate(name, signal)) ? this.cached(key) : undefined;
  }

  /**
   * Called on a miss for `name`: stores whatever can be had for it and reports whether anything was
   * stored, after which lookup looks `name` up again. This one fetches `name` from the source, if
   * there is one; a store filled some other way (a RemoteSecretCache's) overrides it.
   */
  protected async populate(name: string, signal?: AbortSignal): Promise<boolean> {
    if (this.source === undefined) return false;
    signal?.throwIfAborted();
    return this.#fetchFrom(this.source, name, signal);
  }

  /**
   * Fetches `name` from `source` and stores what it returns, reporting whether it returned anything.
   * Each fetch is a SpanNames.cache.populate span, counted in CacheMetrics.operations; with sensitive
   * logging on, the name is logged once the fetch has returned. A failure - the source's error, or an
   * empty value - is logged and rethrown, and nothing is stored.
   */
  #fetchFrom(source: CacheSource, name: string, signal: AbortSignal | undefined): Promise<boolean> {
    const telemetry = HkdfGuardTelemetry.cache;
    const operation = SpanNames.cache.populate;
    return telemetry.withSpan(operation, async (span) => {
      telemetry.logSensitiveOperation(span, operation, { [AttributeNames.name]: name });
      let outcome: string = Results.error;
      try {
        const plaintext = await source.fetch(name, signal);
        if (plaintext !== undefined) this.putIfAbsent(name, this.encrypt(name, plaintext));
        outcome = plaintext === undefined ? Results.notFound : Results.success;
      } catch (error) {
        try {
          HkdfGuardLog.operationFailed(this.logger, operation, telemetry.loggedError(error, ...this.namesIn(name)));
        } catch { /* the application's logger: the fetch's own error stands */ }
        throw error;
      } finally {
        try {
          CacheMetrics.operations.add(1, { [AttributeNames.operationName]: operation, [AttributeNames.result]: outcome });
        } catch { /* the application's meter: it mustn't change the fetch's outcome */ }
      }
      // Only now: a record that says "completed" must not precede the outcome.
      if (telemetry.enableSensitiveLogging) {
        try { HkdfGuardLog.sensitiveOperationLogged(this.logger, operation, name); } catch { /* the application's logger: the value is stored */ }
      }
      return outcome === Results.success;
    }, () => this.namesIn(name));
  }

  /**
   * Stores `entry` under `name` unless an unexpired entry is there already. Another caller may have
   * stored the name while a fetch was in flight; theirs wins, so every reader sees one value.
   */
  putIfAbsent(name: string, entry: KeyTrackingValue): void {
    const key = cacheMatchKey(name);
    if (this.cached(key) === undefined) this.entries.set(key, entry);
  }

  /**
   * Decrypts `name`'s value into `result`, returning 0 if none is stored. The ciphertext is
   * authenticated against `name`'s AAD, so a value stored under another name fails with
   * AuthenticationFailedError.
   *
   * Each call is counted in CacheMetrics.operations as success, not_found or error. A failure to
   * decrypt a stored entry is logged; a failure to fetch a missing name is its fetch's to log.
   */
  async decrypt(name: string, result: Uint8Array, signal?: AbortSignal): Promise<number> {
    let outcome: string = Results.error;
    try {
      const written = await this.#decrypt(name, result, signal);
      outcome = written === 0 ? Results.notFound : Results.success;
      return written;
    } finally {
      try {
        CacheMetrics.operations.add(1, { [AttributeNames.operationName]: SpanNames.cache.decrypt, [AttributeNames.result]: outcome });
      } catch { /* the application's meter: it mustn't fail a decrypt that has written its plaintext */ }
    }
  }

  #decrypt(name: string, result: Uint8Array, signal: AbortSignal | undefined): Promise<number> {
    const telemetry = HkdfGuardTelemetry.root;
    return telemetry.withSpan(SpanNames.cache.decrypt, async (span) => {
      telemetry.logSensitiveOperation(span, SpanNames.cache.decrypt, { [AttributeNames.name]: name });
      // A retirement can land while a fetch is awaited, so the entry's key is resolved after the
      // last await; an entry that expired in between is looked up once more (a fresh one is under
      // the current key, which is never retired).
      for (let attempt = 0; ; attempt++) {
        const entry = await this.lookup(name, signal);
        if (entry === undefined) return 0;
        if (attempt === 0 && this.#expire(cacheMatchKey(name), entry)) continue;
        try {
          return this.ring.get(entry.keyVersion).decrypt(entry.value, result, cacheAad(name));
        } catch (error) {
          // Redacted by the Cache component's setting, as its other failures are.
          try {
            HkdfGuardLog.operationFailed(this.logger, SpanNames.cache.decrypt, HkdfGuardTelemetry.cache.loggedError(error, ...this.namesIn(name)));
          } catch { /* the application's logger: the decrypt's own error stands */ }
          throw error;
        }
      }
    }, () => this.namesIn(name));
  }

  /**
   * Every name a failure looking `name` up could quote, for ComponentTelemetry.loggedError: `name`,
   * and whatever the source derives from it.
   */
  protected namesIn(name: string): readonly string[] {
    return loggedNames(name, this.source);
  }

  /** The entry stored under match key `key`, or undefined - dropping it first if its key has been retired. */
  cached(key: string): KeyTrackingValue | undefined {
    const entry = this.entries.get(key);
    return entry === undefined || this.#expire(key, entry) ? undefined : entry;
  }

  /** Drops `entry` from `key` if the ring has retired its version, reporting whether it did. */
  #expire(key: string, entry: KeyTrackingValue): boolean {
    if (this.ring.tryGet(entry.keyVersion) !== undefined) return false;
    let current: number;
    try {
      current = this.ring.currentVersion;
    } catch {
      return false; // no key at all: let decrypt report it
    }
    if (entry.keyVersion >= current) return false; // never retired, so never registered: let decrypt report it
    if (this.entries.get(key) === entry) this.entries.delete(key);
    return true;
  }

  /** An upper bound on the stored value's plaintext, from its length, or undefined when nothing is stored. */
  async maxDecryptedLength(name: string, signal?: AbortSignal): Promise<number | undefined> {
    const entry = await this.lookup(name, signal);
    return entry === undefined ? undefined : aeadMaxPlaintextLength(entry.value.length);
  }

  /**
   * Re-encrypts every entry under a superseded key with the current one, while the old key still
   * decrypts - called when the ring rotates, so entries outlive their key's retirement. An entry is
   * replaced only if it is still the one that was read (a write meanwhile wins). One that fails keeps
   * its old key, and expires when that key is retired. Returns the failures, each with the match key of
   * the entry it is about, if it is about one.
   */
  reEncryptUnderCurrentKey(): { error: unknown; matchKey?: string }[] {
    const failures: { error: unknown; matchKey?: string }[] = [];
    let current: { version: number; key: { encrypt(plaintext: Uint8Array, aad?: Uint8Array): Uint8Array } };
    try {
      current = this.ring.getCurrent();
    } catch (error) {
      return [{ error }];
    }
    for (const [matchKey, entry] of [...this.entries]) {
      if (entry.keyVersion === current.version) continue;
      const old = this.ring.tryGet(entry.keyVersion);
      if (old === undefined) continue; // already retired: the entry has expired
      // The match key is the name's ASCII-upper-cased form, so its AAD is the name's.
      const aad = cacheAad(matchKey);
      const buffer = new Uint8Array(aeadMaxPlaintextLength(entry.value.length));
      try {
        const written = old.decrypt(entry.value, buffer, aad);
        const value = current.key.encrypt(buffer.subarray(0, written), aad);
        if (this.entries.get(matchKey) === entry) this.entries.set(matchKey, { keyVersion: current.version, value });
      } catch (error) {
        failures.push({ error, matchKey });
      } finally {
        wipe(buffer);
      }
    }
    return failures;
  }
}
