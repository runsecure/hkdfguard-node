import {
  AeadAlgorithm, CACHE_AAD_PREFIX, ClosedError, HkdfGuardError, InvalidArgumentError, isWellFormed, KeyNotFoundError, NoCurrentKeyError, wipe,
  type DataEncryptionKey, type DataProtector, type EncryptedFormatProvider, type EncryptionLimitReachedError, type KeyRing as KeyRingContract,
} from '@runsecure/hkdfguard-abstractions';
import {
  AttributeNames, HkdfGuardLog, HkdfGuardTelemetry, recordException, RotationTriggers, SpanNames, type Logger,
} from '@runsecure/hkdfguard-diagnostics';
import { DefaultFormatProvider } from './format.js';
import { DataEncryptionKey as ProviderKey } from './key.js';
import { quietly } from './quietly.js';

/** An add for a version that is already registered. */
export class DuplicateVersionError extends HkdfGuardError {
  constructor(message: string) {
    super('ERR_HKDFGUARD_DUPLICATE_VERSION', message);
  }
}

const INT32_MIN = -(2 ** 31);
const INT32_MAX = 2 ** 31 - 1;
/** The longest delay a Node.js timer honours; anything longer fires after 1 ms instead. @internal */
export const MAX_TIMER_DELAY_MS = 2 ** 31 - 1;
/** The least time between two early rotations' starts, unless a test sets another. @internal */
export const EARLY_ROTATION_MINIMUM_GAP_MS = 60_000;
const encoder = new TextEncoder();

/** Anything a ring owns that can be closed - a DataEncryptionKey closes its provider. */
interface Closable {
  close(): unknown;
}

function isClosable(value: unknown): value is Closable {
  return typeof (value as Closable | undefined)?.close === 'function';
}

// Assigned by KeyRing's static block, the only code outside its methods that can reach #rotation.
let readRotation: (ring: KeyRing) => Rotation | undefined;
let writeRotation: (ring: KeyRing, rotation: Rotation | undefined) => void;

/**
 * A ring's rotation, if it has one. @internal For buildKeyRing and the package's tests; not exported
 * from the package, so code handed a ring can't stop or drive its rotation.
 */
export function rotationOf(ring: KeyRing): Rotation | undefined {
  return readRotation(ring);
}

/** Sets a ring's rotation. @internal As {@link rotationOf}. */
export function setRotation(ring: KeyRing, rotation: Rotation | undefined): void {
  writeRotation(ring, rotation);
}

/**
 * Tracks data encryption keys by version. The highest registered version is the current one,
 * automatically - there is no separate call to designate it, so it can never fall out of sync with
 * what is registered. Versions are 32-bit integers, the range every port shares.
 *
 * The ring owns every key added to it: close() closes each one that can be closed.
 *
 * A ring built with ephemeral keys also rotates its encryption key on a schedule: every interval it
 * creates a fresh ephemeral key and adds it at currentVersion + 1, so every later encrypt uses it. A
 * superseded ephemeral key stays registered for the retention, so values encrypted under it still
 * decrypt that long; then a later rotation closes and removes it. Key-file keys are never retired.
 * A rotation supersedes whatever is current, so buildKeyRing refuses a rotating ring whose highest
 * version is a key file.
 *
 * A ring with ephemeral keys also rotates early: when an encrypt on its current version fails because
 * that ephemeral key can no longer encrypt (EncryptionLimitReachedError - its budget, or the native
 * policy's encrypt_max_age_seconds), the ring starts one rotation off the caller's stack, exactly as
 * the timer would. The failing call still throws; reports are merged, and early rotations start at
 * most once a minute. This happens with scheduled rotation turned off too, and the timer's cadence is
 * not reset. Key files never rotate early. A new key has the algorithm of the version it replaces.
 *
 * Whatever adds a version above the current one - a rotation or an add - calls every rotation
 * callback (addRotationCallback) while the superseded key is still registered, so a protected cache
 * can re-encrypt what it holds before that key is retired.
 */
export class KeyRing implements KeyRingContract {
  readonly #keys = new Map<number, DataEncryptionKey>();
  #current: number | undefined;
  #closed = false;
  readonly #rotationCallbacks: WeakRef<(version: number) => void>[] = [];
  // The rotation - scheduled, early, or both - when this ring has ephemeral keys. A # field, set and
  // read through rotationOf and setRotation, which the package doesn't export (security review L42).
  #rotation: Rotation | undefined;

  static {
    readRotation = (ring) => ring.#rotation;
    writeRotation = (ring, rotation) => {
      ring.#rotation = rotation;
    };
  }

  /** @param formatProvider Formats what this ring's protectors produce; a DefaultFormatProvider when omitted. */
  constructor(readonly formatProvider: EncryptedFormatProvider = new DefaultFormatProvider()) {}

  /** The version new values are encrypted under - the highest registered. @throws NoCurrentKeyError */
  get currentVersion(): number {
    if (this.#current === undefined) throw new NoCurrentKeyError();
    return this.#current;
  }

  /** How often this ring adds a fresh ephemeral key, in milliseconds; undefined when it has no scheduled rotation. */
  get ephemeralKeyRotationIntervalMs(): number | undefined {
    return this.#rotation?.intervalMs;
  }

  /**
   * Registers `key` for `version`; a version higher than every one registered becomes current. On
   * success the ring owns `key`; on failure ownership stays with the caller. Telemetry can't make a
   * successful add fail (withSpan and logSensitiveOperation never throw the tracer's errors), so a
   * caller that closes a key whose add failed never closes one the ring holds.
   *
   * @throws DuplicateVersionError, InvalidArgumentError (not a 32-bit integer), ClosedError
   */
  add(version: number, key: DataEncryptionKey): void {
    const telemetry = HkdfGuardTelemetry.dataProtection;
    let previous: number | undefined;
    const superseded = telemetry.withSpan(SpanNames.dataProtection.keyRingAdd, (span) => {
      if (this.#closed) throw new ClosedError('This key ring has been closed.');
      if (!Number.isInteger(version) || version < INT32_MIN || version > INT32_MAX) {
        throw new InvalidArgumentError(`Key version ${version} is not a 32-bit integer.`, 'ERR_HKDFGUARD_VERSION_OUT_OF_RANGE');
      }
      if (this.#keys.has(version)) throw new DuplicateVersionError(`A key for version ${version} is already registered.`);
      this.#keys.set(version, key);
      previous = this.#current;
      const becameCurrent = previous === undefined || version > previous;
      if (becameCurrent) this.#current = version;
      telemetry.logSensitiveOperation(span, SpanNames.dataProtection.keyRingAdd, {
        [AttributeNames.keyVersion]: version, [AttributeNames.keyRingBecameCurrent]: becameCurrent,
      });
      return becameCurrent && previous !== undefined;
    });
    if (superseded) {
      // Its retention runs from now, whoever added the new version - a rotation, or a caller - and
      // with scheduled rotation disabled as well (security review L24).
      quietly(() => this.#rotation?.superseded(previous!, performance.now()));
      this.#notifyRotated(version);
    }
  }

  /**
   * Calls `onRotated` with the new version each time an added version supersedes the current one,
   * while the superseded key is still registered. Held weakly - the ring never keeps its owner
   * alive, so hold the function for as long as it should be called - and run synchronously after
   * the add; one that throws is ignored.
   */
  addRotationCallback(onRotated: (version: number) => void): void {
    if (typeof onRotated !== 'function') throw new InvalidArgumentError('A rotation callback must be a function.');
    this.#rotationCallbacks.push(new WeakRef(onRotated));
  }

  #notifyRotated(version: number): void {
    for (let i = this.#rotationCallbacks.length - 1; i >= 0; i--) {
      const callback = this.#rotationCallbacks[i]!.deref();
      if (callback === undefined) this.#rotationCallbacks.splice(i, 1);
    }
    for (const reference of [...this.#rotationCallbacks]) {
      const callback = reference.deref();
      if (callback !== undefined) quietly(() => callback(version));
    }
  }

  /** The key registered for `version`. @throws KeyNotFoundError - never added, or retired. */
  get(version: number): DataEncryptionKey {
    const key = this.#keys.get(version);
    if (key !== undefined) return key;
    return HkdfGuardTelemetry.dataProtection.withSpan(SpanNames.dataProtection.keyRingGet, () => {
      throw new KeyNotFoundError(`No key is registered for version ${version}.`);
    });
  }

  /** The key registered for `version`, or undefined - the hot path, where a miss costs neither an error nor telemetry. */
  tryGet(version: number): DataEncryptionKey | undefined {
    return this.#keys.get(version);
  }

  /** The current version with its key. @throws NoCurrentKeyError */
  getCurrent(): { version: number; key: DataEncryptionKey } {
    if (this.#current === undefined) {
      return HkdfGuardTelemetry.dataProtection.withSpan(SpanNames.dataProtection.keyRingGetCurrent, () => {
        throw new NoCurrentKeyError();
      });
    }
    return { version: this.#current, key: this.get(this.#current) };
  }

  /**
   * A protector bound to this ring, using `name` (as UTF-8) as the AAD of every value it protects.
   * encrypt resolves the current version on every call, so it follows rotation; decrypt uses
   * whichever version the value names. configurationPurpose(key) names the protector encrypted
   * configuration reads a key with, which is how pipeline-protected values decrypt.
   *
   * @throws InvalidArgumentError the name is empty, not valid UTF-16, or starts with CACHE_AAD_PREFIX
   * (whose AADs belong to protected caches).
   */
  createProtector(name: string): DataProtector {
    if (name.length === 0) throw new InvalidArgumentError('A protector name is required - an empty purpose binds nothing.', 'ERR_HKDFGUARD_INVALID_PROTECTOR_NAME');
    if (!isWellFormed(name)) throw new InvalidArgumentError('The protector name is not valid UTF-16.', 'ERR_HKDFGUARD_INVALID_PROTECTOR_NAME');
    if (name.startsWith(CACHE_AAD_PREFIX)) {
      throw new InvalidArgumentError(`Protector names starting with '${CACHE_AAD_PREFIX}' are reserved for protected caches.`, 'ERR_HKDFGUARD_INVALID_PROTECTOR_NAME');
    }
    return new Protector(name, encoder.encode(name), this);
  }

  /**
   * Stops any rotation - awaiting one in flight - then closes every registered key. Keys stay
   * registered, so a later operation fails with the key's own ClosedError; a later add fails too.
   * Safe to call more than once.
   */
  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    await this.#rotation?.stop();
    const failures: unknown[] = [];
    for (const key of this.#keys.values()) {
      if (isClosable(key)) {
        try {
          await key.close();
        } catch (error) {
          failures.push(error);
        }
      }
    }
    if (failures.length > 0) throw new AggregateError(failures, 'Closing some keys failed.');
  }

  /** @internal Retirement: removes `version` and closes its key, reporting whether one was removed. */
  async remove(version: number): Promise<boolean> {
    if (this.#closed) return false;
    const key = this.#keys.get(version);
    if (key === undefined) return false;
    this.#keys.delete(version);
    if (isClosable(key)) await key.close();
    return true;
  }
}

/** Makes one fresh ephemeral key, for the algorithm of the version it replaces. */
export type EphemeralKeyCreator = (algorithm: AeadAlgorithm, signal: AbortSignal) => Promise<DataEncryptionKey>;

/** A key ring's ephemeral-key rotation: on a schedule (when it has an interval), and early (always). @internal */
export class Rotation {
  readonly ephemeral: Set<number>;
  /**
   * Version -> when it stopped being current (performance.now(): monotonic): recorded by the rotation
   * that superseded it, or - for a key superseded otherwise - by the first {@link retire} after.
   */
  readonly supersededAt = new Map<number, number>();
  /** The least time between two early rotations' starts; tests shorten it. */
  earlyRotationMinimumGapMs = EARLY_ROTATION_MINIMUM_GAP_MS;
  #timer: NodeJS.Timeout | undefined;
  // Fires when the next superseded key's retention runs out.
  #retirementTimer: NodeJS.Timeout | undefined;
  readonly #manual: boolean;
  #scheduled: Promise<boolean> | undefined;
  #early: Promise<boolean> | undefined;
  #lastEarlyStart: number | undefined;
  #stopped = false;
  // Rotations run one at a time: each waits for the one before it.
  #gate: Promise<unknown> = Promise.resolve();
  readonly #shutdown = new AbortController();

  /**
   * @param intervalMs how often to rotate on a schedule; undefined for no schedule (early rotation only)
   * @param manual tests only: never start a timer - neither the rotation's, even with an interval,
   *   nor retirement's
   */
  constructor(
    private readonly ring: KeyRing,
    readonly intervalMs: number | undefined,
    readonly retentionMs: number,
    ephemeralVersions: readonly number[],
    private readonly createKey: EphemeralKeyCreator,
    private readonly logger: Logger | undefined,
    manual = false,
  ) {
    this.ephemeral = new Set(ephemeralVersions);
    this.#manual = manual;
    // Node clamps a longer delay to 1 ms rather than failing, which would rotate without end.
    if (intervalMs !== undefined && (!Number.isInteger(intervalMs) || intervalMs < 1 || intervalMs > MAX_TIMER_DELAY_MS)) {
      throw new InvalidArgumentError(`A rotation interval must be 1 to ${MAX_TIMER_DELAY_MS} ms; it is ${intervalMs}.`, 'ERR_HKDFGUARD_INVALID_ROTATION');
    }
    if (!manual && intervalMs !== undefined) {
      this.#timer = setInterval(() => void this.rotate().catch(() => undefined), intervalMs).unref();
    }
  }

  /**
   * Marks `key`, registered at `version`, as ephemeral: if an encrypt under it is refused while it is
   * current, the ring rotates early. A key that isn't this package's DataEncryptionKey can't report,
   * and is left alone.
   */
  trackEphemeralKey(version: number, key: DataEncryptionKey): void {
    if (key instanceof ProviderKey) {
      key.onEncryptionLimitReached = (error) => this.reportEncryptionLimitReached(version, error);
    }
  }

  /**
   * The current ephemeral key at `version` refused an encrypt. Starts one early rotation on a later
   * turn of the event loop, unless one is in flight, one started less than
   * earlyRotationMinimumGapMs ago, the version is no longer current, or the rotation has stopped.
   * Never blocks the caller and never throws.
   */
  reportEncryptionLimitReached(version: number, error: EncryptionLimitReachedError): void {
    if (this.#stopped || this.#early !== undefined) return;
    let current: number;
    try {
      current = this.ring.currentVersion;
    } catch {
      return;
    }
    if (current !== version) return;
    const now = performance.now();
    if (this.#lastEarlyStart !== undefined && now - this.#lastEarlyStart < this.earlyRotationMinimumGapMs) return;
    this.#lastEarlyStart = now;
    this.#early = new Promise<void>((resolve) => setImmediate(resolve))
      .then(() => this.#serialized(() => this.#rotateOnce(RotationTriggers.limit, { version, error })))
      .catch(() => false)
      .finally(() => { this.#early = undefined; });
  }

  /** Tests only: the early rotation in flight, if any. */
  get earlyRotation(): Promise<boolean> | undefined {
    return this.#early;
  }

  /**
   * One scheduled rotation: create a fresh key, with the algorithm of the current version, and add it
   * at currentVersion + 1, then retire every ephemeral key whose retention has run out. A failure is
   * recorded and logged, the current key stays in use, and the next interval tries again. Resolves
   * to whether a new key became current. Concurrent calls share one rotation.
   */
  rotate(): Promise<boolean> {
    this.#scheduled ??= this.#serialized(() => this.#rotateOnce(RotationTriggers.schedule))
      .finally(() => { this.#scheduled = undefined; });
    return this.#scheduled;
  }

  #serialized(run: () => Promise<boolean>): Promise<boolean> {
    const next = this.#gate.then(() => (this.#stopped ? false : run()));
    this.#gate = next.catch(() => undefined);
    return next;
  }

  // Every call into the tracer or the logger is made quietly: they are the application's code, and
  // one that throws must not stop a rotation, leave an unadded key unreleased, or stop retirement.
  async #rotateOnce(trigger: string, early?: { version: number; error: EncryptionLimitReachedError }): Promise<boolean> {
    // A rotation that finished while this early one waited has already replaced its version.
    if (early !== undefined && this.#currentOrUndefined() !== early.version) return false;

    let span: ReturnType<typeof HkdfGuardTelemetry.dataProtection.tracer.startSpan> | undefined;
    quietly(() => { span = HkdfGuardTelemetry.dataProtection.tracer.startSpan(SpanNames.dataProtection.keyRingRotateEphemeral); });
    quietly(() => span?.setAttribute(AttributeNames.trigger, trigger));
    const failed = (current: number, error: unknown): false => {
      quietly(() => recordException(span, error));
      quietly(() => HkdfGuardLog.ephemeralKeyRotationFailed(this.logger, current, error));
      return false;
    };
    try {
      let current = 0;
      try {
        current = this.ring.currentVersion;
        if (early !== undefined) quietly(() => HkdfGuardLog.ephemeralKeyRotationStarted(this.logger, current, early.error.message));
        if (current === INT32_MAX) {
          throw new InvalidArgumentError(`Version ${current} is current, so there is no higher version to rotate to; the current key stays in use.`, 'ERR_HKDFGUARD_VERSION_OUT_OF_RANGE');
        }
      } catch (error) {
        return failed(current, error);
      }

      const next = current + 1;
      // The algorithm belongs to the key: a rotation keeps the one its version had.
      const algorithm = this.ring.tryGet(current)?.algorithm ?? AeadAlgorithm.Aes256Gcm;
      let key: DataEncryptionKey | undefined;
      try {
        key = await this.createKey(algorithm, this.#shutdown.signal);
        this.ring.add(next, key);
        // Its retention runs from now, when it stopped being current - not from when the next
        // rotation notices, which would keep it up to a whole interval longer.
        if (this.ephemeral.has(current) && !this.supersededAt.has(current)) this.supersededAt.set(current, performance.now());
      } catch (error) {
        // Not added, so not owned by the ring: release its key here.
        if (isClosable(key)) await Promise.resolve(key.close()).catch(() => undefined);
        if (this.#shutdown.signal.aborted) return false;
        return failed(current, error);
      }

      this.ephemeral.add(next);
      this.trackEphemeralKey(next, key);
      quietly(() => span?.setAttribute(AttributeNames.keyVersion, next));
      quietly(() => HkdfGuardLog.ephemeralKeyRotated(this.logger, next));
      await this.retire(performance.now());
      return true;
    } finally {
      quietly(() => span?.end());
    }
  }

  #currentOrUndefined(): number | undefined {
    try {
      return this.ring.currentVersion;
    } catch {
      return undefined;
    }
  }

  /**
   * Removes and closes every ephemeral key that stopped being current at least the retention ago,
   * then sets a timer for the next one due. Every rotation calls it, and so does that timer - so a
   * key is retired when its retention runs out, whether or not a rotation comes then, and with
   * scheduled rotation disabled as well. Key-file versions are never touched. `now` is a
   * performance.now() reading.
   */
  async retire(now: number): Promise<void> {
    if (this.retentionMs <= 0) return;
    try {
      await this.#retireDue(now);
    } finally {
      this.#scheduleRetirement();
    }
  }

  async #retireDue(now: number): Promise<void> {
    const current = this.ring.currentVersion;
    for (const version of this.ephemeral) {
      if (version !== current && !this.supersededAt.has(version)) this.supersededAt.set(version, now);
    }
    for (const [version, since] of [...this.supersededAt]) {
      if (version === current || now - since < this.retentionMs) continue;
      this.supersededAt.delete(version);
      this.ephemeral.delete(version);
      try {
        if (await this.ring.remove(version)) quietly(() => HkdfGuardLog.ephemeralKeyRetired(this.logger, version));
      } catch (error) {
        // Already out of the ring; a failure to release it must not stop the rotation.
        quietly(() => HkdfGuardLog.ephemeralKeyRetirementFailed(this.logger, version, error));
      }
    }
  }

  // An unref'd timer for when the next superseded key's retention runs out (at most Node's longest
  // delay away: one that fires early retires nothing and sets the next), retiring it in turn with
  // the rotations.
  #scheduleRetirement(): void {
    clearTimeout(this.#retirementTimer);
    this.#retirementTimer = undefined;
    if (this.#manual || this.#stopped || this.retentionMs <= 0) return;
    let due = Infinity;
    for (const since of this.supersededAt.values()) due = Math.min(due, since + this.retentionMs);
    if (due === Infinity) return;
    const delayMs = Math.min(MAX_TIMER_DELAY_MS, Math.max(1, Math.ceil(due - performance.now())));
    this.#retirementTimer = setTimeout(() => {
      this.#retirementTimer = undefined;
      void this.#serialized(async () => {
        await this.retire(performance.now());
        return false;
      }).catch(() => undefined);
    }, delayMs).unref();
  }

  /**
   * `version` stopped being current at `now` (performance.now()), superseded by any add - a
   * rotation's or a caller's KeyRing.add: if it is ephemeral, its retention runs from then, and a
   * timer retires it when that runs out. A rotation alone would otherwise notice it only at its next
   * retire - never, with scheduled rotation disabled.
   */
  superseded(version: number, now: number): void {
    if (!this.ephemeral.has(version) || this.supersededAt.has(version)) return;
    this.supersededAt.set(version, now);
    this.#scheduleRetirement();
  }

  /** Stops the timers and early rotation, cancelling and awaiting any rotation in flight. */
  async stop(): Promise<void> {
    this.#stopped = true;
    clearInterval(this.#timer);
    clearTimeout(this.#retirementTimer);
    this.#shutdown.abort();
    await Promise.all([this.#scheduled?.catch(() => undefined), this.#early, this.#gate]);
  }
}

/**
 * The ring's DataProtector. Only createProtector makes one, so every instance is bound to a real
 * ring. Its name, AAD and ring are # fields: code handed one purpose's protector can't reach the
 * ring to make another purpose's, or change the AAD in place (security review L42).
 */
class Protector implements DataProtector {
  readonly #name: string;
  readonly #aad: Uint8Array;
  readonly #ring: KeyRing;

  constructor(name: string, aad: Uint8Array, ring: KeyRing) {
    this.#name = name;
    this.#aad = aad;
    this.#ring = ring;
  }

  /** Encrypts `plaintext` (a string as UTF-8) under the current key and formats the result. The caller's plaintext is not zeroed. */
  encrypt(plaintext: Uint8Array | string): string {
    const telemetry = HkdfGuardTelemetry.dataProtection;
    return telemetry.withSpan(SpanNames.dataProtection.protectorEncrypt, (span) => {
      telemetry.logSensitiveOperation(span, SpanNames.dataProtection.protectorEncrypt, {
        [AttributeNames.name]: this.#name, [AttributeNames.plaintextLength]: plaintext.length,
      });
      const { version, key } = this.#ring.getCurrent();
      // The key zeroes what it encrypts; the caller's plaintext is theirs to keep.
      // Encoding would replace half of a surrogate pair, so other text than the caller's would be encrypted.
      if (typeof plaintext === 'string' && !isWellFormed(plaintext)) throw new InvalidArgumentError("The plaintext isn't well-formed Unicode text.");
      const scratch = typeof plaintext === 'string' ? encoder.encode(plaintext) : Uint8Array.from(plaintext);
      try {
        return this.#ring.formatProvider.format(version, key.encrypt(scratch, this.#aad));
      } finally {
        wipe(scratch);
      }
    });
  }

  /** Decrypts `encrypted`, under whichever version it names, into `result`. Size `result` with maxDecryptedLength. */
  decrypt(encrypted: string, result: Uint8Array): number {
    const telemetry = HkdfGuardTelemetry.dataProtection;
    return telemetry.withSpan(SpanNames.dataProtection.protectorDecrypt, (span) => {
      telemetry.logSensitiveOperation(span, SpanNames.dataProtection.protectorDecrypt, {
        [AttributeNames.name]: this.#name, [AttributeNames.encryptedLength]: encrypted.length,
      });
      const value = this.#ring.formatProvider.parse(encrypted);
      return this.#ring.get(value.keyVersion).decrypt(value.value, result, this.#aad);
    });
  }

  maxDecryptedLength(encrypted: string): number {
    return this.#ring.formatProvider.maxDecryptedLength(encrypted);
  }
}
