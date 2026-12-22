import { createCipheriv, createDecipheriv, createHmac, getCiphers, randomFillSync, type CipherGCMTypes } from 'node:crypto';
import {
  AeadAlgorithm, aeadAlgorithmName, AuthenticationFailedError, ClosedError, EncryptionLimitReachedError, InvalidArgumentError, isAeadAlgorithm,
  isZero, UnsupportedPlatformError, wipe,
} from '@runsecure/hkdfguard-abstractions';
import { AttributeNames, EventNames, HkdfGuardLog, HkdfGuardTelemetry, SpanNames, type Logger } from '@runsecure/hkdfguard-diagnostics';
import { quietly } from './quietly.js';

/** The DEK length, in bytes, for every algorithm. */
export const KEY_SIZE = 32;
/** The random nonce prepended to every ciphertext. */
export const NONCE_SIZE = 12;
/** The authentication tag appended to every ciphertext. */
export const TAG_SIZE = 16;
/** How many bytes longer a ciphertext is than its plaintext: [nonce | ciphertext | tag]. */
export const OVERHEAD = NONCE_SIZE + TAG_SIZE;

/**
 * Encryptions after which a key refuses to encrypt (decryption keeps working): half of NIST SP
 * 800-38D's 2^32 random-nonce limit, the same for ChaCha20-Poly1305, whose 96-bit random nonces
 * meet the same birthday bound. A managed key lives only as long as its provider, so its count is
 * the whole of its use; a ring rotates early when a key reaches it.
 */
export const MAX_ENCRYPTIONS_PER_KEY = 2 ** 31;
/** Encryptions after which a warning is raised, once - one eighth of the limit. */
export const ENCRYPTION_WARNING_THRESHOLD = 2 ** 28;

/**
 * Counts how many times one key has encrypted. With random 96-bit nonces, past 2^32 encryptions the
 * chance of a repeated nonce - which breaks confidentiality and integrity for everything under the
 * key - is no longer negligible.
 */
export class EncryptionBudget {
  #count = 0;

  constructor(
    readonly warningThreshold = ENCRYPTION_WARNING_THRESHOLD,
    readonly limit = MAX_ENCRYPTIONS_PER_KEY,
  ) {
    if (!(limit >= 1)) {
      throw new InvalidArgumentError(`The encryption limit must be positive, got ${limit}.`);
    }
    if (!(warningThreshold >= 1 && warningThreshold <= limit)) {
      throw new InvalidArgumentError(`The warning threshold must be between 1 and the limit, got ${warningThreshold}.`);
    }
  }

  /** Encryptions performed so far under this key. */
  get count(): number {
    return this.#count;
  }

  /**
   * Reserves one encryption, returning true exactly once - for the reservation that reaches the
   * warning threshold.
   *
   * @throws EncryptionLimitReachedError the limit has been reached.
   */
  consume(): boolean {
    if (this.#count >= this.limit) {
      throw new EncryptionLimitReachedError(
        `This key has reached its encryption limit of ${this.limit} and must be rotated; decryption still works.`);
    }
    this.#count++;
    return this.#count === this.warningThreshold;
  }
}

const CHACHA_LABEL = 'hkdfguard-aead-v1';

/**
 * K_chacha, the key ChaCha20-Poly1305 uses (native aead-sessions-v1 §3.2): the NIST SP 800-108
 * HMAC-SHA256 counter-mode KDF of the DEK, one block - HMAC-SHA256(dek, [1]_32 ‖ "hkdfguard-aead-v1"
 * ‖ 0x00 ‖ 0x02 ‖ [256]_32), the 27-byte input the vectors' chachapoly_key.kdf_input confirms.
 * AES-256-GCM uses the DEK itself. @internal Exported for tests.
 */
export function deriveChaCha20Poly1305Key(dek: Uint8Array): Uint8Array {
  if (dek.length !== KEY_SIZE) {
    throw new InvalidArgumentError(`A DEK must be exactly ${KEY_SIZE} bytes, got ${dek.length}.`);
  }
  const input = chachaKdfInput();
  try {
    const digest = createHmac('sha256', dek).update(input).digest();
    const key = new Uint8Array(KEY_SIZE);
    key.set(digest);
    wipe(digest);
    return key;
  } finally {
    wipe(input);
  }
}

/** The KDF's fixed input. @internal Exported for tests. */
export function chachaKdfInput(): Uint8Array {
  const label = new TextEncoder().encode(CHACHA_LABEL);
  const input = new Uint8Array(4 + label.length + 1 + 1 + 4);
  const view = new DataView(input.buffer);
  view.setUint32(0, 1);
  input.set(label, 4);
  input[4 + label.length] = 0x00;
  input[5 + label.length] = AeadAlgorithm.ChaCha20Poly1305;
  view.setUint32(6 + label.length, 256);
  return input;
}

const CIPHERS: Record<AeadAlgorithm, CipherGCMTypes> = {
  [AeadAlgorithm.Aes256Gcm]: 'aes-256-gcm',
  // Node's types list only the GCM modes, but the options (authTagLength) and calls are the same.
  [AeadAlgorithm.ChaCha20Poly1305]: 'chacha20-poly1305' as CipherGCMTypes,
};

let supported: Set<string> | undefined;

/** Whether this Node's OpenSSL implements `algorithm`. */
export function isAlgorithmSupported(algorithm: AeadAlgorithm): boolean {
  supported ??= new Set(getCiphers());
  return supported.has(CIPHERS[algorithm]);
}

// Set by AeadSession's static block.
let keyOf: (session: AeadSession) => Uint8Array;

/** Whether two views share any byte of memory. */
function overlaps(a: Uint8Array, b: Uint8Array): boolean {
  if (a.buffer !== b.buffer || a.byteLength === 0 || b.byteLength === 0) return false;
  return a.byteOffset < b.byteOffset + b.byteLength && b.byteOffset < a.byteOffset + a.byteLength;
}

/** Tests only: a session's key buffer, to check it is zeroed. Never exported from the package index. */
export function sessionKeyForTests(session: AeadSession): Uint8Array {
  return keyOf(session);
}

/**
 * An AEAD cipher - AES-256-GCM or ChaCha20-Poly1305 - bound to one DEK for its whole life, until it
 * is closed. Both seal into [12-byte random nonce | ciphertext | 16-byte tag], identical to the other
 * ports; this is the raw form, which the value codec turns into the value form.
 *
 * Node's OpenSSL bindings copy the key into each cipher context they create, and free it when the
 * context is collected: those copies can't be zeroed. The key buffer this session holds is.
 */
export class AeadSession {
  #key: Uint8Array;
  #closed = false;
  readonly #cipher: CipherGCMTypes;
  readonly #name: string;

  /**
   * A session for `algorithm` over `dek`, which this call takes ownership of: an AES-256-GCM session
   * keeps it and zeroes it on close; a ChaCha20-Poly1305 session derives K_chacha from it and zeroes
   * it before returning. On any failure `dek` is zeroed too.
   * @throws InvalidArgumentError dek is not 32 bytes, or is all zero; algorithm is not an AeadAlgorithm
   * @throws UnsupportedPlatformError this Node's OpenSSL has no implementation of the algorithm
   */
  constructor(
    readonly algorithm: AeadAlgorithm,
    dek: Uint8Array,
    readonly budget: EncryptionBudget,
    private readonly logger?: Logger,
  ) {
    try {
      if (!isAeadAlgorithm(algorithm)) {
        throw new InvalidArgumentError(`${String(algorithm)} is not an AEAD algorithm.`, 'ERR_HKDFGUARD_INVALID_ALGORITHM');
      }
      if (dek.length !== KEY_SIZE) {
        throw new InvalidArgumentError(`A DEK must be exactly ${KEY_SIZE} bytes, got ${dek.length}.`);
      }
      if (isZero(dek)) {
        throw new InvalidArgumentError('A DEK must not be all zero.');
      }
      this.#name = aeadAlgorithmName(algorithm);
      if (!isAlgorithmSupported(algorithm)) {
        throw new UnsupportedPlatformError(`${this.#name} is not supported by this Node's OpenSSL.`);
      }
      this.#cipher = CIPHERS[algorithm];
      this.#key = algorithm === AeadAlgorithm.ChaCha20Poly1305 ? deriveChaCha20Poly1305Key(dek) : dek;
    } catch (error) {
      wipe(dek);
      throw error;
    }
    if (this.#key !== dek) wipe(dek);
  }

  get closed(): boolean {
    return this.#closed;
  }

  static {
    keyOf = (session) => session.#key;
  }

  /**
   * Encrypts `plaintext` into `result` as [nonce | ciphertext | tag], returning the bytes written.
   * `plaintext` is zeroed on success and on every failure.
   */
  encrypt(plaintext: Uint8Array, result: Uint8Array, aad?: Uint8Array): number {
    const telemetry = HkdfGuardTelemetry.cryptoProviderManaged;
    try {
      return telemetry.withSpan(SpanNames.cryptoProviderManaged.encrypt, (span) => {
        quietly(() => span.setAttribute(AttributeNames.algorithm, this.#name));
        telemetry.logSensitiveOperation(span, SpanNames.cryptoProviderManaged.encrypt, {
          [AttributeNames.plaintextLength]: plaintext.length, [AttributeNames.aadLength]: aad?.length ?? 0,
        });
        this.#requireOpen();

        const needed = plaintext.length + OVERHEAD;
        if (result.length < needed) {
          throw new InvalidArgumentError(`The result buffer holds ${result.length} bytes; encrypting ${plaintext.length} bytes needs ${needed}.`);
        }
        // plaintext is zeroed once encrypted: sharing memory with the bytes written, it would zero
        // the ciphertext it became, and the value would be lost while the call reported success.
        if (overlaps(plaintext, result.subarray(0, needed))) {
          throw new InvalidArgumentError('The plaintext and the result buffer overlap: encrypt from a buffer of its own, as the plaintext is zeroed once encrypted.');
        }

        if (this.budget.consume()) {
          // Quietly: the encryption that crosses the threshold must not fail - its plaintext
          // already consumed - because the application's tracer or logger throws.
          quietly(() => span.addEvent(EventNames.encryptionBudgetWarning, {
            [AttributeNames.encryptionCount]: this.budget.count, [AttributeNames.encryptionLimit]: this.budget.limit,
          }));
          // A span event alone is lost without a tracer provider; the log is not.
          quietly(() => HkdfGuardLog.encryptionBudgetWarning(this.logger, this.budget.count, this.budget.limit));
        }

        const nonce = result.subarray(0, NONCE_SIZE);
        randomFillSync(nonce);
        const cipher = createCipheriv(this.#cipher, this.#key, nonce, { authTagLength: TAG_SIZE });
        if (aad !== undefined) {
          cipher.setAAD(aad);
        }
        const ciphertext = cipher.update(plaintext);
        result.set(ciphertext, NONCE_SIZE);
        result.set(cipher.final(), NONCE_SIZE + ciphertext.length);
        result.set(cipher.getAuthTag(), NONCE_SIZE + plaintext.length);
        return needed;
      });
    } finally {
      wipe(plaintext);
    }
  }

  /**
   * Decrypts and authenticates `ciphertext` into `result`, returning the bytes written. Nothing is
   * written to `result` unless the tag verifies.
   *
   * @throws AuthenticationFailedError the ciphertext was altered, or the key or AAD differ.
   */
  decrypt(ciphertext: Uint8Array, result: Uint8Array, aad?: Uint8Array): number {
    const telemetry = HkdfGuardTelemetry.cryptoProviderManaged;
    return telemetry.withSpan(SpanNames.cryptoProviderManaged.decrypt, (span) => {
      quietly(() => span.setAttribute(AttributeNames.algorithm, this.#name));
      telemetry.logSensitiveOperation(span, SpanNames.cryptoProviderManaged.decrypt, {
        [AttributeNames.ciphertextLength]: ciphertext.length, [AttributeNames.aadLength]: aad?.length ?? 0,
      });
      this.#requireOpen();

      if (ciphertext.length < OVERHEAD) {
        throw new InvalidArgumentError(`A ciphertext of ${ciphertext.length} bytes is shorter than the ${OVERHEAD}-byte nonce and tag.`);
      }
      const plaintextLength = ciphertext.length - OVERHEAD;
      if (result.length < plaintextLength) {
        throw new InvalidArgumentError(`The result buffer holds ${result.length} bytes; this ciphertext decrypts to ${plaintextLength}.`);
      }

      const decipher = createDecipheriv(this.#cipher, this.#key, ciphertext.subarray(0, NONCE_SIZE), { authTagLength: TAG_SIZE });
      decipher.setAuthTag(ciphertext.subarray(NONCE_SIZE + plaintextLength));
      if (aad !== undefined) {
        decipher.setAAD(aad);
      }
      // update() returns plaintext before the tag is checked; it reaches result only after final()
      // has authenticated it, and the intermediate copy is always zeroed.
      const plaintext = decipher.update(ciphertext.subarray(NONCE_SIZE, NONCE_SIZE + plaintextLength));
      try {
        try {
          decipher.final();
        } catch (error) {
          throw new AuthenticationFailedError(undefined, { cause: error });
        }
        result.set(plaintext);
        return plaintextLength;
      } finally {
        wipe(plaintext);
      }
    });
  }

  /** Zeroes the key. Safe to call more than once. */
  close(): void {
    if (!this.#closed) {
      this.#closed = true;
      wipe(this.#key);
    }
  }

  #requireOpen(): void {
    if (this.#closed) {
      throw new ClosedError(`This ${this.#name} session has been closed.`);
    }
  }
}
