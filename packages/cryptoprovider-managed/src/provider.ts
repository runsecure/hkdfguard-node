import { randomFillSync } from 'node:crypto';
import {
  aeadMaxPlaintextLength, aeadValueLength, ClosedError, UnsupportedPlatformError, wipe,
  type AeadAlgorithm, type CryptoProvider, type CryptoProviderFactory,
} from '@runsecure/hkdfguard-abstractions';
import type { Logger } from '@runsecure/hkdfguard-diagnostics';
import { openValue, sealValue } from './codec.js';
import { AeadSession, EncryptionBudget, KEY_SIZE } from './session.js';

// What providerForTests hands the next constructor call: a DEK and budget of the test's own.
let pending: { dek?: Uint8Array; budget?: EncryptionBudget } | undefined;

/**
 * Tests only: a provider over a given DEK, as a key file's provider would be - so a test can read
 * what a pipeline protector wrote - and, optionally, a budget of its own. Ownership of `dek`
 * transfers. Exported from this module for tests, never from the package index.
 */
export function providerForTests(algorithm: AeadAlgorithm, internals: { dek?: Uint8Array; budget?: EncryptionBudget }, logger?: Logger): InMemoryCryptoProvider {
  pending = internals;
  try {
    return new InMemoryCryptoProvider(algorithm, logger);
  } finally {
    pending = undefined;
  }
}

// Set by InMemoryCryptoProvider's static block.
let sessionOf: (provider: InMemoryCryptoProvider) => AeadSession | undefined;

/** Tests only: a provider's session, undefined once closed. Never exported from the package index. */
export function providerSessionForTests(provider: InMemoryCryptoProvider): AeadSession | undefined {
  return sessionOf(provider);
}

/**
 * A managed ephemeral key: a random 32-byte DEK generated in this process's memory, with no KEK and
 * no refresh, used with one AeadAlgorithm. It counts its encryptions - encrypt throws
 * EncryptionLimitReachedError past MAX_ENCRYPTIONS_PER_KEY, and a key ring then rotates early - and
 * zeroes the DEK (and K_chacha, for ChaCha20-Poly1305) on close.
 *
 * Unlike a key file's key, it is protected only by the process's memory: anything that can read that
 * memory can read the DEK. Where that matters, use native ephemeral keys (ephemeralKeyStorage
 * 'Native'), whose DEK never leaves the native library's protected memory.
 *
 * It speaks the value form: it seals into a scratch buffer and encodes that into the value, and on
 * decrypt it decodes the value strictly into scratch before opening it. The scratch is zeroed after
 * each call.
 */
export class InMemoryCryptoProvider implements CryptoProvider {
  #session: AeadSession | undefined;

  /**
   * A provider over a fresh random DEK, for `algorithm`.
   * @param logger receives a warning when the key nears its encryption limit
   * @throws InvalidArgumentError (ERR_HKDFGUARD_INVALID_ALGORITHM) algorithm is not an AeadAlgorithm
   * @throws UnsupportedPlatformError this Node's OpenSSL has no implementation of the algorithm
   */
  constructor(readonly algorithm: AeadAlgorithm, logger?: Logger) {
    // Set only by providerForTests, for the length of this synchronous constructor call.
    const internals = pending ?? {};
    pending = undefined;
    const dek = internals.dek ?? randomFillSync(new Uint8Array(KEY_SIZE));
    this.#session = new AeadSession(algorithm, dek, internals.budget ?? new EncryptionBudget(), logger);
  }

  /** A provider over a fresh random DEK, for `algorithm`. See the constructor. */
  static create(algorithm: AeadAlgorithm, logger?: Logger): InMemoryCryptoProvider {
    return new InMemoryCryptoProvider(algorithm, logger);
  }

  static {
    sessionOf = (provider) => provider.#session;
  }

  /** Encryptions performed under this key so far. */
  get encryptionCount(): number {
    return this.#session?.budget.count ?? 0;
  }

  /**
   * @throws ClosedError this provider has been closed; plaintext is still zeroed
   * @throws InvalidArgumentError value is smaller than valueBufferLength(plaintext.length)
   * @throws EncryptionLimitReachedError the key has reached its encryption limit
   */
  encrypt(plaintext: Uint8Array, value: Uint8Array, aad?: Uint8Array): number {
    const session = this.#session;
    if (session === undefined || session.closed) {
      wipe(plaintext);
      throw new ClosedError('This crypto provider has been closed.');
    }
    return sealValue(session, plaintext, value, aad);
  }

  /**
   * @throws ClosedError this provider has been closed
   * @throws InvalidArgumentError value isn't a canonical value, or result is too small for its plaintext
   * @throws AuthenticationFailedError the value was altered, its AAD differs, or it was encrypted under another algorithm or DEK
   */
  decrypt(value: Uint8Array, result: Uint8Array, aad?: Uint8Array): number {
    const session = this.#session;
    try {
      if (session === undefined || session.closed) throw new ClosedError('This crypto provider has been closed.');
      return openValue(session, value, result, aad);
    } catch (error) {
      // CryptoProvider's contract: result is zeroed whenever decrypt fails, whatever it held before.
      wipe(result);
      throw error;
    }
  }

  valueBufferLength(plaintextLength: number): number {
    return aeadValueLength(plaintextLength);
  }

  maxPlaintextLength(valueLength: number): number {
    return aeadMaxPlaintextLength(valueLength);
  }

  /** Zeroes the DEK (and K_chacha). Safe to call more than once. */
  async close(): Promise<void> {
    const session = this.#session;
    this.#session = undefined;
    session?.close();
  }
}

/**
 * A CryptoProviderFactory with no native library: it mints managed ephemeral keys
 * (InMemoryCryptoProvider) and nothing else. For rings of ephemeral keys alone, such as protected
 * in-memory caches, on any platform. Key files and native ephemeral keys need the native library:
 * use @runsecure/hkdfguard-native's NativeCryptoProviderFactory for those, which mints managed
 * ephemeral keys too.
 */
export class ManagedCryptoProviderFactory implements CryptoProviderFactory {
  /** @param logger receives a warning when a key nears its encryption limit */
  constructor(private readonly logger?: Logger) {}

  /** @throws UnsupportedPlatformError (rejecting) always: only the native library reads key files */
  async openKeyFile(_serviceName: string, keyFilePath: string): Promise<CryptoProvider> {
    throw new UnsupportedPlatformError(
      `Key file '${keyFilePath}' can't be opened: only the native library reads key files. Use @runsecure/hkdfguard-native's NativeCryptoProviderFactory.`);
  }

  /** @throws UnsupportedPlatformError (rejecting) always: native ephemeral keys need the native library */
  async createNativeEphemeral(): Promise<CryptoProvider> {
    throw new UnsupportedPlatformError(
      "Native ephemeral keys need the native library. Use @runsecure/hkdfguard-native's NativeCryptoProviderFactory, or ephemeralKeyStorage 'Managed'.");
  }

  createEphemeral(algorithm: AeadAlgorithm): CryptoProvider {
    return InMemoryCryptoProvider.create(algorithm, this.logger);
  }
}
