import {
  aeadAlgorithmName, EncryptionLimitReachedError, wipe,
  type AeadAlgorithm, type CryptoProvider, type DataEncryptionKey as DataEncryptionKeyContract,
} from '@runsecure/hkdfguard-abstractions';
import { AttributeNames, HkdfGuardTelemetry, SpanNames } from '@runsecure/hkdfguard-diagnostics';
import { quietly } from './quietly.js';

/**
 * A data encryption key backed by a {@link CryptoProvider}, which holds the key material and
 * performs the AEAD in the value form. This class sizes the value buffer through the provider, trims
 * the result to exactly what was written, and records telemetry. It owns its provider: close()
 * closes it, zeroing or releasing its key.
 *
 * It sets no limits of its own. A provider refuses to encrypt once its key has reached its
 * encryption budget or, for a native key, the native policy's encrypt_max_age_seconds: encrypt then
 * throws EncryptionLimitReachedError, and decrypt keeps working. A ring holding this key as an
 * ephemeral version is told, so it can rotate early; the call still throws.
 */
export class DataEncryptionKey implements DataEncryptionKeyContract {
  #closed = false;
  readonly #algorithmName: string;

  /**
   * Told when encrypt fails with EncryptionLimitReachedError. Set by the key ring on its ephemeral
   * keys only, so key files never rotate early. Run quietly: whatever it throws, the caller sees the
   * original error. @internal
   */
  onEncryptionLimitReached: ((error: EncryptionLimitReachedError) => void) | undefined;

  /** @param provider holds the key material and performs the AEAD; owned from here on */
  constructor(private readonly provider: CryptoProvider) {
    this.algorithm = provider.algorithm;
    this.#algorithmName = aeadAlgorithmName(provider.algorithm);
  }

  readonly algorithm: AeadAlgorithm;

  /**
   * Encrypts `plaintext` bound to `aad`, returning its value, sized exactly. `plaintext` is zeroed.
   * @throws EncryptionLimitReachedError the key must be rotated; decryption still works
   */
  encrypt(plaintext: Uint8Array, aad?: Uint8Array): Uint8Array {
    let buffer: Uint8Array;
    try {
      buffer = new Uint8Array(this.provider.valueBufferLength(plaintext.length));
    } catch (error) {
      wipe(plaintext);
      throw error;
    }
    const written = this.encryptInto(plaintext, buffer, aad);
    // A provider that needs working room past the value (the native NUL) over-allocates by it.
    return written === buffer.length ? buffer : buffer.slice(0, written);
  }

  /** Encrypts `plaintext` bound to `aad` into `value`, returning the value's length. `plaintext` is zeroed. */
  encryptInto(plaintext: Uint8Array, value: Uint8Array, aad?: Uint8Array): number {
    const telemetry = HkdfGuardTelemetry.dataProtection;
    try {
      return telemetry.withSpan(SpanNames.dataProtection.keyWrappedKeyEncrypt, (span) => {
        quietly(() => span.setAttribute(AttributeNames.algorithm, this.#algorithmName));
        telemetry.logSensitiveOperation(span, SpanNames.dataProtection.keyWrappedKeyEncrypt, {
          [AttributeNames.plaintextLength]: plaintext.length, [AttributeNames.aadLength]: aad?.length ?? 0,
        });
        return this.provider.encrypt(plaintext, value, aad);
      });
    } catch (error) {
      // The provider zeroes plaintext on every path it reaches; this covers a telemetry hook that
      // threw before it was called.
      wipe(plaintext);
      if (error instanceof EncryptionLimitReachedError) {
        const report = this.onEncryptionLimitReached;
        if (report !== undefined) quietly(() => report(error));
      }
      throw error;
    }
  }

  valueBufferLength(plaintextLength: number): number {
    return this.provider.valueBufferLength(plaintextLength);
  }

  /** An upper bound on the plaintext in a value of `valueLength` bytes. */
  maxPlaintextLength(valueLength: number): number {
    return this.provider.maxPlaintextLength(valueLength);
  }

  /** Decrypts `value`, encrypted with the same `aad`, into `result`, returning the bytes written. */
  decrypt(value: Uint8Array, result: Uint8Array, aad?: Uint8Array): number {
    const telemetry = HkdfGuardTelemetry.dataProtection;
    return telemetry.withSpan(SpanNames.dataProtection.keyWrappedKeyDecrypt, (span) => {
      quietly(() => span.setAttribute(AttributeNames.algorithm, this.#algorithmName));
      telemetry.logSensitiveOperation(span, SpanNames.dataProtection.keyWrappedKeyDecrypt, {
        [AttributeNames.valueLength]: value.length, [AttributeNames.aadLength]: aad?.length ?? 0,
      });
      return this.provider.decrypt(value, result, aad);
    });
  }

  /** Closes the provider. Safe to call more than once; only the first call reaches it. */
  async close(): Promise<void> {
    if (!this.#closed) {
      this.#closed = true;
      await this.provider.close();
    }
  }
}
