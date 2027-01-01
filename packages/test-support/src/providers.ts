import { createCipheriv, createDecipheriv, randomBytes, randomFillSync, type CipherGCMTypes } from 'node:crypto';
import {
  AeadAlgorithm, aeadMaxPlaintextLength, aeadValueLength, AuthenticationFailedError, ClosedError, wipe,
  type CryptoProvider, type CryptoProviderFactory, type DataEncryptionKey,
} from '@runsecure/hkdfguard-abstractions';

const NONCE = 12;
const TAG = 16;

function cipherName(algorithm: AeadAlgorithm): CipherGCMTypes | 'chacha20-poly1305' {
  return algorithm === AeadAlgorithm.ChaCha20Poly1305 ? 'chacha20-poly1305' : 'aes-256-gcm';
}

/**
 * A minimal, real AEAD CryptoProvider in the value form - so the dek and cache packages are tested
 * against working crypto without depending on a provider package. AES-256-GCM by default; with
 * ChaCha20-Poly1305 it uses `key` directly, with no key derivation, so its values are not
 * interoperable with the managed or native providers' (AES-GCM values are). Records closes and
 * encryptions; set `encryptError` to make encrypt fail (after zeroing the plaintext).
 */
export class TestProvider implements CryptoProvider {
  readonly key = randomBytes(32);
  closes = 0;
  closeError: unknown;
  encryptions = 0;
  /** When set, encrypt zeroes its plaintext and throws this: an EncryptionLimitReachedError, say. */
  encryptError: unknown;
  /** Extra bytes valueBufferLength over-allocates, to test trimming. */
  overAllocate = 0;

  constructor(readonly algorithm: AeadAlgorithm = AeadAlgorithm.Aes256Gcm) {}

  encrypt(plaintext: Uint8Array, value: Uint8Array, aad?: Uint8Array): number {
    try {
      if (this.closes > 0) throw new ClosedError();
      if (this.encryptError !== undefined) throw this.encryptError;
      this.encryptions++;
      const nonce = randomFillSync(new Uint8Array(NONCE));
      const cipher = createCipheriv(cipherName(this.algorithm) as CipherGCMTypes, this.key, nonce, { authTagLength: TAG });
      if (aad) cipher.setAAD(aad);
      const raw = Buffer.concat([nonce, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
      const length = aeadValueLength(plaintext.length);
      if (value.length < length) throw new RangeError('value buffer too small');
      return Buffer.from(value.buffer, value.byteOffset, value.byteLength).write(raw.toString('base64'), 'latin1');
    } finally {
      wipe(plaintext);
    }
  }

  decrypt(value: Uint8Array, result: Uint8Array, aad?: Uint8Array): number {
    if (this.closes > 0) throw new ClosedError();
    const text = Buffer.from(value).toString('latin1');
    const raw = Buffer.from(text, 'base64');
    if (raw.toString('base64') !== text || raw.length < NONCE + TAG) throw new AuthenticationFailedError();
    const length = raw.length - NONCE - TAG;
    const decipher = createDecipheriv(cipherName(this.algorithm) as CipherGCMTypes, this.key, raw.subarray(0, NONCE), { authTagLength: TAG });
    decipher.setAuthTag(raw.subarray(NONCE + length));
    if (aad) decipher.setAAD(aad);
    const plaintext = decipher.update(raw.subarray(NONCE, NONCE + length));
    try {
      decipher.final();
    } catch (error) {
      wipe(plaintext);
      throw new AuthenticationFailedError(undefined, { cause: error });
    }
    if (result.length < length) throw new RangeError('result too small');
    result.set(plaintext);
    wipe(plaintext);
    return length;
  }

  valueBufferLength(plaintextLength: number): number {
    return aeadValueLength(plaintextLength) + this.overAllocate;
  }

  maxPlaintextLength(valueLength: number): number {
    return aeadMaxPlaintextLength(valueLength);
  }

  async close(): Promise<void> {
    this.closes++;
    if (this.closeError !== undefined) throw this.closeError;
  }
}

/** A DataEncryptionKey over a TestProvider, recording the AAD of every call. */
export class RecordingKey implements DataEncryptionKey {
  readonly provider: TestProvider;
  readonly encryptAads: Uint8Array[] = [];
  readonly decryptAads: Uint8Array[] = [];

  constructor(algorithm: AeadAlgorithm = AeadAlgorithm.Aes256Gcm) {
    this.provider = new TestProvider(algorithm);
  }

  get algorithm(): AeadAlgorithm {
    return this.provider.algorithm;
  }

  encrypt(plaintext: Uint8Array, aad?: Uint8Array): Uint8Array {
    const value = new Uint8Array(this.valueBufferLength(plaintext.length));
    return value.subarray(0, this.encryptInto(plaintext, value, aad));
  }

  encryptInto(plaintext: Uint8Array, value: Uint8Array, aad?: Uint8Array): number {
    this.encryptAads.push(Uint8Array.from(aad ?? []));
    return this.provider.encrypt(plaintext, value, aad);
  }

  valueBufferLength(plaintextLength: number): number {
    return this.provider.valueBufferLength(plaintextLength);
  }

  decrypt(value: Uint8Array, result: Uint8Array, aad?: Uint8Array): number {
    this.decryptAads.push(Uint8Array.from(aad ?? []));
    return this.provider.decrypt(value, result, aad);
  }

  close(): Promise<void> {
    return this.provider.close();
  }
}

/** One request a RecordingFactory served. */
export interface FactoryRequest {
  kind: 'keyFile' | 'nativeEphemeral' | 'ephemeral';
  algorithm: AeadAlgorithm;
  serviceName?: string;
  keyFilePath?: string;
}

/**
 * A CryptoProviderFactory creating TestProviders, recording what it was asked for. Key files and
 * native ephemeral keys are TestProviders too: nothing here touches the file system.
 */
export class RecordingFactory implements CryptoProviderFactory {
  readonly created: TestProvider[] = [];
  readonly requests: FactoryRequest[] = [];
  ephemerals = 0;
  failNext: unknown;
  /** Called on each ephemeral creation (managed or native), before it returns. */
  onCreate: (() => void) | undefined;

  async openKeyFile(serviceName: string, keyFilePath: string, algorithm: AeadAlgorithm, signal?: AbortSignal): Promise<CryptoProvider> {
    signal?.throwIfAborted();
    return this.#record({ kind: 'keyFile', serviceName, keyFilePath, algorithm });
  }

  async createNativeEphemeral(serviceName: string, algorithm: AeadAlgorithm, signal?: AbortSignal): Promise<CryptoProvider> {
    signal?.throwIfAborted();
    this.ephemerals++;
    this.onCreate?.();
    return this.#record({ kind: 'nativeEphemeral', serviceName, algorithm });
  }

  createEphemeral(algorithm: AeadAlgorithm): CryptoProvider {
    this.ephemerals++;
    this.onCreate?.();
    return this.#record({ kind: 'ephemeral', algorithm });
  }

  #record(request: FactoryRequest): TestProvider {
    if (this.failNext !== undefined) {
      const error = this.failNext;
      this.failNext = undefined;
      throw error;
    }
    const provider = new TestProvider(request.algorithm);
    this.created.push(provider);
    this.requests.push(request);
    return provider;
  }
}
