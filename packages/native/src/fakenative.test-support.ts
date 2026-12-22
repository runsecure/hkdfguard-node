import { aeadMaxPlaintextLength, aeadValueLength } from '@runsecure/hkdfguard-abstractions';
import { NativeCapabilities, Status, type NativeCallResult } from '@runsecure/hkdfguard-native-interop';
import type { NativeAead } from './nativeaead.js';

/** Which native call a {@link FakeNative} call was. */
export type FakeCallKind =
  | 'encrypt' | 'decrypt' | 'encryptAsync'
  | 'generateAndWrapDek' | 'encryptWrapped' | 'decryptWrapped' | 'encryptWrappedAsync' | 'releaseWrappedKey'
  | 'openSecretFile' | 'unwrapSecret';

/** One call a {@link FakeNative} received, with copies of what it was handed. */
export interface FakeCall {
  kind: FakeCallKind;
  service: string;
  keyFilePath?: string;
  payload?: Uint8Array;
  algorithm?: number;
  aad?: string;
  secretName?: string;
  plaintextLength?: number;
}

/** What a scripted call answers: a status, or a status and a `written` of the test's choosing. */
export type FakeAnswer = number | NativeCallResult;

/**
 * A stand-in for the native library, for unit tests. Values are base64 of
 * [12 zero bytes | plaintext ^ 0x5a | a 16-byte tag over the key, algorithm, AAD and plaintext], so
 * a value decrypts only under the key, algorithm and AAD it was made with, and any change fails
 * with ciphertextAuthFailed - which is all the provider needs of the real AEAD.
 *
 * `answers` scripts a call kind's next answers, in order, in place of the simulation; `describe`
 * answers "fake description of <status>", or throws when `describeThrows` is set.
 */
export class FakeNative implements NativeAead {
  capabilities: number = NativeCapabilities.aead | NativeCapabilities.wrapped | NativeCapabilities.hardening;
  readonly calls: FakeCall[] = [];
  readonly answers = new Map<FakeCallKind, FakeAnswer[]>();
  describeThrows = false;
  /** Thrown by releaseWrappedKey, when set. */
  releaseThrows: Error | undefined;
  /** Run inside each synchronous encrypt and decrypt, before it answers: a reentrant close, say. */
  during: (() => void) | undefined;
  #nextPayload = 1;
  /**
   * Protected-secret files: path -> the service and secret name the secret was protected under, and
   * its bytes. openSecretFile hands back the path as the "payload"; unwrapSecret answers with the
   * bytes when the service and name match, payloadAuthFailed when they don't.
   */
  readonly secretFiles = new Map<string, { service: string; name: string; secret: Uint8Array }>();

  /** Scripts the next answers of `kind`. */
  answer(kind: FakeCallKind, ...answers: FakeAnswer[]): this {
    this.answers.set(kind, [...(this.answers.get(kind) ?? []), ...answers]);
    return this;
  }

  callsOf(kind: FakeCallKind): FakeCall[] {
    return this.calls.filter((c) => c.kind === kind);
  }

  #scripted(kind: FakeCallKind): NativeCallResult | undefined {
    const queue = this.answers.get(kind);
    const next = queue?.shift();
    if (next === undefined) return undefined;
    return typeof next === 'number' ? [next, 0] : next;
  }

  encrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): NativeCallResult {
    this.calls.push({ kind: 'encrypt', service, keyFilePath, algorithm, aad: text(aad), plaintextLength: plaintext.length });
    this.during?.();
    return this.#encrypt('encrypt', `file:${service}:${keyFilePath}`, algorithm, aad, plaintext, value);
  }

  decrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, value: Uint8Array, plaintext: Uint8Array): NativeCallResult {
    this.calls.push({ kind: 'decrypt', service, keyFilePath, algorithm, aad: text(aad) });
    this.during?.();
    return this.#decrypt('decrypt', `file:${service}:${keyFilePath}`, algorithm, aad, value, plaintext);
  }

  async encryptAsync(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult> {
    this.calls.push({ kind: 'encryptAsync', service, keyFilePath, algorithm, aad: text(aad), plaintextLength: plaintext.length });
    await Promise.resolve();
    return this.#encrypt('encryptAsync', `file:${service}:${keyFilePath}`, algorithm, aad, plaintext, value);
  }

  async generateAndWrapDek(service: string, payload: Uint8Array): Promise<NativeCallResult> {
    this.calls.push({ kind: 'generateAndWrapDek', service });
    await Promise.resolve();
    const scripted = this.#scripted('generateAndWrapDek');
    if (scripted !== undefined) return scripted;
    const length = 100;
    const id = this.#nextPayload++;
    for (let i = 0; i < length; i++) payload[i] = (id + i) % 255 + 1;
    return [Status.ok, length];
  }

  encryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): NativeCallResult {
    this.calls.push({ kind: 'encryptWrapped', service, payload: payload.slice(), algorithm, aad: text(aad), plaintextLength: plaintext.length });
    this.during?.();
    return this.#encrypt('encryptWrapped', `wrapped:${service}:${hex(payload)}`, algorithm, aad, plaintext, value);
  }

  decryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, value: Uint8Array, plaintext: Uint8Array): NativeCallResult {
    this.calls.push({ kind: 'decryptWrapped', service, payload: payload.slice(), algorithm, aad: text(aad) });
    this.during?.();
    return this.#decrypt('decryptWrapped', `wrapped:${service}:${hex(payload)}`, algorithm, aad, value, plaintext);
  }

  async encryptWrappedAsync(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult> {
    this.calls.push({ kind: 'encryptWrappedAsync', service, payload: payload.slice(), algorithm, aad: text(aad), plaintextLength: plaintext.length });
    await Promise.resolve();
    return this.#encrypt('encryptWrappedAsync', `wrapped:${service}:${hex(payload)}`, algorithm, aad, plaintext, value);
  }

  async releaseWrappedKey(service: string, payload: Uint8Array): Promise<number> {
    this.calls.push({ kind: 'releaseWrappedKey', service, payload: payload.slice() });
    await Promise.resolve();
    if (this.releaseThrows !== undefined) throw this.releaseThrows;
    return this.#scripted('releaseWrappedKey')?.[0] ?? Status.ok;
  }

  openSecretFile(path: string, wrapped: Uint8Array): NativeCallResult {
    this.calls.push({ kind: 'openSecretFile', service: '', keyFilePath: path });
    const scripted = this.#scripted('openSecretFile');
    if (scripted !== undefined) {
      if (scripted[0] !== Status.ok) wrapped.fill(0);
      return scripted;
    }
    if (!this.secretFiles.has(path)) return [Status.fileNotFound, 0];
    const payload = Buffer.from(path);
    wrapped.set(payload);
    return [Status.ok, payload.length];
  }

  unwrapSecret(service: string, secretName: string, wrapped: Uint8Array, secret: Uint8Array): NativeCallResult {
    this.calls.push({ kind: 'unwrapSecret', service, secretName, payload: wrapped.slice() });
    const scripted = this.#scripted('unwrapSecret');
    if (scripted !== undefined) {
      if (scripted[0] !== Status.ok) secret.fill(0);
      return scripted;
    }
    const file = this.secretFiles.get(Buffer.from(wrapped).toString());
    if (file === undefined || file.service !== service || file.name !== secretName) {
      secret.fill(0);
      return [Status.payloadAuthFailed, 0];
    }
    secret.set(file.secret);
    return [Status.ok, file.secret.length];
  }

  describe(status: number): string | undefined {
    if (this.describeThrows) throw new Error('describe failed');
    return `fake description of ${status}`;
  }

  #encrypt(kind: FakeCallKind, key: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): NativeCallResult {
    const scripted = this.#scripted(kind);
    if (scripted !== undefined) {
      if (scripted[0] !== Status.ok) value.fill(0);
      return scripted;
    }
    const sealed = new Uint8Array(12 + plaintext.length + 16);
    for (let i = 0; i < plaintext.length; i++) sealed[12 + i] = plaintext[i]! ^ 0x5a;
    sealed.set(tag(key, algorithm, aad, plaintext), 12 + plaintext.length);
    const encoded = Buffer.from(sealed).toString('base64');
    const length = aeadValueLength(plaintext.length);
    if (encoded.length !== length || value.length < length + 1) throw new Error('fake: value buffer too small');
    value.set(Buffer.from(encoded, 'latin1'));
    value[length] = 0;
    return [Status.ok, length];
  }

  #decrypt(kind: FakeCallKind, key: string, algorithm: number, aad: Uint8Array | undefined, value: Uint8Array, plaintext: Uint8Array): NativeCallResult {
    const scripted = this.#scripted(kind);
    if (scripted !== undefined) {
      if (scripted[0] !== Status.ok) plaintext.fill(0);
      return scripted;
    }
    const sealed = Buffer.from(Buffer.from(value).toString('latin1'), 'base64');
    const length = sealed.length - 28;
    if (length < 0 || length > aeadMaxPlaintextLength(value.length)) return [Status.ciphertextMalformed, 0];
    const opened = new Uint8Array(length);
    for (let i = 0; i < length; i++) opened[i] = sealed[12 + i]! ^ 0x5a;
    if (!Buffer.from(tag(key, algorithm, aad, opened)).equals(sealed.subarray(12 + length))) {
      plaintext.fill(0);
      return [Status.ciphertextAuthFailed, 0];
    }
    plaintext.set(opened);
    return [Status.ok, length];
  }
}

function text(bytes: Uint8Array | undefined): string {
  return Buffer.from(bytes ?? new Uint8Array(0)).toString('utf8');
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

// Not a MAC: a checksum that changes with every input, which is all the fake needs.
function tag(key: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array): Uint8Array {
  const out = new Uint8Array(16);
  const feed = [...Buffer.from(`${key}|${algorithm}|`), ...(aad ?? []), 0xff, ...plaintext];
  let h = 2166136261;
  feed.forEach((b, i) => {
    h = Math.imul(h ^ b, 16777619) >>> 0;
    out[i % 16] = (out[i % 16]! + (h & 0xff)) & 0xff;
  });
  for (let i = 0; i < 16; i++) {
    h = Math.imul(h ^ i, 16777619) >>> 0;
    out[i] = (out[i]! ^ (h & 0xff)) & 0xff;
  }
  return out;
}
