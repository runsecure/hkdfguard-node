import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  AeadAlgorithm, aeadMaxPlaintextLength, aeadValueLength, AuthenticationFailedError, ClosedError, EncryptionLimitReachedError, InvalidArgumentError,
  isZero, KeyAccessSuspendedError,
} from '@runsecure/hkdfguard-abstractions';
import { AEAD_MAX_PLAINTEXT_LENGTH, KeyFileRefusedError, NativeContractError, Status } from '@runsecure/hkdfguard-native-interop';
import { capturingLogger } from '@runsecure/hkdfguard-test-support';
import { NativeKeyError } from './errors.js';
import { factoryForTests } from './factory.js';
import { FakeNative } from './fakenative.test-support.js';
import { NativeCryptoProvider, payloadIsZeroedForTests, RELEASE_OPERATION } from './provider.js';
import type { Logger } from '@runsecure/hkdfguard-diagnostics';

const SERVICE = 'com.hkdfguard.unit.native';
const ROOT = process.platform === 'win32' ? 'C:\\keys\\' : '/keys/';
let counter = 0;

type Kind = 'key file' | 'native ephemeral key';
const KINDS: Kind[] = ['key file', 'native ephemeral key'];

async function open(kind: Kind, native = new FakeNative(), algorithm: AeadAlgorithm = AeadAlgorithm.Aes256Gcm, logger?: Logger): Promise<NativeCryptoProvider> {
  const factory = factoryForTests(native, logger);
  const provider = kind === 'key file'
    ? await factory.openKeyFile(SERVICE, `${ROOT}provider-${process.pid}-${++counter}.key`, algorithm)
    : await factory.createNativeEphemeral(SERVICE, algorithm);
  native.calls.length = 0;
  return provider as NativeCryptoProvider;
}

const bytes = (text: string): Uint8Array => new Uint8Array(Buffer.from(text));

function encrypt(provider: NativeCryptoProvider, text: string, aad?: string): Uint8Array {
  const plaintext = bytes(text);
  const value = new Uint8Array(provider.valueBufferLength(plaintext.length));
  const written = provider.encrypt(plaintext, value, aad === undefined ? undefined : bytes(aad));
  return value.subarray(0, written);
}

function decrypt(provider: NativeCryptoProvider, value: Uint8Array, aad?: string): string {
  const result = new Uint8Array(provider.maxPlaintextLength(value.length));
  const written = provider.decrypt(value, result, aad === undefined ? undefined : bytes(aad));
  return Buffer.from(result.subarray(0, written)).toString();
}

for (const kind of KINDS) {
  describe(`NativeCryptoProvider over a ${kind}`, () => {
    const encryptKind = kind === 'key file' ? 'encrypt' : 'encryptWrapped';
    const decryptKind = kind === 'key file' ? 'decrypt' : 'decryptWrapped';

    it('round-trips through the value form, under its AAD and algorithm', async () => {
      const native = new FakeNative();
      const provider = await open(kind, native, AeadAlgorithm.ChaCha20Poly1305);
      for (const text of ['', 'a', 'thirty-one bytes of plaintext..', 'x'.repeat(1000)]) {
        const value = encrypt(provider, text, 'purpose');
        assert.equal(value.length, aeadValueLength(Buffer.byteLength(text)));
        assert.match(Buffer.from(value).toString('latin1'), /^[A-Za-z0-9+/]+=*$/);
        assert.equal(decrypt(provider, value, 'purpose'), text);
      }
      assert.ok(native.calls.every((c) => c.kind === encryptKind || c.kind === decryptKind));
      assert.ok(native.calls.every((c) => c.algorithm === AeadAlgorithm.ChaCha20Poly1305 && c.service === SERVICE));
    });

    it('asks for one more byte than the value, for the NUL, and bounds the plaintext as the value form does', async () => {
      const provider = await open(kind);
      assert.equal(provider.valueBufferLength(0), 41);
      assert.equal(provider.valueBufferLength(32), aeadValueLength(32) + 1);
      for (const length of [40, 44, aeadValueLength(100)]) assert.equal(provider.maxPlaintextLength(length), aeadMaxPlaintextLength(length));
    });

    it('zeroes the plaintext on success and on every failure', async () => {
      const native = new FakeNative();
      const provider = await open(kind, native);

      let plaintext = bytes('secret');
      provider.encrypt(plaintext, new Uint8Array(provider.valueBufferLength(6)));
      assert.ok(isZero(plaintext));

      plaintext = bytes('secret');
      assert.throws(() => provider.encrypt(plaintext, new Uint8Array(aeadValueLength(6))), InvalidArgumentError);
      assert.ok(isZero(plaintext));

      native.answer(encryptKind, Status.kekAccessDenied);
      plaintext = bytes('secret');
      assert.throws(() => provider.encrypt(plaintext, new Uint8Array(provider.valueBufferLength(6))), NativeKeyError);
      assert.ok(isZero(plaintext));

      await provider.close();
      plaintext = bytes('secret');
      assert.throws(() => provider.encrypt(plaintext, new Uint8Array(provider.valueBufferLength(6))), ClosedError);
      assert.ok(isZero(plaintext));
    });

    it('refuses a plaintext over the native maximum before calling the library', async () => {
      const native = new FakeNative();
      const provider = await open(kind, native);
      let zeroed = false;
      const huge = { length: AEAD_MAX_PLAINTEXT_LENGTH + 1, fill: () => { zeroed = true; } } as unknown as Uint8Array;
      assert.throws(() => provider.encrypt(huge, new Uint8Array(41)), { code: 'ERR_HKDFGUARD_INVALID_ARGUMENT', message: /over the native maximum of 1610612705/ });
      assert.equal(zeroed, true);
      assert.deepEqual(native.calls, []);
    });

    it('refuses a value buffer without room for the NUL before calling the library', async () => {
      const native = new FakeNative();
      const provider = await open(kind, native);
      assert.throws(() => provider.encrypt(bytes('abc'), new Uint8Array(aeadValueLength(3))),
        { message: `The value buffer holds 44 bytes; encrypting 3 bytes needs 45, with the NUL.` });
      assert.deepEqual(native.calls, []);
    });

    it('zeroes the value and throws when the library reports writing other than the value length', async () => {
      const native = new FakeNative().answer(encryptKind, [Status.ok, 43]);
      const provider = await open(kind, native);
      const value = new Uint8Array(provider.valueBufferLength(3)).fill(0x41);
      assert.throws(() => provider.encrypt(bytes('abc'), value), (error: unknown) =>
        error instanceof NativeContractError && /reported writing 43 characters, not the 44 a value of 3 bytes takes/.test(error.message));
      assert.ok(isZero(value));
    });

    it('refuses what can not be a value, or a result buffer too small, before calling the library', async () => {
      const native = new FakeNative();
      const provider = await open(kind, native);
      const result = new Uint8Array(100);
      assert.throws(() => provider.decrypt(new Uint8Array(36), result), { message: /36 characters: a value's length is a multiple of 4, and at least 40/ });
      assert.throws(() => provider.decrypt(new Uint8Array(42), result), InvalidArgumentError);
      assert.throws(() => provider.decrypt(new Uint8Array(48), new Uint8Array(7)), { message: 'The result buffer holds 7 bytes; a value of 48 characters needs 8.' });
      assert.deepEqual(native.calls, []);
    });

    it('refuses a changed value, another AAD or another algorithm as AuthenticationFailedError, zeroing the result', async () => {
      const native = new FakeNative();
      const provider = await open(kind, native, AeadAlgorithm.ChaCha20Poly1305);
      const value = encrypt(provider, 'hello world', 'purpose');
      const result = new Uint8Array(provider.maxPlaintextLength(value.length)).fill(0x41);
      assert.throws(() => provider.decrypt(value, result, bytes('other')), (error: unknown) =>
        error instanceof AuthenticationFailedError && error.message.includes('(ChaCha20Poly1305)') && !error.message.includes('hello'));
      assert.ok(isZero(result));

      const changed = value.slice();
      changed[20] = changed[20] === 0x41 ? 0x42 : 0x41;
      assert.throws(() => provider.decrypt(changed, result, bytes('purpose')), AuthenticationFailedError);
    });

    it('zeroes the result on every failure, whatever it held before', async () => {
      const native = new FakeNative();
      const provider = await open(kind, native);
      const result = new Uint8Array(8).fill(0x41);
      assert.throws(() => provider.decrypt(new Uint8Array(36), result), InvalidArgumentError);
      assert.ok(isZero(result));
      native.answer(decryptKind, Status.kekAccessDenied);
      result.fill(0x41);
      assert.throws(() => provider.decrypt(new Uint8Array(48).fill(0x41), result), NativeKeyError);
      assert.ok(isZero(result));
    });

    it('refuses a plaintext that overlaps the value buffer, before calling the library', async () => {
      const native = new FakeNative();
      const provider = await open(kind, native);
      const buffer = new Uint8Array(200).fill(0x41);
      const plaintext = buffer.subarray(0, 6);
      assert.throws(() => provider.encrypt(plaintext, buffer.subarray(3)), { message: /plaintext and the value buffer overlap/ });
      assert.deepEqual(native.calls, []);
      // Past every byte the value takes: no overlap.
      provider.encrypt(buffer.subarray(150, 156), buffer.subarray(0, provider.valueBufferLength(6)));
    });

    it('zeroes the result and throws when the library reports more plaintext than the value holds', async () => {
      const native = new FakeNative().answer(decryptKind, [Status.ok, 9]);
      const provider = await open(kind, native);
      const result = new Uint8Array(8).fill(0x41);
      assert.throws(() => provider.decrypt(new Uint8Array(48).fill(0x41), result), (error: unknown) =>
        error instanceof NativeContractError && /reported 9 bytes of plaintext, outside the 0-8/.test(error.message));
      assert.ok(isZero(result));
    });

    it('maps the policy statuses: suspended, limits, expiry', async () => {
      const native = new FakeNative();
      const provider = await open(kind, native);
      const attempt = (): unknown => {
        try {
          provider.encrypt(bytes('x'), new Uint8Array(provider.valueBufferLength(1)));
        } catch (error) {
          return error;
        }
        return undefined;
      };
      native.answer(encryptKind, Status.sessionSuspended, Status.encryptionLimitReached, Status.keyRotationRequired, Status.payloadExpired);
      assert.ok(attempt() instanceof KeyAccessSuspendedError);
      assert.ok(attempt() instanceof EncryptionLimitReachedError);
      const rotation = attempt();
      assert.ok(rotation instanceof EncryptionLimitReachedError);
      assert.match(rotation.message, /encrypt_max_age_seconds|PayloadEncryptMaxAgeSeconds/);
      const expired = attempt();
      assert.ok(expired instanceof NativeKeyError && expired.status === Status.payloadExpired);
    });

    it('wraps a file status from a reopen in a NativeKeyError, with the file error as its cause', async () => {
      const native = new FakeNative().answer(decryptKind, Status.fileNotFound);
      const provider = await open(kind, native);
      const value = encrypt(provider, 'abc');
      assert.throws(() => decrypt(provider, value), (error: unknown) => {
        assert.ok(error instanceof NativeKeyError);
        assert.match(error.message, /could not be reopened\. .*was not found/);
        assert.ok(error.cause instanceof KeyFileRefusedError);
        assert.equal((error.cause as KeyFileRefusedError).code, 'ENOENT');
        return true;
      });
    });

    it('logs each state change once, never per call, and resumption after a suspension', async () => {
      const { logger, entries, withEventId } = capturingLogger();
      const native = new FakeNative();
      const provider = await open(kind, native, AeadAlgorithm.Aes256Gcm, logger);
      const attempt = (): void => {
        try {
          provider.encrypt(bytes('x'), new Uint8Array(provider.valueBufferLength(1)));
        } catch {
          // counted by the log
        }
      };

      native.answer(encryptKind, Status.sessionSuspended, Status.sessionSuspended);
      attempt();
      attempt();
      assert.equal(withEventId(15).length, 1);
      assert.equal(withEventId(15)[0]!.attributes['log.level'], 'critical');
      attempt();
      attempt();
      assert.equal(withEventId(16).length, 1);
      native.answer(encryptKind, Status.sessionSuspended);
      attempt();
      assert.equal(withEventId(15).length, 2);

      native.answer(encryptKind, Status.encryptionLimitReached, Status.encryptionLimitReached,
        Status.keyRotationRequired, Status.keyRotationRequired, Status.payloadExpired, Status.payloadExpired);
      for (let i = 0; i < 6; i++) attempt();
      assert.equal(withEventId(17).length, 1);
      assert.equal(withEventId(18).length, 1);
      assert.equal(withEventId(19).length, 1);
      assert.match(withEventId(18)[0]!.message, kind === 'key file' ? /Deploy a new key file at a higher version\./ : /The ring rotates to a new ephemeral key\./);

      const key = kind === 'key file' ? /^Key file '.*' of service 'com\.hkdfguard\.unit\.native'$/ : /^The native ephemeral key of service 'com\.hkdfguard\.unit\.native'$/;
      for (const entry of entries) assert.match(String(entry.attributes['hkdfguard.key']), key);
    });

    it('lets no logger failure replace the error a call throws, or fail a call that succeeded', async () => {
      const throwing = { error: () => { throw new Error('logger'); }, info: () => { throw new Error('logger'); } };
      const native = new FakeNative().answer(encryptKind, Status.sessionSuspended);
      const provider = await open(kind, native, AeadAlgorithm.Aes256Gcm, throwing);
      assert.throws(() => encrypt(provider, 'x'), KeyAccessSuspendedError);
      assert.equal(decrypt(provider, encrypt(provider, 'x')), 'x');
    });

    it('throws ClosedError once closed', async () => {
      const provider = await open(kind);
      const value = encrypt(provider, 'abc');
      await provider.close();
      await provider.close();
      assert.throws(() => decrypt(provider, value), ClosedError);
      assert.throws(() => encrypt(provider, 'abc'), ClosedError);
    });
  });
}

describe('NativeCryptoProvider over a key file, closed', () => {
  it('leaves the session to the library: nothing native is called', async () => {
    const native = new FakeNative();
    const provider = await open('key file', native);
    await provider.close();
    assert.deepEqual(native.calls, []);
  });
});

describe('NativeCryptoProvider over a native ephemeral key, closed', () => {
  it('releases the session once, off the event loop, and zeroes the payload', async () => {
    const native = new FakeNative();
    const provider = await open('native ephemeral key', native);
    encrypt(provider, 'abc');
    const used = native.calls[0]!.payload!;

    const closing = provider.close();
    const again = provider.close();
    await closing;
    await again;
    const releases = native.callsOf('releaseWrappedKey');
    assert.equal(releases.length, 1);
    assert.deepEqual(releases[0]!.payload, used);
    assert.equal(releases[0]!.service, SERVICE);
    assert.equal(payloadIsZeroedForTests(provider), true);
  });

  it('logs a refused release, and still zeroes the payload', async () => {
    const { logger, withEventId } = capturingLogger();
    const native = new FakeNative().answer('releaseWrappedKey', Status.kekAccessDenied);
    const provider = await open('native ephemeral key', native, AeadAlgorithm.Aes256Gcm, logger);
    await provider.close();
    const failed = withEventId(2);
    assert.equal(failed.length, 1);
    assert.ok(Object.values(failed[0]!.attributes).includes(RELEASE_OPERATION));
    assert.ok(failed[0]!.attributes.error instanceof NativeKeyError);
    assert.equal(payloadIsZeroedForTests(provider), true);
  });

  it('logs a release that throws, and still zeroes the payload', async () => {
    const { logger, withEventId } = capturingLogger();
    const native = new FakeNative();
    native.releaseThrows = new Error('the library went away');
    const provider = await open('native ephemeral key', native, AeadAlgorithm.Aes256Gcm, logger);
    await provider.close();
    assert.equal(withEventId(2)[0]!.attributes.error, native.releaseThrows);
    assert.equal(payloadIsZeroedForTests(provider), true);
  });

  it('waits for a call in flight - closed from inside it - before releasing', async () => {
    const native = new FakeNative();
    const provider = await open('native ephemeral key', native);
    let closing: Promise<void> | undefined;
    native.during = () => {
      native.during = undefined;
      closing = provider.close();
      assert.equal(native.callsOf('releaseWrappedKey').length, 0);
      assert.equal(payloadIsZeroedForTests(provider), false);
    };
    encrypt(provider, 'abc');
    await closing;
    await provider.close();
    assert.equal(native.callsOf('releaseWrappedKey').length, 1);
    assert.equal(payloadIsZeroedForTests(provider), true);
  });
});

describe('NativeCryptoProvider construction', () => {
  it('is created only by the factory', () => {
    const Constructor = NativeCryptoProvider as unknown as new (token: symbol, internals: object) => unknown;
    assert.throws(() => new Constructor(Symbol('NativeCryptoProvider'), {}), TypeError);
  });
});
