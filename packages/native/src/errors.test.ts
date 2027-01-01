import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  AeadAlgorithm, AuthenticationFailedError, EncryptionLimitReachedError, KeyAccessSuspendedError, UnsupportedPlatformError,
} from '@runsecure/hkdfguard-abstractions';
import { KeyFileRefusedError, Status } from '@runsecure/hkdfguard-native-interop';
import { mapNativeStatus, nativeDetail, NativeKeyError, NativeKeyIdentity, policySetting, WINDOWS_WORKING_SET_ADVICE } from './errors.js';
import { FakeNative } from './fakenative.test-support.js';

const SERVICE = 'com.hkdfguard.unit.native';
const KEY_FILE = new NativeKeyIdentity(SERVICE, '/keys/a.key', AeadAlgorithm.Aes256Gcm);
const EPHEMERAL = new NativeKeyIdentity(SERVICE, undefined, AeadAlgorithm.ChaCha20Poly1305);
const native = new FakeNative();

describe('NativeKeyIdentity', () => {
  it('names the service and the key file, native ephemeral key or protected-secret file', () => {
    assert.equal(String(KEY_FILE), `Key file '/keys/a.key' of service '${SERVICE}'`);
    assert.equal(String(EPHEMERAL), `The native ephemeral key of service '${SERVICE}'`);
    assert.equal(String(NativeKeyIdentity.forSecret(SERVICE, '/secrets/db', 'password')),
      `Protected-secret file '/secrets/db' (secret 'password') of service '${SERVICE}'`);
  });
});

describe('nativeDetail', () => {
  it("adds the status's name and number to the library's description", () => {
    assert.equal(nativeDetail(Status.kekNotFound, native), 'fake description of -17 (native status kekNotFound, -17)');
    assert.equal(nativeDetail(-7, native), 'fake description of -7 (native status unknown, -7)');
  });

  it('gives the name and number alone when describing throws', () => {
    const throwing = new FakeNative();
    throwing.describeThrows = true;
    assert.equal(nativeDetail(Status.kekNotFound, throwing), '(native status kekNotFound, -17)');
    assert.ok(mapNativeStatus(Status.kekNotFound, 'open', KEY_FILE, throwing) instanceof NativeKeyError);
  });
});

describe('mapNativeStatus', () => {
  const expectations: [string, number, (error: Error, phase: 'open' | 'encrypt') => boolean][] = [
    ['sessionSuspended', Status.sessionSuspended, (e) => e instanceof KeyAccessSuspendedError && /Key access is suspended: the native library could not refresh Key file/.test(e.message)],
    ['encryptionLimitReached', Status.encryptionLimitReached, (e) => e instanceof EncryptionLimitReachedError && /still decrypt/.test(e.message)],
    ['keyRotationRequired', Status.keyRotationRequired, (e) => e instanceof EncryptionLimitReachedError && /no longer encrypts/.test(e.message)],
    ['ciphertextAuthFailed', Status.ciphertextAuthFailed, (e) => e instanceof AuthenticationFailedError && e.message.endsWith('(Aes256Gcm).')],
    ['notSupported', Status.notSupported, (e) => e instanceof UnsupportedPlatformError && /lacks the functions/.test(e.message)],
    ['algorithmUnsupported', Status.algorithmUnsupported, (e, phase) => (phase === 'open' ? e instanceof UnsupportedPlatformError : e instanceof NativeKeyError) && /can't use Aes256Gcm/.test(e.message)],
    ['payloadExpired', Status.payloadExpired, (e) => e instanceof NativeKeyError && /dated in the future/.test(e.message)],
    ['payloadAuthFailed', Status.payloadAuthFailed, (e) => e instanceof NativeKeyError && /failed authentication under the service's KEK/.test(e.message)],
    ['payloadMalformed', Status.payloadMalformed, (e) => e instanceof NativeKeyError && /refused the wrapped DEK/.test(e.message)],
    ['payloadUnsupported', Status.payloadUnsupported, (e) => e instanceof NativeKeyError && /refused the wrapped DEK/.test(e.message)],
    ['kekFingerprintMismatch', Status.kekFingerprintMismatch, (e) => e instanceof NativeKeyError && /refused the wrapped DEK/.test(e.message)],
    ['kekNotFound', Status.kekNotFound, (e) => e instanceof NativeKeyError && /hkdfguard provision/.test(e.message)],
    ['kekAccessDenied', Status.kekAccessDenied, (e) => e instanceof NativeKeyError && /may not use the KEK of service/.test(e.message)],
    ['ciphertextMalformed', Status.ciphertextMalformed, (e) => e instanceof NativeKeyError && /this is a bug\./.test(e.message)],
    ['invalidArgument', Status.invalidArgument, (e) => e instanceof NativeKeyError && /bug in the binding/.test(e.message)],
    ['bufferTooSmall', Status.bufferTooSmall, (e) => e instanceof NativeKeyError && /bug in the binding/.test(e.message)],
    ['providerError', Status.providerError, (e) => e instanceof NativeKeyError && /the native library failed\./.test(e.message)],
  ];
  for (const [name, status, check] of expectations) {
    it(`maps ${name}`, () => {
      for (const phase of ['open', 'encrypt'] as const) {
        const error = mapNativeStatus(status, phase, KEY_FILE, native);
        assert.ok(check(error, phase), `${phase}: ${error.name}: ${error.message}`);
        if (error instanceof NativeKeyError) assert.equal(error.status, status);
        assert.ok(error.message.startsWith(String(KEY_FILE)) || error.message.includes(String(KEY_FILE)), error.message);
      }
    });
  }

  it('keeps a file status a KeyFileRefusedError while opening, and wraps it during a call', () => {
    const opening = mapNativeStatus(Status.fileUntrusted, 'open', KEY_FILE, native);
    assert.ok(opening instanceof KeyFileRefusedError);
    assert.equal(opening.code, 'EACCES');
    const calling = mapNativeStatus(Status.fileUntrusted, 'decrypt', KEY_FILE, native);
    assert.ok(calling instanceof NativeKeyError);
    assert.equal(calling.status, Status.fileUntrusted);
    assert.ok(calling.cause instanceof KeyFileRefusedError);
    assert.equal(calling.message, `${KEY_FILE} could not be reopened. ${opening.message}`);
  });

  it("names the policy's session limit for the kind of key", () => {
    assert.match(mapNativeStatus(Status.sessionLimitReached, 'open', KEY_FILE, native, 'linux').message, /\[session\] max_sessions is reached/);
    assert.match(mapNativeStatus(Status.sessionLimitReached, 'open', EPHEMERAL, native, 'linux').message, /\[session\] max_wrapped_sessions is reached/);
    assert.match(mapNativeStatus(Status.sessionLimitReached, 'open', KEY_FILE, native, 'darwin').message, /SessionMaxSessions is reached/);
    assert.match(mapNativeStatus(Status.sessionLimitReached, 'open', EPHEMERAL, native, 'win32').message, /SessionMaxWrappedSessions is reached/);
  });

  it("names this platform's memory settings, with the working set advice on Windows", () => {
    assert.match(mapNativeStatus(Status.memoryProtectionFailed, 'open', KEY_FILE, native, 'linux').message, /require_locked_memory \/ use_secretmem demand\. fake/);
    assert.match(mapNativeStatus(Status.memoryProtectionFailed, 'open', KEY_FILE, native, 'darwin').message, /SessionRequireLockedMemory demand\. fake/);
    const windows = mapNativeStatus(Status.memoryProtectionFailed, 'open', KEY_FILE, native, 'win32').message;
    assert.ok(windows.includes(`SessionRequireLockedMemory / SessionUseVbsEnclave demand.${WINDOWS_WORKING_SET_ADVICE} fake`), windows);
  });

  it("names this platform's payload age settings", () => {
    assert.match(mapNativeStatus(Status.keyRotationRequired, 'encrypt', KEY_FILE, native, 'linux').message, /\[payloads\] encrypt_max_age_seconds/);
    assert.match(mapNativeStatus(Status.keyRotationRequired, 'encrypt', KEY_FILE, native, 'win32').message, /PayloadEncryptMaxAgeSeconds/);
    assert.match(mapNativeStatus(Status.payloadExpired, 'encrypt', KEY_FILE, native, 'linux').message, /\[payloads\] max_age_seconds/);
    assert.match(mapNativeStatus(Status.payloadExpired, 'encrypt', KEY_FILE, native, 'darwin').message, /PayloadMaxAgeSeconds/);
  });

  it('calls a protected-secret file by its kind', () => {
    const secret = NativeKeyIdentity.forSecret(SERVICE, '/secrets/db', 'password');
    assert.match(mapNativeStatus(Status.fileMalformed, 'open', secret, native).message, /the protected-secret file is not a valid protected-secret file/);
  });
});

describe('policySetting', () => {
  it("picks this platform's spelling", () => {
    assert.equal(policySetting('l', 'm', 'w', 'linux'), 'l');
    assert.equal(policySetting('l', 'm', 'w', 'darwin'), 'm');
    assert.equal(policySetting('l', 'm', 'w', 'win32'), 'w');
    assert.equal(policySetting('l', 'm', undefined, 'win32'), 'm');
  });
});
