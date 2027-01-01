import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AeadAlgorithm, UnsupportedPlatformError } from '@runsecure/hkdfguard-abstractions';
import { InMemoryCryptoProvider } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { INVALID_KEY_FILE, KeyFileRefusedError, NativeCapabilities, NativeContractError, Status, WRAPPED_MAX_LENGTH } from '@runsecure/hkdfguard-native-interop';
import { NativeKeyError, OUTSIDE_ROOTS_ADVICE } from './errors.js';
import { factoryForTests, isFullyQualified, NativeCryptoProviderFactory } from './factory.js';
import { FakeNative } from './fakenative.test-support.js';
import { NativeCryptoProvider, payloadIsZeroedForTests } from './provider.js';

const SERVICE = 'com.hkdfguard.unit.native';
const ROOT = process.platform === 'win32' ? 'C:\\keys\\' : '/keys/';
let counter = 0;
/** A key file path no other test has used: the algorithm map is process-wide. */
function keyFile(): string {
  return `${ROOT}factory-${process.pid}-${++counter}.key`;
}

describe('NativeCryptoProviderFactory.openKeyFile', () => {
  it('opens the key with the empty-plaintext probe, off the event loop, under its AAD', async () => {
    const native = new FakeNative();
    const path = keyFile();
    const provider = await factoryForTests(native).openKeyFile(SERVICE, path, AeadAlgorithm.ChaCha20Poly1305);

    assert.ok(provider instanceof NativeCryptoProvider);
    assert.equal(provider.algorithm, AeadAlgorithm.ChaCha20Poly1305);
    assert.equal(provider.serviceName, SERVICE);
    assert.equal(provider.keyFilePath, path);
    assert.equal(provider.isWrapped, false);
    assert.deepEqual(native.calls, [{
      kind: 'encryptAsync', service: SERVICE, keyFilePath: path, algorithm: AeadAlgorithm.ChaCha20Poly1305,
      aad: 'HkdfGuard.Native:open', plaintextLength: 0,
    }]);
  });

  it('refuses a bad service name, algorithm or path before any native call', async () => {
    const native = new FakeNative();
    const factory = factoryForTests(native);
    await assert.rejects(factory.openKeyFile('', keyFile(), AeadAlgorithm.Aes256Gcm), { code: 'ERR_HKDFGUARD_INVALID_SERVICE_NAME' });
    await assert.rejects(factory.openKeyFile('bad name!', keyFile(), AeadAlgorithm.Aes256Gcm), { code: 'ERR_HKDFGUARD_INVALID_SERVICE_NAME' });
    await assert.rejects(factory.openKeyFile(SERVICE, keyFile(), 3 as AeadAlgorithm), { code: 'ERR_HKDFGUARD_INVALID_ALGORITHM' });
    await assert.rejects(factory.openKeyFile(SERVICE, '', AeadAlgorithm.Aes256Gcm), { code: 'ERR_HKDFGUARD_INVALID_ARGUMENT', message: /empty/ });
    await assert.rejects(factory.openKeyFile(SERVICE, `${ROOT}a\0b.key`, AeadAlgorithm.Aes256Gcm), { message: /NUL/ });
    await assert.rejects(factory.openKeyFile(SERVICE, 'keys/a.key', AeadAlgorithm.Aes256Gcm), { message: /'keys\/a\.key' is not fully qualified/ });
    assert.deepEqual(native.calls, []);
  });

  it('needs the library to encrypt and decrypt', async () => {
    const native = new FakeNative();
    native.capabilities = NativeCapabilities.hardening | NativeCapabilities.wrapped;
    await assert.rejects(factoryForTests(native).openKeyFile(SERVICE, keyFile(), AeadAlgorithm.Aes256Gcm),
      (error: unknown) => error instanceof UnsupportedPlatformError && /encrypt and decrypt: it is older than 0\.9\.4/.test(error.message));
    assert.deepEqual(native.calls, []);
  });

  it('lets an error loading the library through', async () => {
    const loadFailure = new Error('not installed');
    const native = new FakeNative();
    Object.defineProperty(native, 'capabilities', { get: () => { throw loadFailure; } });
    await assert.rejects(factoryForTests(native).openKeyFile(SERVICE, keyFile(), AeadAlgorithm.Aes256Gcm), loadFailure);
  });

  it('checks the signal before the native call', async () => {
    const native = new FakeNative();
    await assert.rejects(factoryForTests(native).openKeyFile(SERVICE, keyFile(), AeadAlgorithm.Aes256Gcm, AbortSignal.abort()), { name: 'AbortError' });
    assert.deepEqual(native.calls, []);
  });

  const fileCases: [string, number, string][] = [
    ['missing', Status.fileNotFound, 'ENOENT'],
    ['unreadable', Status.fileAccessDenied, 'EACCES'],
    ['untrusted', Status.fileUntrusted, 'EACCES'],
    ['outside the roots', Status.fileOutsideRoots, 'EACCES'],
    ['too short', Status.fileTooShort, INVALID_KEY_FILE],
    ['too long', Status.fileTooLong, INVALID_KEY_FILE],
    ['an unwrapped key', Status.filePlaintextKey, INVALID_KEY_FILE],
    ['malformed', Status.fileMalformed, INVALID_KEY_FILE],
    ['unreadable for I/O', Status.fileIo, 'EIO'],
  ];
  for (const [what, status, code] of fileCases) {
    it(`refuses a key file that is ${what} as KeyFileRefusedError ${code}, naming the service and file`, async () => {
      const native = new FakeNative().answer('encryptAsync', status);
      const path = keyFile();
      await assert.rejects(factoryForTests(native).openKeyFile(SERVICE, path, AeadAlgorithm.Aes256Gcm), (error: unknown) => {
        assert.ok(error instanceof KeyFileRefusedError);
        assert.equal(error.code, code);
        assert.equal(error.status, status);
        assert.equal(error.path, path);
        assert.ok(error.message.startsWith(`Key file '${path}' of service '${SERVICE}': `), error.message);
        assert.ok(error.message.endsWith(`fake description of ${status} (native status ${Object.entries(Status).find(([, c]) => c === status)![0]}, ${status})`), error.message);
        if (status === Status.fileOutsideRoots) assert.ok(error.message.includes(OUTSIDE_ROOTS_ADVICE));
        return true;
      });
    });
  }

  it('refuses an algorithm the library can not use as UnsupportedPlatformError', async () => {
    const native = new FakeNative().answer('encryptAsync', Status.algorithmUnsupported);
    await assert.rejects(factoryForTests(native).openKeyFile(SERVICE, keyFile(), AeadAlgorithm.ChaCha20Poly1305),
      (error: unknown) => error instanceof UnsupportedPlatformError && /can't use ChaCha20Poly1305/.test(error.message));
  });

  it('refuses a key with no KEK for its service as NativeKeyError', async () => {
    const native = new FakeNative().answer('encryptAsync', Status.kekNotFound);
    await assert.rejects(factoryForTests(native).openKeyFile(SERVICE, keyFile(), AeadAlgorithm.Aes256Gcm), (error: unknown) =>
      error instanceof NativeKeyError && error.status === Status.kekNotFound && error.code === 'ERR_HKDFGUARD_NATIVE_KEY'
      && error.message.includes(`no KEK is provisioned for service '${SERVICE}'`));
  });

  it('opens a key file under one algorithm only, for the life of the process', async () => {
    const factory = factoryForTests(new FakeNative());
    const path = keyFile();
    await factory.openKeyFile(SERVICE, path, AeadAlgorithm.Aes256Gcm);
    await factory.openKeyFile(SERVICE, path, AeadAlgorithm.Aes256Gcm);
    await assert.rejects(factoryForTests(new FakeNative()).openKeyFile(SERVICE, path, AeadAlgorithm.ChaCha20Poly1305), {
      code: 'ERR_HKDFGUARD_ALGORITHM_CONFLICT',
      message: `Key file '${path}' of service '${SERVICE}' was opened in this process with Aes256Gcm, and can't be opened with ChaCha20Poly1305: a DEK has one algorithm for its whole life.`,
    });
    // Another service's key file at the same path is another DEK.
    await factory.openKeyFile(`${SERVICE}.other`, path, AeadAlgorithm.ChaCha20Poly1305);
  });

  it('knows a key file by its normalised path, so another spelling of it is the same file', async () => {
    const path = keyFile();
    await factoryForTests(new FakeNative()).openKeyFile(SERVICE, path, AeadAlgorithm.Aes256Gcm);
    const [dir, sep, name] = [ROOT.slice(0, -1), ROOT.slice(-1), path.slice(ROOT.length)];
    for (const alias of [`${dir}${sep}${sep}${name}`, `${dir}${sep}.${sep}${name}`, `${dir}${sep}x${sep}..${sep}${name}`]) {
      await assert.rejects(factoryForTests(new FakeNative()).openKeyFile(SERVICE, alias, AeadAlgorithm.ChaCha20Poly1305), { code: 'ERR_HKDFGUARD_ALGORITHM_CONFLICT' }, alias);
    }
  });

  it('refuses the second of two concurrent opens under different algorithms', async () => {
    const factory = factoryForTests(new FakeNative());
    const path = keyFile();
    const results = await Promise.allSettled([
      factory.openKeyFile(SERVICE, path, AeadAlgorithm.Aes256Gcm),
      factory.openKeyFile(SERVICE, path, AeadAlgorithm.ChaCha20Poly1305),
    ]);
    assert.equal(results[0].status, 'fulfilled');
    assert.equal(results[1].status, 'rejected');
    assert.equal((results[1] as PromiseRejectedResult).reason.code, 'ERR_HKDFGUARD_ALGORITHM_CONFLICT');
  });

  it('remembers no algorithm for a key file that failed to open', async () => {
    const path = keyFile();
    await assert.rejects(factoryForTests(new FakeNative().answer('encryptAsync', Status.fileNotFound)).openKeyFile(SERVICE, path, AeadAlgorithm.Aes256Gcm));
    await factoryForTests(new FakeNative()).openKeyFile(SERVICE, path, AeadAlgorithm.ChaCha20Poly1305);
  });
});

describe('isFullyQualified', () => {
  it('takes an absolute path on POSIX', () => {
    assert.equal(isFullyQualified('/var/lib/a.key', 'linux'), true);
    assert.equal(isFullyQualified('a.key', 'darwin'), false);
    assert.equal(isFullyQualified('./a.key', 'linux'), false);
  });

  it('takes a drive or share path on Windows, never one relative to a drive', () => {
    assert.equal(isFullyQualified('C:\\keys\\a.key', 'win32'), true);
    assert.equal(isFullyQualified('c:/keys/a.key', 'win32'), true);
    assert.equal(isFullyQualified('\\\\server\\share\\a.key', 'win32'), true);
    // A device path is another spelling of a drive path's file: refused, as it would get past the one-algorithm check.
    for (const device of ['\\\\?\\C:\\keys\\a.key', '\\\\.\\C:\\keys\\a.key', '//?/C:/keys/a.key', '\\\\?\\UNC\\server\\share\\a.key']) {
      assert.equal(isFullyQualified(device, 'win32'), false, device);
    }
    assert.equal(isFullyQualified('\\keys\\a.key', 'win32'), false);
    assert.equal(isFullyQualified('C:keys\\a.key', 'win32'), false);
    assert.equal(isFullyQualified('keys\\a.key', 'win32'), false);
  });
});

describe('NativeCryptoProviderFactory.createNativeEphemeral', () => {
  it('generates a DEK off the event loop, keeps its payload, and probes it', async () => {
    const native = new FakeNative();
    const provider = await factoryForTests(native).createNativeEphemeral(SERVICE, AeadAlgorithm.Aes256Gcm) as NativeCryptoProvider;

    assert.equal(provider.isWrapped, true);
    assert.equal(provider.keyFilePath, undefined);
    assert.deepEqual(native.calls.map((c) => c.kind), ['generateAndWrapDek', 'encryptWrappedAsync']);
    const probe = native.calls[1]!;
    assert.equal(probe.payload!.length, 100);
    assert.equal(probe.aad, 'HkdfGuard.Native:open');
    assert.equal(probe.plaintextLength, 0);
    assert.equal(probe.algorithm, AeadAlgorithm.Aes256Gcm);
  });

  it('needs the library to wrap keys', async () => {
    const native = new FakeNative();
    native.capabilities = NativeCapabilities.aead;
    await assert.rejects(factoryForTests(native).createNativeEphemeral(SERVICE, AeadAlgorithm.Aes256Gcm),
      (error: unknown) => error instanceof UnsupportedPlatformError && /native ephemeral keys/.test(error.message));
    assert.deepEqual(native.calls, []);
  });

  it('refuses a bad service name or algorithm, or a cancelled signal, before any native call', async () => {
    const native = new FakeNative();
    const factory = factoryForTests(native);
    await assert.rejects(factory.createNativeEphemeral('bad name!', AeadAlgorithm.Aes256Gcm), { code: 'ERR_HKDFGUARD_INVALID_SERVICE_NAME' });
    await assert.rejects(factory.createNativeEphemeral(SERVICE, 0 as AeadAlgorithm), { code: 'ERR_HKDFGUARD_INVALID_ALGORITHM' });
    await assert.rejects(factory.createNativeEphemeral(SERVICE, AeadAlgorithm.Aes256Gcm, AbortSignal.abort()), { name: 'AbortError' });
    assert.deepEqual(native.calls, []);
  });

  it('maps a refused generation, naming the native ephemeral key', async () => {
    const native = new FakeNative().answer('generateAndWrapDek', Status.sessionLimitReached);
    await assert.rejects(factoryForTests(native).createNativeEphemeral(SERVICE, AeadAlgorithm.Aes256Gcm), (error: unknown) =>
      error instanceof NativeKeyError
      && error.message.startsWith(`The native ephemeral key of service '${SERVICE}': the native policy's `)
      && /max_wrapped_sessions|SessionMaxWrappedSessions/.test(error.message));
  });

  it('refuses a payload length the library could not have written', async () => {
    for (const written of [0, -1, WRAPPED_MAX_LENGTH + 1]) {
      const native = new FakeNative().answer('generateAndWrapDek', [Status.ok, written]);
      await assert.rejects(factoryForTests(native).createNativeEphemeral(SERVICE, AeadAlgorithm.Aes256Gcm), NativeContractError);
      assert.deepEqual(native.calls.map((c) => c.kind), ['generateAndWrapDek']);
    }
  });

  it('releases the session and zeroes the payload when the probe fails', async () => {
    const native = new FakeNative().answer('encryptWrappedAsync', Status.memoryProtectionFailed);
    await assert.rejects(factoryForTests(native).createNativeEphemeral(SERVICE, AeadAlgorithm.Aes256Gcm), NativeKeyError);
    assert.deepEqual(native.calls.map((c) => c.kind), ['generateAndWrapDek', 'encryptWrappedAsync', 'releaseWrappedKey']);
    assert.deepEqual(native.calls[2]!.payload, native.calls[1]!.payload);
  });

  it('gives each key its own payload, zeroed when it is closed', async () => {
    const native = new FakeNative();
    const factory = factoryForTests(native);
    const first = await factory.createNativeEphemeral(SERVICE, AeadAlgorithm.Aes256Gcm) as NativeCryptoProvider;
    const second = await factory.createNativeEphemeral(SERVICE, AeadAlgorithm.Aes256Gcm) as NativeCryptoProvider;
    const probes = native.callsOf('encryptWrappedAsync');
    assert.notDeepEqual(probes[0]!.payload, probes[1]!.payload);

    await first.close();
    assert.equal(payloadIsZeroedForTests(first), true);
    assert.equal(payloadIsZeroedForTests(second), false);
    await second.close();
  });
});

describe('NativeCryptoProviderFactory.createEphemeral', () => {
  it('mints a managed key, with no native library', () => {
    const native = new FakeNative();
    Object.defineProperty(native, 'capabilities', { get: () => { throw new Error('no library'); } });
    const provider = factoryForTests(native).createEphemeral(AeadAlgorithm.ChaCha20Poly1305);
    assert.ok(provider instanceof InMemoryCryptoProvider);
    assert.equal(provider.algorithm, AeadAlgorithm.ChaCha20Poly1305);
    assert.deepEqual(native.calls, []);
  });

  it('is constructed with the installed library by default, loading nothing until a key is opened', () => {
    const provider = new NativeCryptoProviderFactory().createEphemeral(AeadAlgorithm.Aes256Gcm);
    assert.equal(provider.algorithm, AeadAlgorithm.Aes256Gcm);
  });
});
