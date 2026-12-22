import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { InvalidArgumentError, isZero, UnsupportedPlatformError } from '@runsecure/hkdfguard-abstractions';
import { INVALID_KEY_FILE, KeyFileRefusedError, NativeCapabilities, NativeContractError, Status } from '@runsecure/hkdfguard-native-interop';
import { NativeKeyError } from './errors.js';
import { FakeNative } from './fakenative.test-support.js';
import { isValidSecretName, noSecretsMessage, secretSourceForTests, type ProtectedSecretFiles } from './secretsource.js';

const SERVICE = 'com.hkdfguard.unit.secrets';
const PATH = '/etc/hkdfguard/keys/orders/tls-pfx-password.secret';
const utf8 = (text: string): Uint8Array => new Uint8Array(Buffer.from(text));

function linuxNative(): FakeNative {
  const native = new FakeNative();
  native.capabilities = NativeCapabilities.aead | NativeCapabilities.secrets | NativeCapabilities.hardening | NativeCapabilities.wrapped;
  native.secretFiles.set(PATH, { service: SERVICE, name: 'tls-pfx-password', secret: utf8('correct horse') });
  return native;
}

function source(native = linuxNative(), files: ProtectedSecretFiles = { 'tls-pfx-password': PATH }, secretReleased?: (secret: Uint8Array) => void) {
  return secretSourceForTests(SERVICE, files, { native, platform: 'linux', secretReleased });
}

/** Reads `name` as the certificate loader does: size the buffer, then decrypt into it. */
async function read(s: ReturnType<typeof source>, name: string): Promise<string | undefined> {
  const length = await s.maxDecryptedLength(name);
  if (length === undefined) return undefined;
  const result = new Uint8Array(length);
  return Buffer.from(result.subarray(0, await s.decrypt(name, result))).toString();
}

describe('NativeSecretSource', () => {
  it('reads a protected secret through the library: the file, then the unwrap, bound to the service and name', async () => {
    const native = linuxNative();
    assert.equal(await read(source(native), 'tls-pfx-password'), 'correct horse');
    assert.deepEqual(native.calls.map((c) => c.kind), ['openSecretFile', 'unwrapSecret']);
    assert.equal(native.calls[0]!.keyFilePath, PATH);
    assert.equal(native.calls[1]!.service, SERVICE);
    assert.equal(native.calls[1]!.secretName, 'tls-pfx-password');
  });

  it('caches nothing: every read goes to the library, so a secret protected again is picked up', async () => {
    const native = linuxNative();
    const s = source(native);
    assert.equal(await read(s, 'tls-pfx-password'), 'correct horse');
    native.secretFiles.get(PATH)!.secret = utf8('battery staple');
    assert.equal(await read(s, 'tls-pfx-password'), 'battery staple');
    assert.equal(native.callsOf('openSecretFile').length, 2);
  });

  it('reports a name not in the map missing, without calling the library', async () => {
    const native = linuxNative();
    const s = source(native);
    assert.equal(await s.maxDecryptedLength('other'), undefined);
    assert.equal(await s.decrypt('other', new Uint8Array(256)), 0);
    assert.deepEqual(native.calls, []);
  });

  it('matches names ignoring ASCII case, and unwraps under the exact lowercase name', async () => {
    const native = linuxNative();
    assert.equal(await read(source(native), 'TLS-PFX-Password'), 'correct horse');
    assert.equal(native.callsOf('unwrapSecret')[0]!.secretName, 'tls-pfx-password');
  });

  it('bounds a secret by the longest the library protects, without reading the file', async () => {
    const native = linuxNative();
    assert.equal(await source(native).maxDecryptedLength('tls-pfx-password'), 256);
    assert.deepEqual(native.calls, []);
  });

  it('writes the bytes as they were protected, with no decoding', async () => {
    const native = linuxNative();
    const bytes = new Uint8Array([0xff, 0x00, 0xfe, 0x80]);
    native.secretFiles.get(PATH)!.secret = bytes;
    const result = new Uint8Array(256);
    assert.equal(await source(native).decrypt('tls-pfx-password', result), 4);
    assert.deepEqual(result.subarray(0, 4), bytes);
  });

  it('refuses a result smaller than the secret, zeroing it, and zeroes its own buffer on every path', async () => {
    const released: Uint8Array[] = [];
    const native = linuxNative();
    const s = source(native, undefined, (secret) => released.push(secret));
    const small = new Uint8Array(4).fill(0x41);
    await assert.rejects(s.decrypt('tls-pfx-password', small), { name: 'InvalidArgumentError', message: 'The secret is 13 bytes; result holds 4.' });
    assert.ok(isZero(small));

    await read(s, 'tls-pfx-password');
    native.answer('unwrapSecret', Status.payloadAuthFailed);
    await assert.rejects(read(s, 'tls-pfx-password'), NativeKeyError);
    assert.equal(released.length, 3);
    for (const secret of released) assert.ok(isZero(secret));
  });

  it('maps a refused file to KeyFileRefusedError, naming the secret, its file and service', async () => {
    const cases: [number, string][] = [
      [Status.fileNotFound, 'ENOENT'], [Status.fileUntrusted, 'EACCES'], [Status.fileOutsideRoots, 'EACCES'], [Status.fileMalformed, INVALID_KEY_FILE],
    ];
    for (const [status, code] of cases) {
      const native = linuxNative().answer('openSecretFile', status);
      await assert.rejects(read(source(native), 'tls-pfx-password'), (error: unknown) => {
        assert.ok(error instanceof KeyFileRefusedError);
        assert.equal(error.code, code);
        assert.equal(error.path, PATH);
        assert.ok(error.message.startsWith(`Protected-secret file '${PATH}' (secret 'tls-pfx-password') of service '${SERVICE}': `), error.message);
        if (status === Status.fileMalformed) assert.match(error.message, /not a valid protected-secret file/);
        return true;
      });
      assert.equal(native.callsOf('unwrapSecret').length, 0);
    }
  });

  it('explains a failed unwrap: the wrong service or name, or an altered file', async () => {
    const native = linuxNative();
    native.secretFiles.set(PATH, { service: 'com.hkdfguard.unit.other', name: 'tls-pfx-password', secret: utf8('x') });
    await assert.rejects(read(source(native), 'tls-pfx-password'), (error: unknown) =>
      error instanceof NativeKeyError && error.status === Status.payloadAuthFailed
      && error.message.includes('wrong service or secret name, or the file was altered') && !error.message.includes('x '));
  });

  it("maps the library's other refusals as a key's", async () => {
    const native = linuxNative().answer('unwrapSecret', Status.kekNotFound);
    await assert.rejects(read(source(native), 'tls-pfx-password'), (error: unknown) =>
      error instanceof NativeKeyError && error.message.includes(`no KEK is provisioned for service '${SERVICE}'`));
  });

  it('refuses lengths the library could not have written', async () => {
    for (const [kind, answer] of [['openSecretFile', [Status.ok, 0]], ['openSecretFile', [Status.ok, 511]], ['unwrapSecret', [Status.ok, 0]], ['unwrapSecret', [Status.ok, 257]]] as const) {
      const native = linuxNative().answer(kind, [answer[0], answer[1]]);
      await assert.rejects(read(source(native), 'tls-pfx-password'), NativeContractError, `${kind} ${answer[1]}`);
    }
  });

  it('checks the signal', async () => {
    const native = linuxNative();
    const s = source(native);
    await assert.rejects(s.decrypt('tls-pfx-password', new Uint8Array(256), AbortSignal.abort()), { name: 'AbortError' });
    await assert.rejects(s.maxDecryptedLength('tls-pfx-password', AbortSignal.abort()), { name: 'AbortError' });
    assert.deepEqual(native.calls, []);
  });

  it('takes a Map as well as an object', async () => {
    assert.equal(await read(source(linuxNative(), new Map([['tls-pfx-password', PATH]])), 'tls-pfx-password'), 'correct horse');
  });
});

describe('NativeSecretSource construction', () => {
  it('validates the service name, each secret name and each path', () => {
    const native = linuxNative();
    assert.throws(() => secretSourceForTests('bad name!', {}, { native, platform: 'linux' }), { code: 'ERR_HKDFGUARD_INVALID_SERVICE_NAME' });
    assert.throws(() => secretSourceForTests(SERVICE, undefined as unknown as ProtectedSecretFiles, { native, platform: 'linux' }), InvalidArgumentError);
    for (const name of ['', 'Upper', 'has space', 'a/b', 'é', 'x'.repeat(65)]) {
      assert.throws(() => source(native, { [name]: PATH }), { message: new RegExp(`isn't a secret name: 1 to 64 lowercase`) }, JSON.stringify(name));
    }
    for (const path of ['', 'relative.secret', '/a\0b']) {
      assert.throws(() => source(native, { 'tls-pfx-password': path }), { message: /must be a fully qualified path/ }, JSON.stringify(path));
    }
  });

  it('quotes neither a refused path nor a refused name, which may be a secret given in its place', () => {
    const native = linuxNative();
    assert.throws(() => source(native, { 'tls-pfx-password': 'correct-horse-battery' }), (error: Error) => {
      assert.ok(!error.message.includes('correct-horse'), error.message);
      assert.match(error.message, /'tls-pfx-password' must be a fully qualified path, not a string of 21 characters\./);
      return true;
    });
    assert.throws(() => source(native, { 'tls-pfx-password': 7 as unknown as string }), { message: /not a number\./ });
    assert.throws(() => source(native, { 'Hunter2-Secret': PATH }), (error: Error) => {
      assert.ok(!error.message.includes('Hunter2'), error.message);
      assert.match(error.message, /^A string of 14 characters isn't a secret name/);
      return true;
    });
    assert.equal(isValidSecretName('x'.repeat(64)), true);
    assert.equal(isValidSecretName('db.pass_word-1'), true);
  });

  it('needs the library to protect secrets: an install older than 0.9.4 on Linux', () => {
    const native = linuxNative();
    native.capabilities = NativeCapabilities.aead;
    assert.throws(() => source(native), (error: unknown) =>
      error instanceof UnsupportedPlatformError && error.message === noSecretsMessage(true) && /0\.9\.4 or later/.test(error.message));
  });

  it('is Linux only: elsewhere it names the OS certificate stores', () => {
    const native = new FakeNative(); // macOS and Windows libraries never have the secrets group
    for (const platform of ['darwin', 'win32'] as const) {
      assert.throws(() => secretSourceForTests(SERVICE, { 'tls-pfx-password': platform === 'win32' ? 'C:\\keys\\p.secret' : PATH }, { native, platform }),
        (error: unknown) => error instanceof UnsupportedPlatformError && /Linux only/.test(error.message)
          && /keychain \(CertificateOptions macOS/.test(error.message) && /certificate store \(CertificateOptions windows/.test(error.message));
    }
  });
});
