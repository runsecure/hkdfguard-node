import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, type TestContext } from 'node:test';
import { UnsupportedPlatformError } from '@runsecure/hkdfguard-abstractions';
import { NativeKeyError, NativeSecretSource } from '@runsecure/hkdfguard-native';
import { KeyFileRefusedError } from '@runsecure/hkdfguard-native-interop';
import { runHkdfguard } from '@runsecure/hkdfguard-test-support';
import { accessibleOtherServiceName, newKeyFile, serviceWithKeyFiles, testService } from './nativehost.js';

/*
 * NativeSecretSource against the installed library (spec §14.4) - the Node port of the .NET
 * NativeSecretSourceIntegrationTests. A password written by hkdfguard protect reads back, and is
 * refused under another secret name or service. Protected-secret files go beneath a key file root,
 * as key files do; reading one opens no session. Linux only: on macOS and Windows the source refuses
 * to be built, pointing at the OS certificate stores.
 */

const NAME = 'tls-pfx-password';
const PASSWORD = 'correct horse battery staple - pässwörd';

/** `hkdfguard protect`s `secret` under the test service and `secretName` into a new file in `directory`. */
function protect(directory: string, service: string, secretName: string, secret: string): string {
  const path = join(directory, `${secretName}-${randomUUID().replaceAll('-', '')}.secret`);
  runHkdfguard(['protect', '--service-name', service, '--secret-name', secretName, '--secret-stdin', '--key-file-path', path], secret);
  return path;
}

/** The test service and a key file folder, on Linux only; undefined, with the test skipped, otherwise. */
async function linuxHost(t: TestContext): Promise<{ service: string; directory: string } | undefined> {
  if (process.platform !== 'linux') {
    t.skip('Protected-secret files are Linux only.');
    return undefined;
  }
  return serviceWithKeyFiles(t, 'hkdfguard-secrets-');
}

async function reveal(source: NativeSecretSource, name: string): Promise<string> {
  const length = await source.maxDecryptedLength(name);
  assert.notEqual(length, undefined);
  const result = new Uint8Array(length!);
  return Buffer.from(result.subarray(0, await source.decrypt(name, result))).toString();
}

describe('native protected secrets', () => {
  it('on macOS and Windows, the source points at the certificate stores', async (t) => {
    const service = await testService(t);
    if (service === undefined) return;
    if (process.platform === 'linux') {
      assert.ok(new NativeSecretSource(service, { [NAME]: '/var/lib/hkdfguard/keys/unread.secret' }));
      return;
    }
    assert.throws(() => new NativeSecretSource(service, { [NAME]: join(tmpdir(), 'unread.secret') }), (error: unknown) =>
      error instanceof UnsupportedPlatformError && /Linux only/.test(error.message) && /certificate store/.test(error.message));
  });

  it('read back a password written by hkdfguard protect', async (t) => {
    const h = await linuxHost(t);
    if (h === undefined) return;
    const source = new NativeSecretSource(h.service, { [NAME]: protect(h.directory, h.service, NAME, PASSWORD) });
    assert.equal(await reveal(source, NAME), PASSWORD);
  });

  it('refuse the password under another secret name', async (t) => {
    const h = await linuxHost(t);
    if (h === undefined) return;
    const source = new NativeSecretSource(h.service, { 'other-password': protect(h.directory, h.service, NAME, PASSWORD) });
    await assert.rejects(reveal(source, 'other-password'), (error: unknown) =>
      error instanceof NativeKeyError && error.message.includes('wrong service or secret name'));
  });

  it('refuse the password under another service', async (t) => {
    const h = await linuxHost(t);
    if (h === undefined) return;
    const other = await accessibleOtherServiceName();
    const source = new NativeSecretSource(other, { [NAME]: protect(h.directory, h.service, NAME, PASSWORD) });
    await assert.rejects(reveal(source, NAME), NativeKeyError);
  });

  it('report a missing file as one', async (t) => {
    const h = await linuxHost(t);
    if (h === undefined) return;
    const path = join(h.directory, 'missing.secret');
    const source = new NativeSecretSource(h.service, { [NAME]: path });
    await assert.rejects(reveal(source, NAME), (error: unknown) =>
      error instanceof KeyFileRefusedError && error.code === 'ENOENT' && error.path === path);
  });

  it('never read a key file as a password', async (t) => {
    const h = await linuxHost(t);
    if (h === undefined) return;
    const source = new NativeSecretSource(h.service, { [NAME]: await newKeyFile(h.directory, h.service) });
    // A DEK payload is shorter than a secret's, or fails as one.
    await assert.rejects(reveal(source, NAME), (error: unknown) => error instanceof KeyFileRefusedError || error instanceof NativeKeyError);
  });
});
