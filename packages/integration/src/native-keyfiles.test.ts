import { strict as assert } from 'node:assert';
import { chmodSync, readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { describe, it, type TestContext } from 'node:test';
import {
  aeadValueLength, AeadAlgorithm, AuthenticationFailedError, InvalidArgumentError, type DataProtector,
} from '@runsecure/hkdfguard-abstractions';
import { buildKeyRing } from '@runsecure/hkdfguard-dek';
import { NativeCryptoProviderFactory, NativeKeyError, type NativeCryptoProvider } from '@runsecure/hkdfguard-native';
import { INVALID_KEY_FILE, KeyFileRefusedError, Status } from '@runsecure/hkdfguard-native-interop';
import {
  directoryOutsideKeyRoots, icacls, KEY_FILE_ROOTS_VARIABLE, pre094Payload, wrapDekWithTool,
} from '@runsecure/hkdfguard-test-support';
import {
  accessibleOtherServiceName, ALGORITHMS, decryptWith, encryptWith, newKeyFile, newPayload, SharedKeyFiles, testService, utf8,
} from './nativehost.js';

/*
 * NativeCryptoProvider over key files, against the installed native library and the provisioned test
 * service (spec §14.4) - the Node port of the .NET NativeKeyFileIntegrationTests. Only the shared
 * key files (four: a fresh DEK and the vectors' DEK, under each algorithm) are ever opened
 * successfully: see SharedKeyFiles for why.
 */

interface Vector { id: string; algorithm: number; aad?: string; plaintext?: string; value: string; expect?: string }
interface Vectors { dek: string; valid: Vector[]; invalid: Vector[] }

const vectors = JSON.parse(readFileSync(
  join(require.resolve('@runsecure/hkdfguard-cryptoprovider-managed'), '..', '..', 'src', 'vectors', 'aead-sessions-v1-vectors.json'), 'utf8')) as Vectors;
const hex = (text: string | undefined): Uint8Array => new Uint8Array(Buffer.from(text ?? '', 'hex'));

const AAD = utf8('orders/v1');
const shared = new SharedKeyFiles('hkdfguard-native-');

/** The test service and the shared folder; undefined, with the test skipped, without either. */
async function host(t: TestContext): Promise<{ service: string; directory: string } | undefined> {
  const service = await testService(t);
  if (service === undefined) return undefined;
  const directory = shared.directory(t);
  return directory === undefined ? undefined : { service, directory };
}

const vectorsKeyFile = (directory: string, service: string, algorithm: AeadAlgorithm): Promise<string> =>
  shared.get(`vectors-${algorithm}`, async () => wrapDekWithTool(directory, service, hex(vectors.dek)));

async function open(service: string, path: string, algorithm: AeadAlgorithm): Promise<NativeCryptoProvider> {
  return await new NativeCryptoProviderFactory().openKeyFile(service, path, algorithm) as NativeCryptoProvider;
}

function read(protector: DataProtector, formatted: string): string {
  const result = new Uint8Array(protector.maxDecryptedLength(formatted));
  return Buffer.from(result.subarray(0, protector.decrypt(formatted, result))).toString();
}

describe('native key files', () => {
  it('decrypt the vectors through a key file holding their DEK, delivered with hkdfguard wrap', async (t) => {
    const h = await host(t);
    if (h === undefined) return;
    const providers = new Map<number, NativeCryptoProvider>();
    for (const algorithm of ALGORITHMS) { // one DEK, one algorithm: a key file for each
      providers.set(algorithm, await open(h.service, await vectorsKeyFile(h.directory, h.service, algorithm), algorithm));
    }
    try {
      assert.deepEqual([...new Set(vectors.valid.map((v) => v.algorithm))].sort(), [...ALGORITHMS]);
      for (const vector of vectors.valid) {
        const provider = providers.get(vector.algorithm)!;
        assert.deepEqual(decryptWith(provider, utf8(vector.value), hex(vector.aad)), hex(vector.plaintext), vector.id);
      }
      for (const vector of vectors.invalid) {
        const provider = providers.get(vector.algorithm);
        if (provider === undefined) continue; // an algorithm the API can't name
        assert.throws(() => decryptWith(provider, utf8(vector.value), hex(vector.aad)), (error: unknown) =>
          vector.expect === 'CIPHERTEXT_AUTH_FAILED'
            ? error instanceof AuthenticationFailedError
            : error instanceof InvalidArgumentError || error instanceof NativeKeyError || error instanceof AuthenticationFailedError, vector.id);
      }
    } finally {
      await Promise.all([...providers.values()].map((p) => p.close()));
    }
  });

  it('round-trip values under each algorithm, at every size, in the value form', async (t) => {
    const h = await host(t);
    if (h === undefined) return;
    for (const algorithm of ALGORITHMS) {
      const provider = await open(h.service, await shared.fresh(h.directory, h.service, algorithm), algorithm);
      for (const size of [0, 1, 2, 3, 32, 1024, 65536]) {
        const plaintext = new Uint8Array(randomBytes(size));
        const value = encryptWith(provider, plaintext, AAD);
        assert.equal(value.length, aeadValueLength(size));
        assert.match(Buffer.from(value).toString('latin1'), /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/);
        assert.deepEqual(decryptWith(provider, value, AAD), plaintext);
      }
      await provider.close();
    }
  });

  it('refuse a wrong AAD, a flipped bit or a truncation', async (t) => {
    const h = await host(t);
    if (h === undefined) return;
    const provider = await open(h.service, await shared.fresh(h.directory, h.service, AeadAlgorithm.ChaCha20Poly1305), AeadAlgorithm.ChaCha20Poly1305);
    const value = encryptWith(provider, utf8('a secret worth keeping'), AAD);

    assert.throws(() => decryptWith(provider, value, utf8('orders/v2')), AuthenticationFailedError);
    assert.throws(() => decryptWith(provider, value), AuthenticationFailedError);
    const flipped = value.slice();
    flipped[20] = flipped[20] === 0x41 ? 0x42 : 0x41;
    assert.throws(() => decryptWith(provider, flipped, AAD), AuthenticationFailedError);
    assert.throws(() => decryptWith(provider, value.subarray(0, value.length - 4), AAD), AuthenticationFailedError); // a whole base64 quantum
    assert.throws(() => decryptWith(provider, value.subarray(0, value.length - 1), AAD), InvalidArgumentError); // not a value at all
    await provider.close();
  });

  it('keep a value from another key file, and a key file to one algorithm', async (t) => {
    const h = await host(t);
    if (h === undefined) return;
    const path = await shared.fresh(h.directory, h.service, AeadAlgorithm.Aes256Gcm);
    const aes = await open(h.service, path, AeadAlgorithm.Aes256Gcm);
    const other = await open(h.service, await vectorsKeyFile(h.directory, h.service, AeadAlgorithm.Aes256Gcm), AeadAlgorithm.Aes256Gcm);
    const value = encryptWith(aes, utf8('x'), AAD);

    assert.throws(() => decryptWith(other, value, AAD), AuthenticationFailedError);
    await assert.rejects(open(h.service, path, AeadAlgorithm.ChaCha20Poly1305), { code: 'ERR_HKDFGUARD_ALGORITHM_CONFLICT' });
    await Promise.all([aes.close(), other.close()]);
  });

  it('fail to open a missing key file, naming it and the service', async (t) => {
    const h = await host(t);
    if (h === undefined) return;
    const path = join(h.directory, 'missing.key');
    await assert.rejects(open(h.service, path, AeadAlgorithm.Aes256Gcm), (error: unknown) =>
      error instanceof KeyFileRefusedError && error.code === 'ENOENT' && error.path === path && error.message.includes(h.service));
  });

  it('refuse a key file others could rewrite as untrusted', async (t) => {
    const h = await host(t);
    if (h === undefined) return;
    const path = await newKeyFile(h.directory, h.service);
    if (process.platform === 'win32') {
      icacls(path, '/grant', '*S-1-1-0:(W)'); // Everyone may rewrite it: untrusted under either security model
    } else {
      chmodSync(path, 0o660);
    }
    await assert.rejects(open(h.service, path, AeadAlgorithm.Aes256Gcm), (error: unknown) =>
      error instanceof KeyFileRefusedError && error.code === 'EACCES');
  });

  it('refuse a key file under another service, naming it', async (t) => {
    const h = await host(t);
    if (h === undefined) return;
    const other = await accessibleOtherServiceName();
    const path = await newKeyFile(h.directory, h.service);
    await assert.rejects(open(other, path, AeadAlgorithm.Aes256Gcm), (error: unknown) =>
      !(error instanceof AuthenticationFailedError) && error instanceof Error && error.message.includes(other));
  });

  it('ask for a key file from before 0.9.4 to be wrapped again', async (t) => {
    const h = await host(t);
    if (h === undefined) return;
    const path = await newKeyFile(h.directory, h.service, pre094Payload(await newPayload(h.service)));
    await assert.rejects(open(h.service, path, AeadAlgorithm.Aes256Gcm), (error: unknown) =>
      error instanceof KeyFileRefusedError && error.code === INVALID_KEY_FILE && error.message.includes('must be wrapped again'));
  });

  it('refuse a key file outside the key file roots, saying where key files may live', async (t) => {
    if (process.platform !== 'win32' && process.env[KEY_FILE_ROOTS_VARIABLE] !== '1') {
      t.skip(`Set ${KEY_FILE_ROOTS_VARIABLE}=1 where the installed library enforces key file roots.`);
      return;
    }
    const service = await testService(t);
    if (service === undefined) return;
    const directory = directoryOutsideKeyRoots(t, 'hkdfguard-native-outside-');
    if (directory === undefined) return;
    // A genuine key file, trusted in every other way: only its location is wrong.
    const path = await newKeyFile(directory, service);
    await assert.rejects(open(service, path, AeadAlgorithm.Aes256Gcm), (error: unknown) => {
      assert.ok(error instanceof KeyFileRefusedError);
      assert.equal(error.code, 'EACCES');
      assert.ok(error.message.includes('move it beneath one, or add its folder to the policy'), error.message);
      assert.ok(error.message.includes(process.platform === 'darwin' ? 'KeyFileRoots' : process.platform === 'win32' ? 'KeyRootPaths' : '[key_files] roots'), error.message);
      assert.ok(error.message.includes(String(Status.fileOutsideRoots)), error.message);
      return true;
    });
  });

  it('protect and read back through a ring of key files, under each algorithm', async (t) => {
    const h = await host(t);
    if (h === undefined) return;
    const aes = await shared.fresh(h.directory, h.service, AeadAlgorithm.Aes256Gcm);
    const chacha = await shared.fresh(h.directory, h.service, AeadAlgorithm.ChaCha20Poly1305);

    const first = await buildKeyRing({
      serviceName: h.service, cryptoProviderFactory: new NativeCryptoProviderFactory(), keyFiles: { 1: aes },
    });
    const written = first.createProtector('orders').encrypt('written under version 1');
    await first.close();

    const rotated = await buildKeyRing({
      serviceName: h.service,
      cryptoProviderFactory: new NativeCryptoProviderFactory(),
      keyFiles: { 1: { path: aes, algorithm: AeadAlgorithm.Aes256Gcm }, 2: { path: chacha, algorithm: AeadAlgorithm.ChaCha20Poly1305 } },
    });
    try {
      const protector = rotated.createProtector('orders');
      const second = protector.encrypt('written under version 2');
      assert.match(second, /^enc::v2::/);
      assert.equal(read(protector, written), 'written under version 1');
      assert.equal(read(protector, second), 'written under version 2');
      assert.throws(() => read(rotated.createProtector('invoices'), second), AuthenticationFailedError);
    } finally {
      await rotated.close();
    }
  });
});
