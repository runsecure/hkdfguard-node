import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { AuthenticationFailedError, ClosedError, EphemeralKeyStorage, type AeadAlgorithm, type DataProtector } from '@runsecure/hkdfguard-abstractions';
import { ProtectedCache } from '@runsecure/hkdfguard-cache';
import { buildKeyRing, type KeyRing } from '@runsecure/hkdfguard-dek';
import { NativeCryptoProviderFactory, NativeKeyError, type NativeCryptoProvider } from '@runsecure/hkdfguard-native';
import { ALGORITHMS, decryptWith, encryptWith, testService, UNPROVISIONED_SERVICE_NAME, utf8 } from './nativehost.js';

/*
 * Native ephemeral keys (spec §8.5) against the installed library: rings with 'Native' storage, a
 * protected cache over one, and a service with no KEK - the Node port of the .NET
 * NativeEphemeralKeyIntegrationTests. Every key is released when its ring closes. The tests that need
 * a policy setting are in native-policy.test.ts.
 */

function nativeRing(service: string, ephemeralKeys: number[], algorithm?: AeadAlgorithm): Promise<KeyRing> {
  return buildKeyRing({
    serviceName: service,
    cryptoProviderFactory: new NativeCryptoProviderFactory(),
    ephemeralKeyStorage: EphemeralKeyStorage.Native,
    ephemeralKeys,
    algorithm,
  });
}

function read(protector: DataProtector, formatted: string): string {
  const result = new Uint8Array(protector.maxDecryptedLength(formatted));
  return Buffer.from(result.subarray(0, protector.decrypt(formatted, result))).toString();
}

describe('native ephemeral keys', () => {
  it('round-trip through a ring with native storage, under each algorithm', async (t) => {
    const service = await testService(t);
    if (service === undefined) return;
    for (const algorithm of ALGORITHMS) {
      const ring = await nativeRing(service, [1, 2], algorithm);
      try {
        const protector = ring.createProtector('sessions');
        const formatted = protector.encrypt('kept by the native library');
        assert.match(formatted, /^enc::v2::/);
        assert.equal(read(protector, formatted), 'kept by the native library');
        for (const version of [1, 2]) assert.equal(ring.get(version).algorithm, algorithm);
      } finally {
        await ring.close();
      }
    }
  });

  it("don't read each other's values", async (t) => {
    const service = await testService(t);
    if (service === undefined) return;
    const one = await nativeRing(service, [1]);
    const two = await nativeRing(service, [1]);
    try {
      const formatted = one.createProtector('sessions').encrypt('only for one');
      assert.throws(() => read(two.createProtector('sessions'), formatted), AuthenticationFailedError);
    } finally {
      await Promise.all([one.close(), two.close()]);
    }
  });

  it('keep a protected cache, and refuse it once the ring has closed', async (t) => {
    const service = await testService(t);
    if (service === undefined) return;
    const ring = await nativeRing(service, [1]);
    const cache = new ProtectedCache(ring);
    try {
      cache.add('token', utf8('a bearer token'));
      const length = await cache.maxDecryptedLength('token');
      const result = new Uint8Array(length!);
      assert.equal(Buffer.from(result.subarray(0, await cache.decrypt('token', result))).toString(), 'a bearer token');
    } finally {
      await ring.close();
    }
    await assert.rejects(cache.decrypt('token', new Uint8Array(64)));
  });

  it('release a key when it is closed: it can no longer be used', async (t) => {
    const service = await testService(t);
    if (service === undefined) return;
    for (const algorithm of ALGORITHMS) {
      const provider = await new NativeCryptoProviderFactory().createNativeEphemeral(service, algorithm) as NativeCryptoProvider;
      assert.equal(provider.isWrapped, true);
      const value = encryptWith(provider, utf8('short-lived'));
      assert.deepEqual(decryptWith(provider, value), utf8('short-lived'));
      await provider.close();
      assert.throws(() => decryptWith(provider, value), ClosedError);
      await provider.close(); // safe twice
    }
  });

  it('fail the build for a service with no KEK, naming it', async (t) => {
    const service = await testService(t);
    if (service === undefined) return;
    await assert.rejects(nativeRing(UNPROVISIONED_SERVICE_NAME, [1]), (error: unknown) =>
      error instanceof NativeKeyError && error.message.includes(UNPROVISIONED_SERVICE_NAME));
  });
});
