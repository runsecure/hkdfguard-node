import { strict as assert } from 'node:assert';
import { setTimeout as sleep } from 'node:timers/promises';
import { describe, it, type TestContext } from 'node:test';
import { AeadAlgorithm, EncryptionLimitReachedError, EphemeralKeyStorage, type CryptoProvider } from '@runsecure/hkdfguard-abstractions';
import { buildKeyRing, type KeyRing } from '@runsecure/hkdfguard-dek';
import { NativeCryptoProviderFactory, NativeKeyError } from '@runsecure/hkdfguard-native';
import { decryptWith, encryptWith, newKeyFile, serviceWithKeyFiles, testService, utf8 } from './nativehost.js';

/*
 * Native end-to-end tests that need a setting in the installed policy (spec §14.4), which only root
 * (an administrator) can change - the Node port of the .NET NativePolicyIntegrationTests. Each runs
 * only when its variable says the setting is in force; run this file alone, with the policy changed,
 * then restore it:
 *
 *   HKDFGUARD_TEST_MAX_WRAPPED_SESSIONS=1      [session]  max_wrapped_sessions = 1
 *   HKDFGUARD_TEST_ENCRYPT_MAX_AGE_SECONDS=60  [payloads] encrypt_max_age_seconds = 60
 *
 * (Linux's policy.toml; on macOS and Windows, SessionMaxWrappedSessions and
 * PayloadEncryptMaxAgeSeconds.) For example, from packages/integration:
 *
 *   HKDFGUARD_TEST_MAX_WRAPPED_SESSIONS=1 node --test dist/native-policy.test.js
 *
 * Alone, because the session test assumes nothing else in the process holds a wrapped-key session,
 * and the age test would break any test that encrypts under a key more than a minute old.
 */

export const MAX_WRAPPED_SESSIONS_VARIABLE = 'HKDFGUARD_TEST_MAX_WRAPPED_SESSIONS';
export const ENCRYPT_MAX_AGE_VARIABLE = 'HKDFGUARD_TEST_ENCRYPT_MAX_AGE_SECONDS';

/** Whether `variable` says `value` is in force; skips the test, saying how to run it, when not. */
function policyInForce(t: TestContext, variable: string, value: string, setting: string): boolean {
  if (process.env[variable] === value) return true;
  t.skip(`Set ${variable}=${value} with ${setting} in the installed policy, and run this file alone.`);
  return false;
}

const setting = (linux: string, other: string): RegExp =>
  new RegExp((process.platform === 'linux' ? linux : other).replace(/[[\]]/g, '\\$&'));

function nativeRing(service: string): Promise<KeyRing> {
  return buildKeyRing({
    serviceName: service,
    cryptoProviderFactory: new NativeCryptoProviderFactory(),
    ephemeralKeyStorage: EphemeralKeyStorage.Native,
    ephemeralKeys: [1],
  });
}

describe('the native policy', () => {
  it('with one wrapped session, refuses a second native key until the first is released', async (t) => {
    if (!policyInForce(t, MAX_WRAPPED_SESSIONS_VARIABLE, '1', 'max_wrapped_sessions = 1')) return;
    const service = await testService(t);
    if (service === undefined) return;
    const factory = new NativeCryptoProviderFactory();
    const first = await factory.createNativeEphemeral(service, AeadAlgorithm.Aes256Gcm);

    await assert.rejects(factory.createNativeEphemeral(service, AeadAlgorithm.Aes256Gcm), (error: unknown) =>
      error instanceof NativeKeyError && setting('max_wrapped_sessions', 'SessionMaxWrappedSessions').test(error.message));

    await first.close(); // releases its session
    const second = await factory.createNativeEphemeral(service, AeadAlgorithm.Aes256Gcm);
    assert.equal(second.algorithm, AeadAlgorithm.Aes256Gcm);
    await second.close();
  });

  it('with one wrapped session, lets a ring hold its session until it is closed', async (t) => {
    if (!policyInForce(t, MAX_WRAPPED_SESSIONS_VARIABLE, '1', 'max_wrapped_sessions = 1')) return;
    const service = await testService(t);
    if (service === undefined) return;
    const ring = await nativeRing(service);
    const formatted = ring.createProtector('sessions').encrypt('x');

    await assert.rejects(nativeRing(service), NativeKeyError);

    await ring.close();
    const next = await nativeRing(service);
    try {
      assert.match(next.createProtector('sessions').encrypt('y'), /^enc::v1::/);
      assert.match(formatted, /^enc::v1::/);
    } finally {
      await next.close();
    }
  });

  it('past encrypt_max_age_seconds, stops a key file and a native key encrypting, and both still decrypt', async (t) => {
    if (!policyInForce(t, ENCRYPT_MAX_AGE_VARIABLE, '60', 'encrypt_max_age_seconds = 60')) return;
    const h = await serviceWithKeyFiles(t, 'hkdfguard-policy-');
    if (h === undefined) return;
    const aad = utf8('aged');
    const factory = new NativeCryptoProviderFactory();
    const keyFile = await factory.openKeyFile(h.service, await newKeyFile(h.directory, h.service), AeadAlgorithm.Aes256Gcm);
    const native = await factory.createNativeEphemeral(h.service, AeadAlgorithm.ChaCha20Poly1305);
    const values: [CryptoProvider, Uint8Array][] = [keyFile, native].map((p) => [p, encryptWith(p, utf8('hello'), aad)]);
    try {
      // dek_created_at is in whole seconds, and the limit is "older than": a little over a minute.
      await sleep(63_000);
      for (const [provider, value] of values) {
        assert.throws(() => encryptWith(provider, utf8('hello'), aad), (error: unknown) =>
          error instanceof EncryptionLimitReachedError
          && setting('encrypt_max_age_seconds', 'PayloadEncryptMaxAgeSeconds').test(error.message));
        assert.deepEqual(decryptWith(provider, value, aad), utf8('hello'));
      }
    } finally {
      await Promise.all([keyFile.close(), native.close()]);
    }
  });
});
