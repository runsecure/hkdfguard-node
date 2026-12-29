import { strict as assert } from 'node:assert';
import { resolve } from 'node:path';
import { describe, it } from 'node:test';
import {
  AeadAlgorithm, aeadValueLength, AuthenticationFailedError, CACHE_AAD_PREFIX, ClosedError, configurationAad, configurationPurpose,
  EncryptionLimitReachedError, HkdfGuardError, InvalidArgumentError, InvalidServiceNameError, isZero, KeyNotFoundError, NoCurrentKeyError,
  type DataEncryptionKey as DataEncryptionKeyContract, type DataProtector,
} from '@runsecure/hkdfguard-abstractions';
import { capturingLogger, RecordingFactory, TestProvider, useFailingTracer, useSpanRecorder } from '@runsecure/hkdfguard-test-support';
import { buildKeyRing, buildKeyRingForTests, MAX_EPHEMERAL_KEY_ROTATION_HOURS, type KeyFileConfig, type KeyRingConfig } from './build.js';
import { DefaultFormatProvider, InvalidFormatError } from './format.js';
import { DataEncryptionKey } from './key.js';
import { DuplicateVersionError, KeyRing, Rotation, rotationOf, setRotation } from './keyring.js';

const utf8 = (s: string) => new TextEncoder().encode(s);
const INT32_MAX = 2 ** 31 - 1, INT32_MIN = -(2 ** 31);

function newKey(algorithm?: AeadAlgorithm): { key: DataEncryptionKey; provider: TestProvider } {
  const provider = new TestProvider(algorithm);
  return { key: new DataEncryptionKey(provider), provider };
}

function ringWith(...versions: number[]): { ring: KeyRing; providers: Map<number, TestProvider> } {
  const ring = new KeyRing();
  const providers = new Map<number, TestProvider>();
  for (const v of versions) {
    const { key, provider } = newKey();
    ring.add(v, key);
    providers.set(v, provider);
  }
  return { ring, providers };
}

function unprotect(p: DataProtector, formatted: string): string {
  const result = new Uint8Array(p.maxDecryptedLength(formatted));
  return new TextDecoder().decode(result.subarray(0, p.decrypt(formatted, result)));
}

/** A value of `length` base64 digits, canonical when length is a multiple of 4. */
const digits = (length: number) => utf8('A'.repeat(length));

describe('DataEncryptionKey', () => {
  it('round-trips with and without AAD, and rejects mismatched AAD', () => {
    const { key } = newKey();
    for (const aad of [undefined, utf8('purpose')]) {
      const value = key.encrypt(utf8('hello'), aad);
      const result = new Uint8Array(5);
      key.decrypt(value, result, aad);
      assert.equal(new TextDecoder().decode(result), 'hello');
    }
    assert.throws(() => key.decrypt(key.encrypt(utf8('hello'), utf8('right')), new Uint8Array(5), utf8('wrong')), AuthenticationFailedError);
  });

  it('gives values in the value form, zeroes the plaintext, and trims to what the provider wrote', () => {
    const { key, provider } = newKey();
    const plaintext = utf8('top secret');
    const value = key.encrypt(plaintext);
    assert.ok(isZero(plaintext));
    assert.equal(value.length, aeadValueLength(10));
    assert.match(new TextDecoder().decode(value), /^[A-Za-z0-9+/]+={0,2}$/);
    provider.overAllocate = 10;
    assert.equal(key.valueBufferLength(5), aeadValueLength(5) + 10);
    assert.equal(key.encrypt(utf8('hello')).length, aeadValueLength(5));
    const buffer = new Uint8Array(key.valueBufferLength(5));
    assert.equal(key.encryptInto(utf8('hello'), buffer), aeadValueLength(5));
  });

  it('takes its algorithm from its provider', () => {
    assert.equal(newKey().key.algorithm, AeadAlgorithm.Aes256Gcm);
    assert.equal(newKey(AeadAlgorithm.ChaCha20Poly1305).key.algorithm, AeadAlgorithm.ChaCha20Poly1305);
  });

  it('records its algorithm on its spans', async () => {
    const recorder = useSpanRecorder();
    try {
      const { key } = newKey(AeadAlgorithm.ChaCha20Poly1305);
      key.decrypt(key.encrypt(utf8('x')), new Uint8Array(1));
      const spans = recorder.spans();
      assert.ok(spans.length >= 2);
      assert.ok(spans.every((span) => span.attributes['hkdfguard.algorithm'] === 'ChaCha20Poly1305'));
    } finally {
      await recorder.dispose();
    }
  });

  it('closes its provider once', async () => {
    const { key, provider } = newKey();
    await key.close();
    await key.close();
    assert.equal(provider.closes, 1);
  });

  it('reports a refused encryption to its ring, and still throws it, whatever the report does', () => {
    const { key, provider } = newKey();
    const reports: EncryptionLimitReachedError[] = [];
    key.onEncryptionLimitReached = (error) => { reports.push(error); throw new Error('ignored'); };
    const limit = new EncryptionLimitReachedError('budget spent');
    provider.encryptError = limit;
    const plaintext = utf8('refused');
    assert.throws(() => key.encrypt(plaintext), (e: unknown) => e === limit);
    assert.ok(isZero(plaintext));
    assert.deepEqual(reports, [limit]);

    provider.encryptError = new Error('another failure');
    assert.throws(() => key.encrypt(utf8('x')), /another failure/);
    assert.equal(reports.length, 1);
  });
});

describe('DefaultFormatProvider', () => {
  const f = new DefaultFormatProvider();

  it('produces the known vector every port must, copying the value as it is', () => {
    assert.equal(f.format(1, utf8('AQID')), 'enc::v1::AQID');
    assert.deepEqual(f.parse('enc::v1::AQID'), { keyVersion: 1, value: utf8('AQID') });
  });

  it('round-trips, including empty values and negative versions', () => {
    for (const [keyVersion, text] of [[7, 'Y2lwaGVydGV4dCBieXRlcw=='], [1, ''], [-5, 'CQ==']] as const) {
      const formatted = f.format(keyVersion, utf8(text));
      assert.deepEqual(f.parse(formatted), { keyVersion, value: utf8(text) });
    }
  });

  it('bounds the plaintext by the value form', () => {
    const value = new TextEncoder().encode(Buffer.alloc(100 + 28).toString('base64'));
    // An upper bound, never below the truth and at most two over.
    const bound = f.maxDecryptedLength(f.format(3, value));
    assert.ok(bound >= 100 && bound <= 102, String(bound));
    assert.equal(f.maxDecryptedLength('enc::v1::AQID'), 0);
    assert.equal(f.maxDecryptedLength('enc::v-2147483648::AQIDAQ=='), 0);
  });

  it('refuses to format anything but a canonical value', () => {
    for (const text of ['AQI', 'AQ ID', 'AR==', '-_8i', 'AQID\n']) {
      assert.throws(() => f.format(1, utf8(text)), InvalidFormatError, text);
    }
  });

  it('formats only a 32-bit integer key version, which parse reads back', () => {
    for (const version of [2 ** 31, -(2 ** 31) - 1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(() => f.format(version, utf8('AQID')), (e: Error) => e instanceof InvalidFormatError && /32-bit integer/.test(e.message), String(version));
    }
    for (const version of [2 ** 31 - 1, -(2 ** 31), 0]) assert.equal(f.parse(f.format(version, utf8('AQID'))).keyVersion, version);
  });

  it('refuses anything but the canonical form', () => {
    for (const input of ['', 'no-delimiters-at-all', 'enc::onlyonepart', 'wrong::v1::AAAA', 'enc::1::AAAA', 'enc::vNotANumber::AAAA',
      'enc::v1::not-valid-base64!!!', 'enc::v+1::AQID', 'enc::v 1::AQID', 'enc::v1 ::AQID', 'enc::v~1::AQID', 'enc::v::AQID', 'enc::v-::AQID',
      'enc::v2147483648::AQID', 'enc::v1::AQID    ', 'enc::v1::AQ ID', 'enc::v1::AQID\t', 'enc::v1::AQID\r\n', 'enc::v1:: AQID', 'enc::v1::AQI']) {
      assert.throws(() => f.parse(input), InvalidFormatError, input);
      assert.throws(() => f.maxDecryptedLength(input), InvalidFormatError, input);
    }
  });

  it('accepts one spelling of a version and of a payload', () => {
    // Leading zeros and a negative zero; then base64 whose unused final bits are set ('AQ==' and 'AQI=' are the canonical ones).
    for (const input of ['enc::v01::AQID', 'enc::v00::AQID', 'enc::v-0::AQID', 'enc::v-01::AQID', 'enc::v0001::AQID',
      'enc::v1::AR==', 'enc::v1::AQJ=', 'enc::v1::AQIDAR==', 'enc::v1::A===', 'enc::v1::=AQI', 'enc::v1::AQ=I']) {
      assert.throws(() => f.parse(input), InvalidFormatError, input);
      assert.throws(() => f.maxDecryptedLength(input), InvalidFormatError, input);
    }
    assert.deepEqual(f.parse('enc::v0::AQ=='), { keyVersion: 0, value: utf8('AQ==') });
    assert.deepEqual(f.parse('enc::v-1::AQI='), { keyVersion: -1, value: utf8('AQI=') });
    assert.deepEqual(f.parse('enc::v10::AQID'), { keyVersion: 10, value: utf8('AQID') });
  });

  it('applies its length limit to format and parse', () => {
    assert.equal(f.maxEncryptedLength, 4096);
    assert.equal(f.format(1, digits(4084)).length, 4093);
    assert.throws(() => f.format(1, digits(4088)), InvalidFormatError);
    assert.throws(() => f.parse(`enc::v1::${'A'.repeat(4096)}`), InvalidFormatError);
    const custom = new DefaultFormatProvider(17);
    const exact = custom.format(1, digits(8));
    assert.equal(exact.length, 17);
    custom.parse(exact);
    assert.throws(() => custom.format(1, digits(12)), InvalidFormatError);
    for (const limit of [0, -1, 1.5]) assert.throws(() => new DefaultFormatProvider(limit), InvalidArgumentError);
  });
});

describe('KeyRing', () => {
  it('starts empty', () => {
    const ring = new KeyRing();
    assert.throws(() => ring.currentVersion, NoCurrentKeyError);
    assert.throws(() => ring.getCurrent(), NoCurrentKeyError);
  });

  for (const failAt of ['start', 'span', 'after'] as const) {
    it(`adds, encrypts and decrypts whatever a throwing tracer does (${failAt})`, () => {
      const failing = useFailingTracer(failAt);
      try {
        const ring = new KeyRing();
        const { key } = newKey();
        ring.add(1, key); // a throw here would have the caller close a key the ring now holds
        assert.equal(ring.currentVersion, 1);
        assert.equal(ring.tryGet(1), key);
        const protector = ring.createProtector('telemetry');
        assert.equal(unprotect(protector, protector.encrypt('value')), 'value');
        // Half of a surrogate pair has no UTF-8: it would come back as another character.
        for (const text of ['s3cret\ud800', '\udc00s3cret']) {
          assert.throws(() => protector.encrypt(text), (e: unknown) => e instanceof InvalidArgumentError && !e.message.includes('s3cret'));
        }
        assert.equal(unprotect(protector, protector.encrypt('\ud83d\ude00')), '\ud83d\ude00');
        assert.throws(() => ring.add(1, newKey().key), DuplicateVersionError);
        assert.throws(() => ring.get(2), KeyNotFoundError);
      } finally {
        failing.dispose();
      }
    });
  }

  it('makes the highest version current, whatever the order', () => {
    const { ring } = ringWith(1, 3, 2);
    assert.equal(ring.currentVersion, 3);
  });

  it('works for every 32-bit version, and no other', () => {
    for (const version of [INT32_MIN, -1, 0, INT32_MAX]) {
      const { ring } = ringWith(version);
      assert.equal(ring.currentVersion, version);
      const protector = ring.createProtector('range');
      assert.equal(unprotect(protector, protector.encrypt('value')), 'value');
    }
    const { ring } = ringWith(INT32_MIN, 5);
    assert.equal(ring.currentVersion, 5);
    for (const version of [INT32_MAX + 1, INT32_MIN - 1, 1.5]) {
      assert.throws(() => ring.add(version, newKey().key), (e: unknown) => e instanceof HkdfGuardError && e.code === 'ERR_HKDFGUARD_VERSION_OUT_OF_RANGE');
    }
  });

  it('refuses a duplicate version, leaving ownership with the caller', async () => {
    const { ring } = ringWith(1);
    const { key, provider } = newKey();
    assert.throws(() => ring.add(1, key), DuplicateVersionError);
    await ring.close();
    assert.equal(provider.closes, 0);
  });

  it('gets, tries and reads the current key', () => {
    const ring = new KeyRing();
    const { key } = newKey();
    ring.add(4, key);
    assert.equal(ring.get(4), key);
    assert.equal(ring.tryGet(4), key);
    assert.deepEqual(ring.getCurrent(), { version: 4, key });
    assert.throws(() => ring.get(9), KeyNotFoundError);
    assert.equal(ring.tryGet(9), undefined);
  });

  it('closes every key once, refusing later adds, and leaves non-closable keys alone', async () => {
    const { ring, providers } = ringWith(1, 2);
    await ring.close();
    await ring.close();
    assert.deepEqual([...providers.values()].map((p) => p.closes), [1, 1]);
    assert.throws(() => ring.add(3, newKey().key), ClosedError);
    assert.throws(() => ring.createProtector('after').encrypt('x'), ClosedError);

    const plain = new KeyRing();
    const notClosable = { algorithm: AeadAlgorithm.Aes256Gcm, encrypt: () => new Uint8Array(0), encryptInto: () => 0, valueBufferLength: () => 0, decrypt: () => 0 } satisfies DataEncryptionKeyContract;
    plain.add(1, notClosable);
    await plain.close();
  });

  it('calls its rotation callbacks when an added version supersedes the current one, while the old key is registered', () => {
    const ring = new KeyRing();
    const calls: [number, boolean][] = [];
    const onRotated = (version: number) => calls.push([version, ring.tryGet(version - 1) !== undefined]);
    ring.addRotationCallback(onRotated);
    ring.addRotationCallback(() => { throw new Error('a faulty callback is ignored'); });
    ring.add(1, newKey().key); // the first version supersedes nothing
    ring.add(2, newKey().key);
    ring.add(0, newKey().key); // below the current one: not a rotation
    ring.add(3, newKey().key);
    assert.deepEqual(calls, [[2, true], [3, true]]);
    assert.throws(() => ring.addRotationCallback(undefined as unknown as () => void), InvalidArgumentError);
  });
});

describe('protectors', () => {
  it("round-trip, leaving the caller's plaintext alone", () => {
    const { ring } = ringWith(1);
    const protector = ring.createProtector('purpose');
    const plaintext = utf8('héllo wörld ✓');
    const formatted = protector.encrypt(plaintext);
    assert.equal(new TextDecoder().decode(plaintext), 'héllo wörld ✓');
    assert.equal(unprotect(protector, formatted), 'héllo wörld ✓');
  });

  it('encrypt under the current version and decrypt under the one named', () => {
    const { ring } = ringWith(1);
    const protector = ring.createProtector('purpose');
    const underV1 = protector.encrypt('old');
    ring.add(2, newKey().key);
    assert.ok(underV1.startsWith('enc::v1:') && protector.encrypt('new').startsWith('enc::v2:'));
    assert.equal(unprotect(protector, underV1), 'old');
  });

  it('fail for another name, a missing version, malformed input, or an empty ring', () => {
    const { ring } = ringWith(1);
    const formatted = ring.createProtector('one').encrypt('hello');
    assert.throws(() => unprotect(ring.createProtector('two'), formatted), AuthenticationFailedError);
    assert.throws(() => unprotect(ring.createProtector('one'), formatted.replace('v1', 'v9')), KeyNotFoundError);
    assert.throws(() => ring.createProtector('one').decrypt('not-a-valid-format', new Uint8Array(16)), InvalidFormatError);
    assert.throws(() => new KeyRing().createProtector('empty').encrypt('x'), NoCurrentKeyError);
  });

  it('refuse empty, invalid and cache-reserved names', () => {
    const ring = new KeyRing();
    for (const name of ['', 'Key\uD800', CACHE_AAD_PREFIX, `${CACHE_AAD_PREFIX}item`]) {
      assert.throws(() => ring.createProtector(name), (e: unknown) => e instanceof HkdfGuardError && e.code === 'ERR_HKDFGUARD_INVALID_PROTECTOR_NAME', name);
    }
    for (const name of ['HkdfGuard.Cache', 'hkdfguard.cache:item', `x${CACHE_AAD_PREFIX}`]) ring.createProtector(name);
  });

  it('for a configuration purpose, use the same AAD as the pipeline', () => {
    const ring = new KeyRing();
    const key = new (class extends DataEncryptionKey {
      lastAad: Uint8Array | undefined;
      override encrypt(plaintext: Uint8Array, aad?: Uint8Array): Uint8Array { this.lastAad = aad; return super.encrypt(plaintext, aad); }
    })(new TestProvider());
    ring.add(1, key);
    ring.createProtector(configurationPurpose('ConnectionStrings:Admin')).encrypt('x');
    assert.deepEqual(key.lastAad, configurationAad('ConnectionStrings:Admin'));
  });
});

describe('buildKeyRing', () => {
  const base = (factory: RecordingFactory): KeyRingConfig => ({ cryptoProviderFactory: factory, serviceName: 'test.service' });

  it('accepts the longest rotation a Node.js timer can honour, and nothing longer', async () => {
    // A timer delay over 2^31-1 ms is clamped to 1 ms by Node, so every accepted interval must fit.
    assert.equal(MAX_EPHEMERAL_KEY_ROTATION_HOURS, 596);
    const ring = await buildKeyRing({ ...base(new RecordingFactory()), ephemeralKeys: [1], ephemeralKeyRotationHours: MAX_EPHEMERAL_KEY_ROTATION_HOURS });
    try {
      assert.ok(ring.ephemeralKeyRotationIntervalMs! <= 2 ** 31 - 1);
    } finally {
      await ring.close();
    }
  });

  it('a rotation timer refuses an interval Node.js would clamp to 1 ms', () => {
    const ring = new KeyRing();
    for (const intervalMs of [0, 2 ** 31, 1193 * 60 * 60 * 1000]) {
      assert.throws(() => new Rotation(ring, intervalMs, 60_000, [], async () => { throw new Error('unused'); }, undefined, true), InvalidArgumentError);
    }
  });

  it('refuses an incomplete or out-of-range config before creating anything', async () => {
    const factory = new RecordingFactory();
    const valid: KeyRingConfig = { ...base(factory), ephemeralKeys: [2] };
    const cases: Partial<KeyRingConfig>[] = [
      { cryptoProviderFactory: undefined }, { ephemeralKeys: [] }, { ephemeralKeyRotationHours: 0 }, { ephemeralKeyRotationHours: 597 },
      { ephemeralKeyRotationHours: 1193 }, { ephemeralKeyRetentionMinutes: 0.5 }, { disableEphemeralKeyRotation: true, ephemeralKeyRotationHours: 6 },
      { keyFiles: { 1: ' ' } }, { keyFiles: { 1: { path: '' } } }, { keyFiles: { 1: 'key.bin' }, serviceName: undefined },
      { ephemeralKeyStorage: 'Native', serviceName: undefined }, { ephemeralKeyStorage: 'Disk' as 'Native' },
      { keyFiles: { 0: 'keys/a.key', 1: './keys/../keys/a.key' } },
      { algorithm: 3 as AeadAlgorithm }, { keyFiles: { 1: { path: 'k', algorithm: 0 as AeadAlgorithm } } },
      { ephemeralKeys: [{ version: 2, algorithm: 9 as AeadAlgorithm }] },
      // A version is a whole number, spelt as one: Number() would read each of these as a version.
      ...['', ' 7 ', '0x10', '1e2', '1.0', '+3'].map((key) => ({ keyFiles: { [key]: '/keys/a.key' } as KeyRingConfig['keyFiles'] })),
    ];
    for (const change of cases) {
      await assert.rejects(buildKeyRing({ ...valid, ...change } as KeyRingConfig),
        (e: unknown) => e instanceof HkdfGuardError && ['ERR_HKDFGUARD_INVALID_CONFIG', 'ERR_HKDFGUARD_INVALID_ALGORITHM'].includes(e.code), JSON.stringify(change));
    }
    await assert.rejects(buildKeyRing({ ...valid, serviceName: 'my..service' }), InvalidServiceNameError);
    assert.equal(factory.created.length, 0);
  });

  it('opens key files and creates ephemeral keys, the highest current, passing only full paths and never touching a file', async () => {
    const factory = new RecordingFactory();
    const signal = new AbortController().signal;
    const ring = await buildKeyRing({
      ...base(factory), keyFiles: { 3: 'no/such/three.key', 1: '/no/such/one.key' }, ephemeralKeys: [5], disableEphemeralKeyRotation: true, signal,
    });
    try {
      assert.equal(ring.currentVersion, 5);
      for (const v of [1, 3, 5]) assert.ok(ring.tryGet(v));
      assert.deepEqual(factory.requests, [
        { kind: 'keyFile', serviceName: 'test.service', keyFilePath: resolve('/no/such/one.key'), algorithm: AeadAlgorithm.Aes256Gcm },
        { kind: 'keyFile', serviceName: 'test.service', keyFilePath: resolve('no/such/three.key'), algorithm: AeadAlgorithm.Aes256Gcm },
        { kind: 'ephemeral', algorithm: AeadAlgorithm.Aes256Gcm },
      ]);
      const protector = ring.createProtector('built');
      assert.equal(unprotect(protector, protector.encrypt('hello')), 'hello');
    } finally {
      await ring.close();
    }
  });

  it("gives every key the ring's algorithm unless it names its own", async () => {
    const factory = new RecordingFactory();
    const ring = await buildKeyRing({
      ...base(factory), algorithm: AeadAlgorithm.ChaCha20Poly1305, disableEphemeralKeyRotation: true,
      keyFiles: new Map<number, string | KeyFileConfig>([[1, 'one.key'], [2, { path: 'two.key', algorithm: AeadAlgorithm.Aes256Gcm }]]),
      ephemeralKeys: [3, { version: 4, algorithm: AeadAlgorithm.Aes256Gcm }],
    });
    try {
      assert.deepEqual([1, 2, 3, 4].map((v) => ring.get(v).algorithm),
        [AeadAlgorithm.ChaCha20Poly1305, AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305, AeadAlgorithm.Aes256Gcm]);
    } finally {
      await ring.close();
    }
  });

  it('creates native ephemeral keys under the service name when asked, at build and at each rotation', async () => {
    const factory = new RecordingFactory();
    const ring = await buildKeyRingForTests({ ...base(factory), ephemeralKeys: [1], ephemeralKeyStorage: 'Native' }, { manualRotation: true });
    try {
      assert.ok(await rotationOf(ring)!.rotate());
      assert.deepEqual(factory.requests.map((r) => [r.kind, r.serviceName]), [['nativeEphemeral', 'test.service'], ['nativeEphemeral', 'test.service']]);
    } finally {
      await ring.close();
    }
    // Managed ephemeral keys alone need no service name.
    const managed = await buildKeyRing({ cryptoProviderFactory: new RecordingFactory(), ephemeralKeys: [1] });
    await managed.close();
  });

  it("surfaces the factory's refusal of a key file, closing what it created", async () => {
    const refusal = Object.assign(new Error("Key file 'k' was refused"), { code: 'EACCES' });
    const factory = new (class extends RecordingFactory {
      override async openKeyFile(serviceName: string, path: string, algorithm: AeadAlgorithm, signal?: AbortSignal) {
        if (path.endsWith('refused.key')) throw refusal;
        return super.openKeyFile(serviceName, path, algorithm, signal);
      }
    })();
    await assert.rejects(buildKeyRing({ ...base(factory), keyFiles: { 1: 'fine.key', 2: 'refused.key' }, ephemeralKeys: [3] }), (e: unknown) => e === refusal);
    assert.equal(factory.created.length, 1);
    assert.equal(factory.created[0]!.closes, 1);
  });

  it('uses the configured format provider', async () => {
    const ring = await buildKeyRing({ ...base(new RecordingFactory()), ephemeralKeys: [1], formatProvider: new DefaultFormatProvider(17), disableEphemeralKeyRotation: true });
    try {
      assert.throws(() => ring.createProtector('custom').encrypt('too long for 17 characters'), InvalidFormatError);
    } finally {
      await ring.close();
    }
  });

  it('closes every key it created when it fails partway', async () => {
    const factory = new RecordingFactory();
    await assert.rejects(buildKeyRing({ ...base(factory), keyFiles: { 1: 'one.key' }, ephemeralKeys: [2, 1] }), DuplicateVersionError);
    assert.ok(factory.created.length === 3 && factory.created.every((p) => p.closes === 1));
  });

  it('creates nothing when the signal is already aborted', async () => {
    const factory = new RecordingFactory();
    await assert.rejects(buildKeyRing({ ...base(factory), keyFiles: { 1: 'one.key' }, ephemeralKeys: [2], signal: AbortSignal.abort() }));
    await assert.rejects(buildKeyRing({ ...base(factory), ephemeralKeys: [2], signal: AbortSignal.abort() }));
    assert.equal(factory.created.length, 0);
  });
});

describe('what a protector or ring exposes (security review L42)', () => {
  it('a protector holds its name, AAD and ring privately, so it reaches no other purpose', async () => {
    const ring = await buildKeyRing({ cryptoProviderFactory: new RecordingFactory(), ephemeralKeys: [1] });
    try {
      const protector = ring.createProtector('orders');
      assert.deepEqual(Object.getOwnPropertyNames(protector), []);
      for (const name of ['ring', 'aad', 'name']) assert.equal(name in protector, false, name);
      assert.equal('rotation' in ring, false);
      // Still bound to its purpose.
      assert.throws(() => ring.createProtector('payments').decrypt(protector.encrypt('x'), new Uint8Array(8)));
    } finally {
      await ring.close();
    }
  });
});

describe('ephemeral key rotation', () => {
  async function rotating(change: Partial<KeyRingConfig> = {}, earlyRotationMinimumGapMs?: number) {
    const factory = new RecordingFactory();
    const log = capturingLogger();
    const ring = await buildKeyRingForTests({ cryptoProviderFactory: factory, ephemeralKeys: [1], logger: log.logger, ...change },
      { manualRotation: true, earlyRotationMinimumGapMs });
    return { ring, factory, log, rotation: rotationOf(ring)! };
  }

  it('defaults to 24 hours of rotation and retention', async () => {
    const { ring, rotation } = await rotating();
    assert.equal(ring.ephemeralKeyRotationIntervalMs, 24 * 3600 * 1000);
    assert.equal(rotation.retentionMs, 24 * 3600 * 1000);
    assert.equal(rotation.earlyRotationMinimumGapMs, 60_000);
    await ring.close();
  });

  it('adds a fresh current version each rotation, and old values still decrypt', async () => {
    const { ring, factory, log, rotation } = await rotating();
    const protector = ring.createProtector('rotation');
    const underV1 = protector.encrypt('written under v1');
    assert.ok(await rotation.rotate());
    assert.ok(await rotation.rotate());
    assert.equal(ring.currentVersion, 3);
    assert.ok(protector.encrypt('now').startsWith('enc::v3::'));
    assert.equal(unprotect(protector, underV1), 'written under v1');
    assert.equal(log.withEventId(6).length, 2);
    assert.equal(factory.ephemerals, 3);
    await ring.close();
  });

  it('gives each new key the algorithm of the version it replaces', async () => {
    const { ring, factory, rotation } = await rotating({ ephemeralKeys: [{ version: 1, algorithm: AeadAlgorithm.ChaCha20Poly1305 }] });
    assert.ok(await rotation.rotate());
    assert.equal(ring.get(2).algorithm, AeadAlgorithm.ChaCha20Poly1305);
    assert.equal(factory.requests.at(-1)!.algorithm, AeadAlgorithm.ChaCha20Poly1305);
    await ring.close();
  });

  it('never runs on a key-file ring; with scheduled rotation disabled, rotates only early', async () => {
    const factory = new RecordingFactory();
    const files = await buildKeyRing({ cryptoProviderFactory: factory, serviceName: 'test.service', keyFiles: { 4: 'four.key' } });
    assert.equal(files.ephemeralKeyRotationIntervalMs, undefined);
    assert.equal(rotationOf(files), undefined);
    const disabled = await buildKeyRing({ cryptoProviderFactory: factory, ephemeralKeys: [1], disableEphemeralKeyRotation: true });
    assert.equal(disabled.ephemeralKeyRotationIntervalMs, undefined);
    assert.ok(rotationOf(disabled));
    await files.close();
    await disabled.close();
  });

  it('refuses a key file above every ephemeral version before opening one, unless disabled', async () => {
    const factory = new RecordingFactory();
    const layout: KeyRingConfig = {
      cryptoProviderFactory: factory, serviceName: 'test.service', keyFiles: { 1: 'one.key', 3: 'three.key' }, ephemeralKeys: [2],
    };
    await assert.rejects(buildKeyRing(layout),
      (e: unknown) => e instanceof HkdfGuardError && e.code === 'ERR_HKDFGUARD_INVALID_CONFIG' && e.message.startsWith('Key file version 3 is above every ephemeral version'));
    assert.equal(factory.requests.length, 0);

    const disabled = await buildKeyRing({ ...layout, disableEphemeralKeyRotation: true });
    try {
      assert.equal(disabled.currentVersion, 3);
      assert.equal(disabled.ephemeralKeyRotationIntervalMs, undefined);
      assert.equal(factory.requests.filter((r) => r.kind === 'keyFile').length, 2);
    } finally {
      await disabled.close();
    }
  });

  it('keeps the current key through a failure, and the next interval succeeds', async () => {
    const { ring, factory, log, rotation } = await rotating();
    factory.failNext = new Error('KEK unavailable');
    assert.ok(!(await rotation.rotate()));
    assert.equal(ring.currentVersion, 1);
    assert.ok(log.withEventId(7)[0]?.message.includes('version 1 stays current'));
    assert.ok(await rotation.rotate());
    assert.equal(ring.currentVersion, 2);
    await ring.close();
  });

  it('closes the key it made when the next version is taken meanwhile', async () => {
    const { ring, factory, log, rotation } = await rotating();
    factory.onCreate = () => ring.add(2, newKey().key);
    assert.ok(!(await rotation.rotate()));
    assert.equal(factory.created.at(-1)!.closes, 1);
    assert.equal(log.withEventId(7).length, 1);
    await ring.close();
  });

  it('refuses to rotate past the last version without creating a key', async () => {
    const { ring, factory, log, rotation } = await rotating();
    ring.add(INT32_MAX, newKey().key);
    const created = factory.created.length;
    assert.ok(!(await rotation.rotate()));
    assert.equal(factory.created.length, created);
    assert.equal(log.withEventId(7).length, 1);
    await ring.close();
  });

  it('keeps a superseded key for its retention, then closes and removes it', async () => {
    const { ring, factory, log, rotation } = await rotating({ ephemeralKeyRetentionMinutes: 60 });
    const protector = ring.createProtector('retire');
    const underV1 = protector.encrypt('old');
    await rotation.rotate();
    const start = performance.now();
    await rotation.retire(start + 59 * 60_000);
    assert.ok(ring.tryGet(1));
    await rotation.retire(start + 61 * 60_000);
    assert.equal(ring.tryGet(1), undefined);
    assert.equal(factory.created[0]!.closes, 1);
    assert.throws(() => unprotect(protector, underV1), KeyNotFoundError);
    assert.equal(log.withEventId(8).length, 1);
    assert.equal(ring.currentVersion, 2);
    await ring.close();
  });

  it('retires a superseded key when its retention runs out, with no rotation to follow', async () => {
    const ring = new KeyRing();
    const first = newKey();
    ring.add(1, first.key);
    // No interval: scheduled rotation disabled, as disableEphemeralKeyRotation does.
    const rotation = new Rotation(ring, undefined, 50, [1], async () => newKey().key, undefined);
    try {
      assert.ok(await rotation.rotate());
      const since = rotation.supersededAt.get(1);
      assert.ok(since !== undefined && ring.tryGet(1) !== undefined);
      const giveUp = performance.now() + 5000;
      while (ring.tryGet(1) !== undefined && performance.now() < giveUp) await new Promise((resolve) => setTimeout(resolve, 5));
      assert.equal(ring.tryGet(1), undefined);
      assert.ok(performance.now() - since >= 50);
      assert.equal(ring.currentVersion, 2);
      assert.equal(rotation.supersededAt.size, 0);
    } finally {
      setRotation(ring, rotation);
      await ring.close();
    }
  });

  // Security review L24: a key superseded by KeyRing.add, not a rotation, was never stamped, so with
  // scheduled rotation disabled nothing ever retired it.
  it('retires an ephemeral key superseded by KeyRing.add, with scheduled rotation disabled', async () => {
    const ring = new KeyRing();
    const first = newKey();
    ring.add(1, first.key);
    const rotation = new Rotation(ring, undefined, 50, [1], async () => newKey().key, undefined);
    setRotation(ring, rotation);
    try {
      const before = performance.now();
      ring.add(2, newKey().key);
      const since = rotation.supersededAt.get(1);
      assert.ok(since !== undefined && since >= before, 'stamped when superseded');
      const giveUp = performance.now() + 5000;
      while (ring.tryGet(1) !== undefined && performance.now() < giveUp) await new Promise((resolve) => setTimeout(resolve, 5));
      assert.equal(ring.tryGet(1), undefined);
      assert.equal(first.provider.closes, 1);
      assert.ok(performance.now() - since >= 50);
      assert.equal(ring.currentVersion, 2);
      // A key-file version (not ephemeral) superseded by an add is left alone, as before.
      ring.add(3, newKey().key);
      assert.ok(!rotation.supersededAt.has(2));
    } finally {
      await ring.close();
    }
  });

  it('never retires key-file versions or the current key, and logs a failed close', async () => {
    const { ring, rotation } = await rotating({ serviceName: 'test.service', keyFiles: { 0: 'zero.key' }, ephemeralKeyRetentionMinutes: 1 });
    await rotation.rotate();
    await rotation.retire(performance.now() + 24 * 3600_000);
    await rotation.retire(performance.now() + 48 * 3600_000);
    assert.deepEqual([0, 1, 2].map((v) => ring.tryGet(v) !== undefined), [true, false, true]);
    await ring.close();

    const failing = await rotating({ ephemeralKeyRetentionMinutes: 1 });
    failing.factory.created[0]!.closeError = new Error('close failed');
    await failing.rotation.rotate();
    await failing.rotation.retire(performance.now());
    await failing.rotation.retire(performance.now() + 3600_000);
    assert.equal(failing.ring.tryGet(1), undefined);
    assert.equal(failing.log.withEventId(9).length, 1);
    await failing.ring.close();
  });

  it('rotates and retires when the logger and the tracer throw', async () => {
    let down = false;
    const log = (): void => { if (down) throw new Error('logging sink is down'); };
    const { ring, rotation } = await rotating({ logger: { debug: log, info: log, warn: log, error: log }, ephemeralKeyRetentionMinutes: 1 });
    down = true;
    const failing = useFailingTracer('span');
    try {
      assert.ok(await rotation.rotate());
      assert.equal(ring.currentVersion, 2);
      await rotation.retire(performance.now() + 3600_000);
      assert.equal(ring.tryGet(1), undefined);
      assert.ok(ring.createProtector('rotation').encrypt('now').startsWith('enc::v2::'));
    } finally {
      failing.dispose();
      down = false;
      await ring.close();
    }
  });

  it('stops when the ring closes', async () => {
    const { ring, rotation } = await rotating();
    await ring.close();
    assert.equal(await rotation.rotate(), false);
    assert.equal(ring.currentVersion, 1);
    assert.equal(ring.tryGet(2), undefined);
  });

  it('calls rotation callbacks on each rotation, before the old key is retired', async () => {
    const { ring, rotation } = await rotating({ ephemeralKeyRetentionMinutes: 1 });
    const seen: [number, boolean][] = [];
    const onRotated = (version: number) => seen.push([version, ring.tryGet(version - 1) !== undefined]);
    ring.addRotationCallback(onRotated);
    await rotation.rotate();
    await rotation.retire(performance.now() + 3600_000);
    await rotation.rotate();
    assert.deepEqual(seen, [[2, true], [3, true]]);
    assert.equal(ring.tryGet(1), undefined);
    await ring.close();
  });
});

describe('early rotation', () => {
  async function rotating(change: Partial<KeyRingConfig> = {}, earlyRotationMinimumGapMs?: number) {
    const factory = new RecordingFactory();
    const log = capturingLogger();
    const ring = await buildKeyRingForTests({ cryptoProviderFactory: factory, ephemeralKeys: [1], logger: log.logger, ...change },
      { manualRotation: true, earlyRotationMinimumGapMs });
    return { ring, factory, log, rotation: rotationOf(ring)! };
  }

  it('rotates once when the current ephemeral key can no longer encrypt; the failing call still throws', async () => {
    const recorder = useSpanRecorder();
    const { ring, factory, log, rotation } = await rotating({ disableEphemeralKeyRotation: true });
    try {
      const protector = ring.createProtector('early');
      factory.created[0]!.encryptError = new EncryptionLimitReachedError('This key has reached its encryption limit of 2147483648.');
      assert.throws(() => protector.encrypt('refused'), EncryptionLimitReachedError);
      assert.throws(() => protector.encrypt('refused again'), EncryptionLimitReachedError); // merged into the same rotation
      assert.equal(ring.currentVersion, 1, 'never on the caller\'s stack');
      assert.equal(await rotation.earlyRotation, true);
      assert.equal(ring.currentVersion, 2);
      assert.ok(protector.encrypt('after').startsWith('enc::v2::'));
      assert.equal(factory.ephemerals, 2);
      const started = log.withEventId(14);
      assert.equal(started.length, 1);
      assert.equal(started[0]!.message, 'Early ephemeral key rotation started: version 1 can no longer encrypt (This key has reached its encryption limit of 2147483648.).');
      const span = recorder.spans().find((s) => s.name === 'hkdfguard.data_protection.key_ring.rotate_ephemeral');
      assert.equal(span?.attributes['hkdfguard.trigger'], 'limit');
    } finally {
      await ring.close();
      await recorder.dispose();
    }
  });

  it('starts at most once per minimum gap', async () => {
    const { ring, factory, rotation } = await rotating({}, 60_000);
    const protector = ring.createProtector('gap');
    factory.created[0]!.encryptError = new EncryptionLimitReachedError('limit');
    assert.throws(() => protector.encrypt('x'));
    assert.ok(await rotation.earlyRotation);
    factory.created[1]!.encryptError = new EncryptionLimitReachedError('limit');
    assert.throws(() => protector.encrypt('x'));
    assert.equal(rotation.earlyRotation, undefined);
    assert.equal(ring.currentVersion, 2);

    rotation.earlyRotationMinimumGapMs = 0;
    assert.throws(() => protector.encrypt('x'));
    assert.ok(await rotation.earlyRotation);
    assert.equal(ring.currentVersion, 3);
    await ring.close();
  });

  it('ignores a report from a version that is no longer current, and from a key file', async () => {
    const { ring, factory, rotation } = await rotating({ serviceName: 'test.service', keyFiles: { 5: 'five.key' }, disableEphemeralKeyRotation: true }, 0);
    // Version 5, a key file, is current.
    factory.created[0]!.encryptError = new EncryptionLimitReachedError('limit');
    assert.throws(() => ring.createProtector('files').encrypt('x'), EncryptionLimitReachedError);
    assert.equal(rotation.earlyRotation, undefined);
    // Version 1 reports, but isn't current.
    factory.created[1]!.encryptError = new EncryptionLimitReachedError('limit');
    assert.throws(() => ring.get(1).encrypt(utf8('x')), EncryptionLimitReachedError);
    assert.equal(rotation.earlyRotation, undefined);
    assert.equal(ring.currentVersion, 5);
    await ring.close();
  });

  it('does nothing once the ring is closed', async () => {
    const { ring, factory, rotation } = await rotating({}, 0);
    const key = ring.get(1);
    await ring.close();
    factory.created[0]!.closes = 0; // let the provider encrypt, to reach the report
    factory.created[0]!.encryptError = new EncryptionLimitReachedError('limit');
    assert.throws(() => key.encrypt(utf8('x')), EncryptionLimitReachedError);
    assert.equal(rotation.earlyRotation, undefined);
  });
});
