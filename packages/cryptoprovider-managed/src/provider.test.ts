import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  AeadAlgorithm, aeadValueLength, AuthenticationFailedError, ClosedError, EncryptionLimitReachedError, InvalidArgumentError, isZero,
  UnsupportedPlatformError,
} from '@runsecure/hkdfguard-abstractions';
import { capturingLogger } from '@runsecure/hkdfguard-test-support';
import { base64Bytes, decodeValue } from './codec.js';
import { InMemoryCryptoProvider, ManagedCryptoProviderFactory, providerForTests, providerSessionForTests } from './provider.js';
import { chachaKdfInput, deriveChaCha20Poly1305Key, EncryptionBudget, sessionKeyForTests } from './session.js';

/** The native aead-sessions-v1 vectors (see vectors/README.md). */
interface Vectors {
  dek: string;
  chachapoly_key: { kdf_input: string; key: string };
  valid: { id: string; algorithm: number; aad: string; plaintext: string; value: string }[];
  invalid: { id: string; algorithm: number; aad: string; value: string; expect: string }[];
}

const vectors = JSON.parse(readFileSync(join(__dirname, '..', 'src', 'vectors', 'aead-sessions-v1-vectors.json'), 'utf8')) as Vectors;
const hex = (s: string) => new Uint8Array(Buffer.from(s, 'hex'));
const ascii = (s: string) => new Uint8Array(Buffer.from(s, 'latin1'));
const utf8 = (s: string) => new TextEncoder().encode(s);
const algorithms = [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305] as const;
const vectorProvider = (algorithm: AeadAlgorithm) => providerForTests(algorithm, { dek: hex(vectors.dek) });

describe('the native aead-sessions-v1 vectors', () => {
  it('derive K_chacha from the 27-byte KDF input they give', () => {
    assert.deepEqual(chachaKdfInput(), hex(vectors.chachapoly_key.kdf_input));
    assert.equal(chachaKdfInput().length, 27);
    assert.deepEqual(deriveChaCha20Poly1305Key(hex(vectors.dek)), hex(vectors.chachapoly_key.key));
  });

  for (const vector of vectors.valid) {
    it(`decrypt ${vector.id}`, () => {
      const provider = vectorProvider(vector.algorithm as AeadAlgorithm);
      const value = ascii(vector.value);
      const result = new Uint8Array(provider.maxPlaintextLength(value.length));
      const written = provider.decrypt(value, result, hex(vector.aad));
      assert.deepEqual(result.subarray(0, written), hex(vector.plaintext));
      assert.equal(aeadValueLength(written), value.length);
    });
  }

  for (const vector of vectors.invalid) {
    it(`refuse ${vector.id} (${vector.expect})`, () => {
      const value = ascii(vector.value);
      const result = new Uint8Array(4096);
      if (vector.expect === 'ALGORITHM_UNSUPPORTED') {
        assert.throws(() => vectorProvider(vector.algorithm as AeadAlgorithm), (e: unknown) => e instanceof InvalidArgumentError && e.code === 'ERR_HKDFGUARD_INVALID_ALGORITHM');
        return;
      }
      const provider = vectorProvider(vector.algorithm as AeadAlgorithm);
      const expected = vector.expect === 'CIPHERTEXT_MALFORMED' ? InvalidArgumentError : AuthenticationFailedError;
      assert.throws(() => provider.decrypt(value, result, hex(vector.aad)), (e: unknown) => e instanceof expected && !(expected === InvalidArgumentError && e instanceof AuthenticationFailedError));
      assert.ok(isZero(result), 'nothing written');
    });
  }
});

describe('the value codec', () => {
  it('decodes exactly what it encodes, for every length', () => {
    for (let length = 0; length <= 70; length++) {
      const data = Uint8Array.from({ length }, (_, i) => (i * 37 + length) & 0xff);
      assert.deepEqual(decodeValue(base64Bytes(data)), length === 0 ? undefined : data, `length ${length}`);
    }
  });

  it('refuses anything but canonical, padded, standard base64', () => {
    for (const text of ['', 'A', 'AQI', 'AQ=I', '=AQI', 'A===', 'AR==', 'AQJ=', 'AQ-_', 'AQ I', 'AQID\n', ' AQID', 'AQ\0D']) {
      assert.equal(decodeValue(ascii(text)), undefined, JSON.stringify(text));
    }
    assert.deepEqual(decodeValue(ascii('AQ==')), new Uint8Array([1]));
    assert.deepEqual(decodeValue(ascii('AQI=')), new Uint8Array([1, 2]));
  });
});

for (const algorithm of algorithms) {
  describe(`InMemoryCryptoProvider (${algorithm === AeadAlgorithm.Aes256Gcm ? 'AES-256-GCM' : 'ChaCha20-Poly1305'})`, () => {
    function roundTrip(provider: InMemoryCryptoProvider, text: string, aad?: Uint8Array): string {
      const plaintext = utf8(text);
      const value = new Uint8Array(provider.valueBufferLength(plaintext.length));
      const length = provider.encrypt(plaintext, value, aad);
      assert.equal(length, aeadValueLength(utf8(text).length));
      const result = new Uint8Array(provider.maxPlaintextLength(length));
      return new TextDecoder().decode(result.subarray(0, provider.decrypt(value.subarray(0, length), result, aad)));
    }

    it('round-trips in the value form, with and without AAD', () => {
      const provider = InMemoryCryptoProvider.create(algorithm);
      assert.equal(provider.algorithm, algorithm);
      for (const text of ['', 'hello', 'x'.repeat(1000)]) {
        assert.equal(roundTrip(provider, text), text);
        assert.equal(roundTrip(provider, text, utf8('aad')), text);
      }
      const value = new Uint8Array(provider.valueBufferLength(5));
      provider.encrypt(utf8('hello'), value);
      assert.match(Buffer.from(value).toString('latin1'), /^[A-Za-z0-9+/]+={0,2}$/);
    });

    it('zeroes the plaintext, even when the value buffer is too small or the provider is closed', async () => {
      const provider = InMemoryCryptoProvider.create(algorithm);
      const ok = utf8('secret');
      provider.encrypt(ok, new Uint8Array(provider.valueBufferLength(6)));
      const small = utf8('secret');
      assert.throws(() => provider.encrypt(small, new Uint8Array(aeadValueLength(6) - 1)), InvalidArgumentError);
      await provider.close();
      const closed = utf8('secret');
      assert.throws(() => provider.encrypt(closed, new Uint8Array(64)), ClosedError);
      assert.ok(isZero(ok) && isZero(small) && isZero(closed));
    });

    it('zeroes its key on close, and refuses later calls', async () => {
      const provider = InMemoryCryptoProvider.create(algorithm);
      const value = new Uint8Array(provider.valueBufferLength(1));
      provider.encrypt(utf8('x'), value);
      const key = sessionKeyForTests(providerSessionForTests(provider)!);
      await provider.close();
      await provider.close();
      assert.ok(isZero(key));
      assert.equal(providerSessionForTests(provider), undefined);
      assert.throws(() => provider.decrypt(value, new Uint8Array(1)), ClosedError);
    });

    it('stops encrypting at its encryption limit, warning once on the way, and still decrypts', () => {
      const { logger, withEventId } = capturingLogger();
      const provider = providerForTests(algorithm, { budget: new EncryptionBudget(2, 3) }, logger);
      const value = new Uint8Array(provider.valueBufferLength(1));
      for (let i = 0; i < 3; i++) provider.encrypt(utf8('x'), value);
      assert.equal(provider.encryptionCount, 3);
      assert.equal(withEventId(10).length, 1);
      const refused = utf8('y');
      assert.throws(() => provider.encrypt(refused, new Uint8Array(64)), EncryptionLimitReachedError);
      assert.ok(isZero(refused));
      assert.equal(roundTripDecrypt(provider, value), 'x');
    });

    it('refuses a value it did not write, writing nothing', () => {
      const writer = InMemoryCryptoProvider.create(algorithm);
      const reader = InMemoryCryptoProvider.create(algorithm);
      const value = new Uint8Array(writer.valueBufferLength(5));
      writer.encrypt(utf8('hello'), value);
      const result = new Uint8Array(5);
      assert.throws(() => reader.decrypt(value, result), AuthenticationFailedError);
      assert.ok(isZero(result));
      assert.throws(() => writer.decrypt(value, new Uint8Array(4)), InvalidArgumentError);
    });

    it('zeroes the result on every failure, whatever it held before', () => {
      const writer = InMemoryCryptoProvider.create(algorithm);
      const value = new Uint8Array(writer.valueBufferLength(5));
      writer.encrypt(utf8('hello'), value);
      const failures: [Uint8Array, Uint8Array, () => void][] = [
        [value, new Uint8Array(5), () => undefined], // another provider's key
        [utf8('not a value'), new Uint8Array(5), () => undefined],
        [value, new Uint8Array(4), () => undefined], // too small
      ];
      const reader = InMemoryCryptoProvider.create(algorithm);
      for (const [input, result] of failures) {
        result.fill(0x41);
        assert.throws(() => (result.length === 4 ? writer : reader).decrypt(input, result));
        assert.ok(isZero(result));
      }
      writer.close();
      const result = new Uint8Array(5).fill(0x41);
      assert.throws(() => writer.decrypt(value, result), ClosedError);
      assert.ok(isZero(result));
    });
  });
}

function roundTripDecrypt(provider: InMemoryCryptoProvider, value: Uint8Array): string {
  const result = new Uint8Array(provider.maxPlaintextLength(value.length));
  return new TextDecoder().decode(result.subarray(0, provider.decrypt(value, result)));
}

describe('ManagedCryptoProviderFactory', () => {
  it('mints managed ephemeral keys of the algorithm asked for', async () => {
    const factory = new ManagedCryptoProviderFactory();
    for (const algorithm of algorithms) {
      const provider = factory.createEphemeral(algorithm);
      assert.ok(provider instanceof InMemoryCryptoProvider);
      assert.equal(provider.algorithm, algorithm);
      await provider.close();
    }
    assert.throws(() => factory.createEphemeral(0 as AeadAlgorithm), InvalidArgumentError);
  });

  it('refuses key files and native ephemeral keys, which need the native library', async () => {
    const factory = new ManagedCryptoProviderFactory();
    await assert.rejects(factory.openKeyFile('svc', '/etc/app/key.v1'), (e: unknown) => e instanceof UnsupportedPlatformError && e.message.includes('/etc/app/key.v1'));
    await assert.rejects(factory.createNativeEphemeral(), UnsupportedPlatformError);
  });
});
