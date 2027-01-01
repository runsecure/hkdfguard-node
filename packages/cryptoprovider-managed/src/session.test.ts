import { strict as assert } from 'node:assert';
import { createDecipheriv, randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import {
  AeadAlgorithm, AuthenticationFailedError, ClosedError, EncryptionLimitReachedError, InvalidArgumentError, isZero, UnsupportedPlatformError,
} from '@runsecure/hkdfguard-abstractions';
import { HkdfGuardTelemetry } from '@runsecure/hkdfguard-diagnostics';
import type { Logger } from '@runsecure/hkdfguard-diagnostics';
import { useSpanRecorder } from '@runsecure/hkdfguard-test-support';
import { AeadSession, deriveChaCha20Poly1305Key, EncryptionBudget, isAlgorithmSupported, OVERHEAD, sessionKeyForTests } from './session.js';

const utf8 = (s: string) => new TextEncoder().encode(s);
const algorithms = [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305] as const;

function encrypt(session: AeadSession, plaintext: string, aad?: Uint8Array): Uint8Array {
  const result = new Uint8Array(utf8(plaintext).length + OVERHEAD);
  assert.equal(session.encrypt(utf8(plaintext), result, aad), result.length);
  return result;
}

function decrypt(session: AeadSession, ciphertext: Uint8Array, aad?: Uint8Array): string {
  const result = new Uint8Array(ciphertext.length - OVERHEAD);
  return new TextDecoder().decode(result.subarray(0, session.decrypt(ciphertext, result, aad)));
}

for (const algorithm of algorithms) describe(`AeadSession (${algorithm === AeadAlgorithm.Aes256Gcm ? 'AES-256-GCM' : 'ChaCha20-Poly1305'})`, () => {
  const newSession = (key = new Uint8Array(randomBytes(32))) => new AeadSession(algorithm, key, new EncryptionBudget());

  it('round-trips with and without AAD', () => {
    const session = newSession();
    assert.equal(decrypt(session, encrypt(session, 'hello')), 'hello');
    assert.equal(decrypt(session, encrypt(session, 'héllo ✓', utf8('purpose')), utf8('purpose')), 'héllo ✓');
  });

  it('writes [nonce | ciphertext | tag], decryptable by the standard cipher under the DEK (or K_chacha) - the layout every port shares', () => {
    const dek = new Uint8Array(randomBytes(32));
    const ciphertext = encrypt(newSession(Uint8Array.from(dek)), 'interop', utf8('aad'));
    const [cipher, key] = algorithm === AeadAlgorithm.Aes256Gcm ? ['aes-256-gcm', dek] as const : ['chacha20-poly1305', deriveChaCha20Poly1305Key(dek)] as const;
    const decipher = createDecipheriv(cipher as 'aes-256-gcm', key, ciphertext.subarray(0, 12), { authTagLength: 16 });
    decipher.setAAD(utf8('aad'));
    decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
    const plaintext = Buffer.concat([decipher.update(ciphertext.subarray(12, ciphertext.length - 16)), decipher.final()]);
    assert.equal(plaintext.toString(), 'interop');
  });

  it('refuses wrong AAD or tampered ciphertext, writing nothing to the result', () => {
    const session = newSession();
    const ciphertext = encrypt(session, 'hello', utf8('right'));
    const tampered = Uint8Array.from(ciphertext);
    tampered[12]! ^= 0xff;
    for (const [bytes, aad] of [[ciphertext, utf8('wrong')], [tampered, utf8('right')]] as const) {
      const result = new Uint8Array(5).fill(0xab);
      assert.throws(() => session.decrypt(bytes, result, aad), AuthenticationFailedError);
      assert.deepEqual(result, new Uint8Array(5).fill(0xab));
    }
  });

  it('refuses bad lengths', () => {
    const session = newSession();
    const ciphertext = encrypt(session, 'hello');
    assert.throws(() => session.encrypt(utf8('hello'), new Uint8Array(5 + OVERHEAD - 1)), InvalidArgumentError);
    assert.throws(() => session.decrypt(new Uint8Array(OVERHEAD - 1), new Uint8Array(4)), InvalidArgumentError);
    assert.throws(() => session.decrypt(ciphertext, new Uint8Array(4)), InvalidArgumentError);
  });

  it('refuses a plaintext sharing memory with the bytes it would write, before encrypting', () => {
    const session = newSession();
    const plain = utf8('in place');
    // In place: the plaintext at the start of its own result buffer, as one buffer would invite.
    const buffer = new Uint8Array(plain.length + OVERHEAD);
    buffer.set(plain);
    assert.throws(() => session.encrypt(buffer.subarray(0, plain.length), buffer), InvalidArgumentError);
    // At the end of it, still under the tag.
    const tail = new Uint8Array(plain.length + OVERHEAD + 4);
    assert.throws(() => session.encrypt(tail.subarray(OVERHEAD), tail.subarray(0, plain.length + OVERHEAD)), InvalidArgumentError);
    assert.equal(session.budget.count, 0, 'nothing was encrypted');
    // The same buffer, but past every byte written: no overlap, and it works.
    const apart = new Uint8Array(2 * (plain.length + OVERHEAD));
    apart.set(plain, plain.length + OVERHEAD);
    const written = session.encrypt(apart.subarray(plain.length + OVERHEAD, 2 * plain.length + OVERHEAD), apart);
    assert.equal(decrypt(session, apart.subarray(0, written)), 'in place');
  });

  it('refuses a bad key, zeroing what it was given', () => {
    for (const key of [new Uint8Array(16).fill(1), new Uint8Array(33).fill(1), new Uint8Array(32)]) {
      assert.throws(() => newSession(key), InvalidArgumentError);
      assert.ok(isZero(key));
    }
  });

  it('takes ownership of the DEK: keeps it for AES-GCM, derives K_chacha from it and zeroes it for ChaCha20-Poly1305', () => {
    const dek = new Uint8Array(randomBytes(32));
    const copy = Uint8Array.from(dek);
    const session = newSession(dek);
    assert.equal(session.algorithm, algorithm);
    if (algorithm === AeadAlgorithm.Aes256Gcm) {
      assert.equal(sessionKeyForTests(session), dek);
    } else {
      assert.ok(isZero(dek));
      assert.deepEqual(sessionKeyForTests(session), deriveChaCha20Poly1305Key(copy));
    }
  });

  it('encrypts an empty plaintext to an authenticated empty message', () => {
    const session = newSession();
    const ciphertext = encrypt(session, '', utf8('aad'));
    assert.equal(ciphertext.length, OVERHEAD);
    assert.equal(session.decrypt(ciphertext, new Uint8Array(0), utf8('aad')), 0);
    assert.throws(() => session.decrypt(ciphertext, new Uint8Array(0), utf8('other')), AuthenticationFailedError);
  });

  it('zeroes the plaintext on success and on failure', () => {
    const session = newSession();
    const ok = utf8('secret');
    session.encrypt(ok, new Uint8Array(64));
    const failed = utf8('secret');
    assert.throws(() => session.encrypt(failed, new Uint8Array(1)));
    assert.ok(isZero(ok) && isZero(failed));
  });

  it('close zeroes the key, and later operations throw ClosedError', () => {
    const session = newSession();
    const ciphertext = encrypt(session, 'x');
    session.close();
    session.close();
    assert.ok(isZero(sessionKeyForTests(session)));
    const plaintext = utf8('still here');
    assert.throws(() => session.encrypt(plaintext, new Uint8Array(64)), ClosedError);
    assert.ok(isZero(plaintext), 'Encrypt zeroes its plaintext even when closed');
    assert.throws(() => session.decrypt(ciphertext, new Uint8Array(4)), ClosedError);
  });

  it('uses a fresh nonce every time', () => {
    const session = newSession();
    const nonces = new Set<string>();
    for (let i = 0; i < 2000; i++) {
      nonces.add(Buffer.from(encrypt(session, 'x').subarray(0, 12)).toString('hex'));
    }
    assert.equal(nonces.size, 2000);
  });

  it('still round-trips with sensitive logging and a tracer', async () => {
    const recorder = useSpanRecorder();
    const telemetry = HkdfGuardTelemetry.cryptoProviderManaged;
    telemetry.enableSensitiveLogging = true;
    try {
      const session = newSession();
      assert.equal(decrypt(session, encrypt(session, 'hello')), 'hello');
      assert.ok(recorder.spans().some((s) => s.events.length > 0));
      const names = recorder.spans().map((s) => s.name);
      assert.ok(names.includes('hkdfguard.crypto_provider_managed.encrypt') && names.includes('hkdfguard.crypto_provider_managed.decrypt'));
      const expected = algorithm === AeadAlgorithm.Aes256Gcm ? 'Aes256Gcm' : 'ChaCha20Poly1305';
      assert.ok(recorder.spans().every((span) => span.attributes['hkdfguard.algorithm'] === expected));
    } finally {
      telemetry.enableSensitiveLogging = false;
      await recorder.dispose();
    }
  });
});

describe('AeadSession algorithms', () => {
  it('are both supported by this Node', () => {
    assert.ok(isAlgorithmSupported(AeadAlgorithm.Aes256Gcm) && isAlgorithmSupported(AeadAlgorithm.ChaCha20Poly1305));
  });

  it('refuses an unknown algorithm, zeroing the DEK', () => {
    const dek = new Uint8Array(randomBytes(32));
    assert.throws(() => new AeadSession(3 as AeadAlgorithm, dek, new EncryptionBudget()),
      (e: unknown) => e instanceof InvalidArgumentError && e.code === 'ERR_HKDFGUARD_INVALID_ALGORITHM');
    assert.ok(isZero(dek));
    assert.ok(UnsupportedPlatformError); // what an OpenSSL without the cipher raises
  });

  it('never opens one algorithm\'s message with the other', () => {
    const dek = new Uint8Array(randomBytes(32));
    const aes = new AeadSession(AeadAlgorithm.Aes256Gcm, Uint8Array.from(dek), new EncryptionBudget());
    const chacha = new AeadSession(AeadAlgorithm.ChaCha20Poly1305, Uint8Array.from(dek), new EncryptionBudget());
    assert.throws(() => decrypt(chacha, encrypt(aes, 'aes')), AuthenticationFailedError);
    assert.throws(() => decrypt(aes, encrypt(chacha, 'chacha')), AuthenticationFailedError);
  });
});

describe('the encryption budget warning', () => {
  /** A logger whose every method throws, as a misconfigured one might. */
  const throwing: Logger = {
    debug: () => { throw new Error('logger down'); },
    info: () => { throw new Error('logger down'); },
    warn: () => { throw new Error('logger down'); },
    error: () => { throw new Error('logger down'); },
  };

  it("still encrypts the value that crosses the threshold when the logger throws, and the result decrypts", () => {
    const session = new AeadSession(AeadAlgorithm.Aes256Gcm, new Uint8Array(randomBytes(32)), new EncryptionBudget(2, 10), throwing);
    const first = encrypt(session, 'before the threshold');
    const crossing = encrypt(session, 'at the threshold'); // the warning: the logger throws here
    const after = encrypt(session, 'after it');
    assert.equal(session.budget.count, 3);
    assert.deepEqual([first, crossing, after].map((c) => decrypt(session, c)), ['before the threshold', 'at the threshold', 'after it']);
  });

  it('still encrypts at the threshold when the tracer throws too', async () => {
    const recorder = useSpanRecorder();
    const telemetry = HkdfGuardTelemetry.cryptoProviderManaged;
    const original = telemetry.withSpan.bind(telemetry);
    // A span whose addEvent throws, as a broken tracer provider's might.
    telemetry.withSpan = ((name: string, run: (span: object) => unknown) => original(name, (span) => run(new Proxy(span, {
      get: (target, property) => (property === 'addEvent' ? () => { throw new Error('tracer down'); } : Reflect.get(target, property)),
    })))) as unknown as typeof telemetry.withSpan;
    try {
      const session = new AeadSession(AeadAlgorithm.ChaCha20Poly1305, new Uint8Array(randomBytes(32)), new EncryptionBudget(1, 10), throwing);
      assert.equal(decrypt(session, encrypt(session, 'at the threshold')), 'at the threshold');
    } finally {
      telemetry.withSpan = original;
      await recorder.dispose();
    }
  });
});

describe('EncryptionBudget', () => {
  it('defaults to half and an eighth of the NIST limit', () => {
    const budget = new EncryptionBudget();
    assert.equal(budget.limit, 2 ** 31);
    assert.equal(budget.warningThreshold, 2 ** 28);
  });

  it('warns exactly once, at the threshold', () => {
    const budget = new EncryptionBudget(3, 10);
    assert.deepEqual(Array.from({ length: 6 }, () => budget.consume()), [false, false, true, false, false, false]);
  });

  it('refuses past the limit, leaving the count at the limit', () => {
    const budget = new EncryptionBudget(1, 2);
    budget.consume();
    budget.consume();
    assert.throws(() => budget.consume(), EncryptionLimitReachedError);
    assert.equal(budget.count, 2);
  });

  it('refuses an invalid threshold or limit', () => {
    for (const [threshold, limit] of [[0, 10], [11, 10], [1, 0]] as const) {
      assert.throws(() => new EncryptionBudget(threshold, limit), InvalidArgumentError);
    }
  });

});
