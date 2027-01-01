import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { createDecipheriv, createHash, randomBytes, type DecipherChaCha20Poly1305 } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { PassThrough, Transform, Writable } from 'node:stream';
import { describe, it } from 'node:test';
import {
  AeadAlgorithm, AuthenticationFailedError, ClosedError, configurationAad, EncryptionLimitReachedError, InvalidArgumentError, InvalidConfigurationKeyError, isZero,
  KeyNotFoundError, type EncryptedFormatProvider,
} from '@runsecure/hkdfguard-abstractions';
import { CollectingStream, dekOf, TestFormatProvider } from '@runsecure/hkdfguard-test-support';
import { base64Bytes } from './codec.js';
import { PipelineDataProtector, pipelineForTests, pipelineSessionForTests } from './pipeline.js';
import { providerForTests } from './provider.js';
import { EncryptionBudget, sessionKeyForTests } from './session.js';

const id = 'Pipeline:Secret';
const newPipeline = () => new PipelineDataProtector(new TestFormatProvider(), 42);

function decrypt(p: PipelineDataProtector, formatted: string, identifier: string): string {
  const result = new Uint8Array(p.maxDecryptedLength(formatted));
  return new TextDecoder().decode(result.subarray(0, p.decrypt(formatted, identifier, result)));
}

describe('PipelineDataProtector', () => {
  it('refuses text holding half of a surrogate pair, which has no UTF-8, without quoting it', () => {
    const p = newPipeline();
    for (const text of ['s3cret\ud800', '\udc00s3cret']) {
      assert.throws(() => p.encrypt(text, 'id'), (e: unknown) => e instanceof InvalidArgumentError && !e.message.includes('s3cret'));
    }
    assert.equal(decrypt(p, p.encrypt('\ud83d\ude00', 'id'), 'id'), '\ud83d\ude00');
  });

  it('round-trips strings and bytes', () => {
    const p = newPipeline();
    for (const plaintext of ['hello', 'héllo wörld ✓ 🔐', '']) {
      assert.equal(decrypt(p, p.encrypt(plaintext, id), id), plaintext);
    }
    assert.equal(decrypt(p, p.encrypt(new TextEncoder().encode('bytes'), id), id), 'bytes');
  });

  it("leaves the caller's plaintext bytes alone", () => {
    const plaintext = new TextEncoder().encode("caller's copy");
    newPipeline().encrypt(plaintext, id);
    assert.equal(new TextDecoder().decode(plaintext), "caller's copy");
  });

  it('refuses an empty or invalid identifier', () => {
    const p = newPipeline();
    const formatted = p.encrypt('hello', id);
    for (const identifier of ['', 'Key\uD800']) {
      assert.throws(() => p.encrypt('hello', identifier), InvalidConfigurationKeyError);
      assert.throws(() => decrypt(p, formatted, identifier), InvalidConfigurationKeyError);
    }
  });

  it('treats identifiers as case-insensitive, like configuration keys', () => {
    const p = newPipeline();
    const formatted = p.encrypt('hello', id);
    for (const lookup of ['pipeline:secret', 'PIPELINE:SECRET']) assert.equal(decrypt(p, formatted, lookup), 'hello');
  });

  it('binds each value to its identifier exactly', () => {
    const p = newPipeline();
    const long = `${'Section:'.repeat(60)}Leaf`;
    assert.equal(decrypt(p, p.encrypt('hello', long), long), 'hello');
    assert.throws(() => decrypt(p, p.encrypt('hello', long), `${long}X`), AuthenticationFailedError);
    const admin = p.encrypt('admin-secret', 'ConnectionStrings:Admin');
    assert.equal(decrypt(p, p.encrypt('reporting-secret', 'ConnectionStrings:Reporting'), 'ConnectionStrings:Reporting'), 'reporting-secret');
    assert.throws(() => decrypt(p, admin, 'ConnectionStrings:Reporting'), AuthenticationFailedError);
  });

  it('stamps the key version and never repeats output', () => {
    const p = newPipeline();
    const formatted = p.encrypt('hello', id);
    assert.equal(p.keyVersion, 42);
    assert.ok(formatted.startsWith('enc::v42::') && !formatted.includes('hello'));
    assert.notEqual(formatted, p.encrypt('hello', id));
  });

  it('fails for another version, another instance, or malformed input', () => {
    const p = newPipeline();
    const formatted = p.encrypt('hello', id);
    assert.throws(() => decrypt(p, formatted.replace('v42', 'v7'), id), KeyNotFoundError);
    assert.throws(() => decrypt(newPipeline(), formatted, id), AuthenticationFailedError);
    assert.throws(() => p.decrypt('not-a-valid-format', id, new Uint8Array(16)));
  });

  it('hands its key over only through writeDek, as base64', async () => {
    // keyBase64 returned the protector's own buffer, a second way out (security review L41): gone.
    const key = new Uint8Array(randomBytes(32));
    const p = pipelineForTests(new TestFormatProvider(), 1, { key: Uint8Array.from(key) });
    assert.ok(!('keyBase64' in p));
    const stream = new CollectingStream();
    await p.writeDek(stream);
    assert.equal(stream.bytes.toString('latin1'), Buffer.from(key).toString('base64'));
    p.close();
  });

  it('encodes base64 byte to byte, matching Node for every length and byte value', () => {
    for (let length = 0; length <= 66; length++) {
      const data = new Uint8Array(randomBytes(length));
      assert.equal(new TextDecoder().decode(base64Bytes(data)), Buffer.from(data).toString('base64'), `length ${length}`);
    }
    const every = Uint8Array.from({ length: 256 * 3 }, (_, i) => (i % 3 === 0 ? i / 3 : 255 - (i % 256)));
    assert.equal(new TextDecoder().decode(base64Bytes(every)), Buffer.from(every).toString('base64'));
    const allDigits = Uint8Array.from(Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', 'base64'));
    assert.equal(new TextDecoder().decode(base64Bytes(allDigits)), 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/');
  });

  it("counts against the key's budget", () => {
    const p = pipelineForTests(new TestFormatProvider(), 1, { budget: new EncryptionBudget(1, 2) });
    const formatted = p.encrypt('one', id);
    p.encrypt('two', id);
    assert.throws(() => p.encrypt('three', id), EncryptionLimitReachedError);
    assert.equal(p.encryptionCount, 2);
    assert.equal(decrypt(p, formatted, id), 'one');
  });

  it('close zeroes the key, and fails later use', async () => {
    const key = new Uint8Array(randomBytes(32));
    const p = pipelineForTests(new TestFormatProvider(), 1, { key });
    const formatted = p.encrypt('hello', id);
    p.close();
    p.close();
    assert.ok(isZero(key));
    assert.throws(() => p.encrypt('hello', id), ClosedError);
    assert.throws(() => decrypt(p, formatted, id), ClosedError);
    await assert.rejects(p.writeDek(new CollectingStream()), ClosedError);
  });

  for (const algorithm of [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305]) {
    it(`writes values a key file's provider of the same algorithm (${algorithm}) reads, and no other`, async () => {
      const key = new Uint8Array(randomBytes(32));
      const p = pipelineForTests(new TestFormatProvider(), 1, { key: Uint8Array.from(key) }, algorithm);
      assert.equal(p.algorithm, algorithm);
      const value = new TestFormatProvider().parse(p.encrypt('delivered', id)).value;
      const reader = providerForTests(algorithm, { dek: Uint8Array.from(key) });
      const result = new Uint8Array(reader.maxPlaintextLength(value.length));
      const written = reader.decrypt(value, result, configurationAad(id));
      assert.equal(new TextDecoder().decode(result.subarray(0, written)), 'delivered');
      const other = providerForTests(algorithm === AeadAlgorithm.Aes256Gcm ? AeadAlgorithm.ChaCha20Poly1305 : AeadAlgorithm.Aes256Gcm, { dek: key });
      assert.throws(() => other.decrypt(value, result, configurationAad(id)), AuthenticationFailedError);
      await reader.close();
      await other.close();
      p.close();
    });
  }

  it('defaults to AES-256-GCM', () => {
    assert.equal(newPipeline().algorithm, AeadAlgorithm.Aes256Gcm);
  });

  it('requires a 32-bit integer key version, before any key is made', () => {
    for (const version of [2 ** 31, -(2 ** 31) - 1, 1.5, Number.NaN, '1' as never]) {
      assert.throws(() => new PipelineDataProtector(new TestFormatProvider(), version), (e: Error) => e instanceof InvalidArgumentError && /32-bit integer/.test(e.message), String(version));
    }
    new PipelineDataProtector(new TestFormatProvider(), 2 ** 31 - 1).close();
  });

  it('requires a format provider', () => {
    assert.throws(() => new PipelineDataProtector(undefined as unknown as EncryptedFormatProvider, 1), InvalidArgumentError);
  });
});

describe('PipelineDataProtector.writeDek', () => {
  /** A Writable that keeps both the very chunk it is handed and a copy of it as it was then. */
  class RecordingStream extends Writable {
    readonly handed: Uint8Array[] = [];
    readonly copies: Buffer[] = [];

    constructor(private readonly delayMs = 0) {
      super({ highWaterMark: 1 });
    }

    override _write(chunk: Buffer, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
      this.handed.push(chunk);
      this.copies.push(Buffer.from(chunk));
      setTimeout(callback, this.delayMs);
    }
  }

  it('writes the base64 key as ASCII, without a line ending, and leaves the stream open', async () => {
    const key = new Uint8Array(randomBytes(32));
    const p = pipelineForTests(new TestFormatProvider(), 1, { key: Uint8Array.from(key) });
    const stdin = new RecordingStream();

    await p.writeDek(stdin);

    const written = Buffer.concat(stdin.copies);
    assert.deepEqual(written, Buffer.from(Buffer.from(key).toString('base64'), 'ascii'));
    assert.equal(written.length, 44);
    assert.ok(stdin.writable && !stdin.writableEnded);
  });

  it('zeroes the bytes it wrote once the stream accepts them', async () => {
    const p = newPipeline();
    const encoded = new Uint8Array(Buffer.from(Buffer.from(await dekOf(p)).toString('base64'), 'latin1'));
    const stdin = new RecordingStream(20);

    const writing = p.writeDek(stdin);
    await new Promise((resolve) => setTimeout(resolve, 5));
    assert.ok(stdin.handed.length === 1 && !isZero(stdin.handed[0]!), 'zeroed before the write called back');
    await writing;

    assert.ok(Buffer.isBuffer(stdin.handed[0]) && isZero(stdin.handed[0]!));
    assert.deepEqual(new Uint8Array(stdin.copies[0]!), encoded);
  });

  it('hands the key to a child process\'s standard input', async () => {
    const key = new Uint8Array(randomBytes(32));
    const p = pipelineForTests(new TestFormatProvider(), 1, { key: Uint8Array.from(key) });
    // Prints the length and SHA-256 of everything it reads, never the bytes.
    const child = spawn(process.execPath, ['-e', `
      const chunks = [];
      process.stdin.on('data', (c) => chunks.push(c)).on('end', () => {
        const all = Buffer.concat(chunks);
        process.stdout.write(all.length + ' ' + require('node:crypto').createHash('sha256').update(all).digest('hex'));
      });`], { stdio: ['pipe', 'pipe', 'inherit'] });
    let output = '';
    child.stdout.setEncoding('utf8').on('data', (c: string) => { output += c; });
    const exited = once(child, 'exit');

    await p.writeDek(child.stdin);
    child.stdin.end();
    assert.deepEqual(await exited, [0, null]);

    const expected = Buffer.from(Buffer.from(key).toString('base64'), 'ascii');
    assert.equal(output, `44 ${createHash('sha256').update(expected).digest('hex')}`);
  });

  it('refuses no stream, a closed protector and an aborted signal, writing nothing', async () => {
    const p = newPipeline();
    await assert.rejects(p.writeDek(undefined as unknown as Writable), TypeError);
    const stdin = new RecordingStream();
    await assert.rejects(p.writeDek(stdin, AbortSignal.abort()), { name: 'AbortError' });

    p.close();
    await assert.rejects(p.writeDek(stdin), ClosedError);
    assert.equal(stdin.copies.length, 0);
  });

  it('rejects with the stream\'s failure, and zeroes what it handed over', async () => {
    const p = newPipeline();
    let handed: Uint8Array | undefined;
    const failing = new Writable({
      write(chunk: Buffer, _encoding, callback) {
        handed = chunk;
        setImmediate(() => callback(new Error('EPIPE')));
      },
    });

    await assert.rejects(p.writeDek(failing), /EPIPE/);
    assert.ok(handed !== undefined && isZero(handed));

    const ended = new RecordingStream();
    ended.end();
    await assert.rejects(p.writeDek(ended), { code: 'ERR_HKDFGUARD_INVALID_STATE' });
  });

  it('refuses a Transform, which would hand its reader the very buffer it then zeroes', async () => {
    const p = newPipeline();
    for (const stream of [new PassThrough(), new Transform({ transform: (chunk, _e, callback) => callback(null, chunk) })]) {
      await assert.rejects(p.writeDek(stream), (e: unknown) => e instanceof TypeError && /Transform/.test((e as Error).message));
      assert.equal(stream.readableLength, 0, 'nothing reached its reader');
    }
  });

  it('on abort, destroys the stream and zeroes the key only once the stream lets go of it', async () => {
    const p = newPipeline();
    const controller = new AbortController();
    let handed: Uint8Array | undefined;
    // A write in flight the stream never finishes - a pipe whose reader has stopped reading - and a
    // destroy that, like closing a pipe's handle, lets go of it only later.
    const stuck = new Writable({
      write(chunk: Buffer) {
        handed = chunk;
        setImmediate(() => controller.abort(new Error('cancelled')));
      },
      destroy(error, callback) {
        setTimeout(() => callback(error), 20);
      },
    });

    await assert.rejects(p.writeDek(stuck, controller.signal), /cancelled/);

    assert.ok(stuck.destroyed, 'no more of the key can be written');
    assert.ok(handed !== undefined && !isZero(handed), 'not zeroed while the stream may still be reading it');
    if (!stuck.closed) await once(stuck, 'close');
    assert.ok(isZero(handed!), 'zeroed once the stream has closed');
  });
});

/** The native aead-sessions-v1 vectors' DEK and K_chacha: derived by the native library, not by this package. */
const vectors = JSON.parse(readFileSync(join(__dirname, '..', 'src', 'vectors', 'aead-sessions-v1-vectors.json'), 'utf8')) as
  { dek: string; chachapoly_key: { key: string } };
const VECTOR_DEK = new Uint8Array(Buffer.from(vectors.dek, 'hex'));
const VECTOR_K_CHACHA = new Uint8Array(Buffer.from(vectors.chachapoly_key.key, 'hex'));

describe('PipelineDataProtector (spec §9.1)', () => {
  it('takes no DEK through its public surface', async () => {
    // The package exports no hook, and its exports map keeps every module but the index out of reach.
    const index = require('@runsecure/hkdfguard-cryptoprovider-managed') as Record<string, unknown>;
    assert.deepEqual(Object.keys(index).sort(), [
      'ENCRYPTION_WARNING_THRESHOLD', 'InMemoryCryptoProvider', 'KEY_SIZE', 'MAX_ENCRYPTIONS_PER_KEY', 'ManagedCryptoProviderFactory',
      'NONCE_SIZE', 'OVERHEAD', 'PipelineDataProtector', 'TAG_SIZE', 'isAlgorithmSupported',
    ]);
    assert.throws(() => require('@runsecure/hkdfguard-cryptoprovider-managed/dist/pipeline.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });

    // The constructor takes a format provider, a version and an algorithm, and nothing more: a DEK
    // passed after them is ignored, and every protector makes its own.
    assert.equal(PipelineDataProtector.length, 2);
    const Constructor = PipelineDataProtector as unknown as new (...args: unknown[]) => PipelineDataProtector;
    const offered = Uint8Array.from(VECTOR_DEK);
    const p = new Constructor(new TestFormatProvider(), 1, AeadAlgorithm.Aes256Gcm, offered, { key: offered, dek: offered });
    const q = new PipelineDataProtector(new TestFormatProvider(), 1);
    const own = await dekOf(p);
    assert.notDeepEqual(own, VECTOR_DEK);
    assert.notDeepEqual(own, await dekOf(q));
    p.close();
    q.close();
  });

  it('hands over the DEK, never K_chacha, through writeDek', async () => {
    const p = pipelineForTests(new TestFormatProvider(), 1, { key: Uint8Array.from(VECTOR_DEK) }, AeadAlgorithm.ChaCha20Poly1305);
    const written: Buffer[] = [];
    await p.writeDek(new Writable({ write(chunk: Buffer, _encoding, callback) { written.push(Buffer.from(chunk)); callback(); } }));
    const handed = new Uint8Array(Buffer.from(Buffer.concat(written).toString('latin1'), 'base64'));
    assert.deepEqual(handed, VECTOR_DEK);
    assert.notDeepEqual(handed, VECTOR_K_CHACHA);
    p.close();
  });

  it('encrypts ChaCha20-Poly1305 values under K_chacha derived from the DEK, as an independent implementation reads them', () => {
    const p = pipelineForTests(new TestFormatProvider(), 1, { key: Uint8Array.from(VECTOR_DEK) }, AeadAlgorithm.ChaCha20Poly1305);
    const sealed = Buffer.from(Buffer.from(new TestFormatProvider().parse(p.encrypt('for the host', id)).value).toString('latin1'), 'base64');
    const decipher = createDecipheriv('chacha20-poly1305', VECTOR_K_CHACHA, sealed.subarray(0, 12), { authTagLength: 16 }) as DecipherChaCha20Poly1305;
    decipher.setAAD(configurationAad(id), { plaintextLength: sealed.length - 28 });
    decipher.setAuthTag(sealed.subarray(sealed.length - 16));
    const plaintext = Buffer.concat([decipher.update(sealed.subarray(12, sealed.length - 16)), decipher.final()]);
    assert.equal(plaintext.toString(), 'for the host');
    p.close();
  });

  for (const algorithm of [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305]) {
    it(`close zeroes the DEK and the session's key (${algorithm})`, () => {
      const key = Uint8Array.from(VECTOR_DEK);
      const p = pipelineForTests(new TestFormatProvider(), 1, { key }, algorithm);
      const sessionKey = sessionKeyForTests(pipelineSessionForTests(p));
      if (algorithm === AeadAlgorithm.ChaCha20Poly1305) assert.deepEqual(sessionKey, VECTOR_K_CHACHA);
      else assert.deepEqual(sessionKey, VECTOR_DEK);
      assert.notEqual(sessionKey, key); // the session holds a key of its own
      p.close();
      assert.ok(isZero(key), 'DEK');
      assert.ok(isZero(sessionKey), 'session key');
    });
  }
});
