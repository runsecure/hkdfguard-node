// The shared PKCS#12 reader's building blocks: the PKCS#12 key derivation, the BMPString password,
// the iteration budget and the DER reader. Reading whole files - the fixtures OpenSSL, keytool and
// .NET wrote, and the refusals - is tested where each package reads them: options-certificate's
// pkcs12.test.ts and loader.test.ts, and integration-hashicorpvault's tls.test.ts.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { describe, it } from 'node:test';
import * as der from './der.js';
import { DerError } from './der.js';
import { bmpPassword, IterationBudget, MAX_ITERATIONS, MAX_TOTAL_ITERATIONS, MIN_ITERATIONS, Pkcs12Error, pkcs12Kdf, readPkcs12 } from './pkcs12.js';

const utf8 = (text: string) => Buffer.from(text, 'utf8');
const kind = (expected: string) => (error: unknown) => error instanceof Pkcs12Error && error.kind === expected;

describe('password-based encryption', () => {
  it('writes the password as a big-endian UTF-16 BMPString with a terminator, and refuses one that isn\'t UTF-8', () => {
    assert.deepEqual(bmpPassword(undefined), Buffer.from([0, 0]));
    assert.deepEqual(bmpPassword(new Uint8Array(0)), Buffer.alloc(0));
    for (const text of ['a', 'pässwörd', '€', '𝄞 clef']) {
      assert.deepEqual(bmpPassword(utf8(text)), Buffer.concat([Buffer.from(text, 'utf16le').swap16(), Buffer.from([0, 0])]), text);
    }
    for (const bad of [[0xff], [0xc3], [0xed, 0xa0, 0x80], [0xc0, 0xaf], [0xf0, 0x9d, 0x84]]) {
      assert.throws(() => bmpPassword(Buffer.from(bad)), kind('wrongPassword'), String(bad));
    }
  });

  it("derives RFC 7292's keys", () => {
    // RFC 7292 B.2 written out once more, plainly, for a SHA-1 key of 24 bytes (two digests).
    const bmp = bmpPassword(utf8('pässwörd-123'));
    const salt = Buffer.from('saltsalt');
    const iterations = 3;
    const v = 64;
    const u = 20;
    const fill = (data: Buffer) => Buffer.from(Array.from({ length: v * Math.ceil(data.length / v) }, (_, i) => data[i % data.length]!));
    const input = Buffer.concat([fill(salt), fill(bmp)]);
    let out = Buffer.alloc(0);
    while (out.length < 24) {
      let a = createHash('sha1').update(Buffer.alloc(v, 1)).update(input).digest();
      for (let i = 1; i < iterations; i++) a = createHash('sha1').update(a).digest();
      out = Buffer.concat([out, a]);
      const b = BigInt(`0x${Buffer.from(Array.from({ length: v }, (_, k) => a[k % u]!)).toString('hex')}`);
      for (let block = 0; block < input.length; block += v) {
        const value = (BigInt(`0x${input.subarray(block, block + v).toString('hex')}`) + b + 1n) % (1n << BigInt(8 * v));
        Buffer.from(value.toString(16).padStart(2 * v, '0'), 'hex').copy(input, block);
      }
    }
    assert.deepEqual(pkcs12Kdf('sha1', bmp, salt, iterations, 1, 24), out.subarray(0, 24));
  });

  it("bounds an iteration count, and every file's total in hash blocks", () => {
    const budget = new IterationBudget();
    for (const bad of [0, -1, MAX_ITERATIONS + 1, 1.5]) assert.throws(() => budget.spend(bad), kind('malformed'));
    for (let spent = 0; spent < MAX_TOTAL_ITERATIONS; spent += MAX_ITERATIONS) budget.spend(MAX_ITERATIONS);
    assert.throws(() => budget.spend(MIN_ITERATIONS), (error: unknown) => kind('malformed')(error) && /iteration count/.test((error as Error).message));
    // Two blocks a derivation cost twice: half the derivations fit.
    const blocks = new IterationBudget();
    for (let spent = 0; spent < MAX_TOTAL_ITERATIONS; spent += 2 * MAX_ITERATIONS) blocks.spend(MAX_ITERATIONS, 2);
    assert.equal(blocks.spent, MAX_TOTAL_ITERATIONS);
    assert.throws(() => blocks.spend(MIN_ITERATIONS, 1), kind('malformed'));
  });

  it('refuses a count below the floor, a MAC count of 1 among them', () => {
    const budget = new IterationBudget();
    for (const low of [1, MIN_ITERATIONS - 1]) {
      assert.throws(() => budget.spend(low), (error: unknown) => kind('unsupported')(error) && /below the 1000 required/.test((error as Error).message));
    }
    budget.spend(MIN_ITERATIONS);
    assert.equal(budget.spent, MIN_ITERATIONS);
  });
});

describe('readPkcs12', () => {
  it("names the file as the caller's noun, and says what isn't PKCS#12", () => {
    for (const data of [Buffer.alloc(0), Buffer.from('not a pfx at all'), Buffer.from([0x30, 0x03, 0x02, 0x01, 0x03])]) {
      assert.throws(() => readPkcs12(data, utf8('x'), { requireIntegrity: true, noun: 'store' }),
        (error: unknown) => kind('malformed')(error) && /isn't a PKCS#12 store/.test((error as Error).message));
    }
  });

  it('requires the MAC only when asked to', () => {
    // A version 3 PFX of nothing: data holding an empty authenticated safe, with no MAC.
    const empty = der.encode(der.SEQUENCE, der.encodeInteger(3), der.encode(der.SEQUENCE, der.encodeOid('1.2.840.113549.1.7.1'),
      der.encode(der.CONTEXT_0, der.encode(der.OCTET_STRING, der.encode(der.SEQUENCE)))));
    assert.throws(() => readPkcs12(empty, utf8('x'), { requireIntegrity: true }), kind('noMac'));
    const contents = readPkcs12(empty, undefined, { requireIntegrity: false });
    assert.equal(contents.certificates.length + contents.keys.length, 0);
  });
});

describe('key bags with malformed attributes', () => {
  // A version 3 PFX, no MAC, holding one bag whose attributes name an OID that isn't one (06 01 80).
  const pfxWith = (bagType: string, value: Buffer) => {
    const badAttributes = der.encode(der.SET, der.encode(der.SEQUENCE, Buffer.from([0x06, 0x01, 0x80]), der.encode(der.SET)));
    const bag = der.encode(der.SEQUENCE, der.encodeOid(bagType), der.encode(der.CONTEXT_0, value), badAttributes);
    const data = (content: Buffer) => der.encode(der.SEQUENCE, der.encodeOid('1.2.840.113549.1.7.1'), der.encode(der.CONTEXT_0, der.encode(der.OCTET_STRING, content)));
    return der.encode(der.SEQUENCE, der.encodeInteger(3), data(der.encode(der.SEQUENCE, data(der.encode(der.SEQUENCE, bag)))));
  };

  it('refuses a plain key bag before copying its key, so no copy is left unwiped', () => {
    const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'der', type: 'pkcs8' });
    const pfx = pfxWith('1.2.840.113549.1.12.10.1.1', key);
    const allocated: Buffer[] = [];
    const alloc = Buffer.alloc;
    Buffer.alloc = ((size: number, ...rest: unknown[]) => {
      const buffer = (alloc as (...a: unknown[]) => Buffer)(size, ...rest);
      allocated.push(buffer);
      return buffer;
    }) as typeof Buffer.alloc;
    try {
      assert.throws(() => readPkcs12(pfx, undefined, { requireIntegrity: false }), kind('malformed'));
    } finally {
      Buffer.alloc = alloc;
    }
    assert.ok(!allocated.some((buffer) => buffer.includes(key)), 'a copy of the key was left in memory');
  });

  it('refuses a shrouded key bag before decrypting its key', () => {
    // Encrypted under an algorithm nobody supports: decrypting it would fail as unsupported.
    const encrypted = der.encode(der.SEQUENCE, der.encode(der.SEQUENCE, der.encodeOid('1.2.3.4')), der.encode(der.OCTET_STRING, Buffer.alloc(16)));
    const pfx = pfxWith('1.2.840.113549.1.12.10.1.2', encrypted);
    assert.throws(() => readPkcs12(pfx, utf8('x'), { requireIntegrity: false }), kind('malformed'));
  });
});

describe('the DER reader', () => {
  it('refuses a container of too many elements quickly, before reading them all', () => {
    // 1 MiB of empty NULLs (05 00) in one SEQUENCE: over half a million elements.
    const nulls = Buffer.alloc(1024 * 1024);
    for (let i = 0; i < nulls.length; i += 2) nulls[i] = der.NULL;
    const element = der.read(der.encode(der.SEQUENCE, nulls));
    const started = performance.now();
    assert.throws(() => der.children(element), (error: unknown) => error instanceof DerError && /more than 4096 elements/.test((error as Error).message));
    assert.throws(() => der.sequence(element, 'A list', 0, 3), (error: unknown) => error instanceof DerError && /A list has more than 3 elements/.test((error as Error).message));
    assert.throws(() => der.only(der.read(der.encode(der.CONTEXT_0, nulls)), der.CONTEXT_0, 'A value'), /A value isn't one element/);
    assert.ok(performance.now() - started < 1000);
    assert.equal(der.children(der.read(der.encode(der.SEQUENCE, nulls.subarray(0, 2 * der.MAX_CHILDREN)))).length, der.MAX_CHILDREN);
  });

  // Security review L19: MAX_CHILDREN held per container only, and not in the walk of an indefinite length.
  it('refuses an indefinite length of too many elements as it is read, before walking them all', () => {
    // 30 80, two million empty OCTET STRINGs (04 00), then end-of-contents: 4 MiB.
    const count = 2 * 1024 * 1024 - 2;
    const data = Buffer.alloc(2 + 2 * count + 2);
    data[0] = der.SEQUENCE;
    data[1] = 0x80;
    for (let i = 0; i < count; i++) data[2 + 2 * i] = der.OCTET_STRING;
    const started = performance.now();
    assert.throws(() => der.read(data), (error: unknown) => error instanceof DerError && /more than 4096 elements/.test((error as Error).message));
    assert.ok(performance.now() - started < 200, `${performance.now() - started} ms`);
  });

  it('bounds the elements one read walks through nested indefinite lengths', () => {
    // 512 indefinite-length SEQUENCEs of 4,000 empty OCTET STRINGs each, inside one more: every
    // container is under MAX_CHILDREN, but the read would walk two million elements.
    const inner = Buffer.concat([Buffer.from([der.SEQUENCE, 0x80]), Buffer.alloc(8000).fill(Buffer.from([der.OCTET_STRING, 0])), Buffer.from([0, 0])]);
    const data = Buffer.concat([Buffer.from([der.SEQUENCE, 0x80]), ...Array<Buffer>(512).fill(inner), Buffer.from([0, 0])]);
    const started = performance.now();
    assert.throws(() => der.read(data), (error: unknown) => error instanceof DerError && /More than 65536 elements/.test((error as Error).message));
    assert.ok(performance.now() - started < 200, `${performance.now() - started} ms`);
    // A few levels of real BER still read.
    const small = Buffer.concat([Buffer.from([der.SEQUENCE, 0x80]), inner.subarray(0, 2 + 200), Buffer.from([0, 0, 0, 0])]);
    assert.equal(der.children(der.children(der.read(small))[0]!).length, 100);
  });

  it('bounds the segments of a constructed OCTET STRING across every level of nesting', () => {
    // A constructed OCTET STRING (24) of 128 constructed ones, each of 4,096 empty segments: about
    // 1 MiB, every level under MAX_CHILDREN, half a million segments in all.
    const CONSTRUCTED_OCTETS = der.OCTET_STRING | 0x20;
    const empties = Buffer.alloc(2 * der.MAX_CHILDREN).fill(Buffer.from([der.OCTET_STRING, 0]));
    const middle = der.encode(CONSTRUCTED_OCTETS, empties);
    const outer = der.read(der.encode(CONSTRUCTED_OCTETS, ...Array<Buffer>(128).fill(middle)));
    const started = performance.now();
    assert.throws(() => der.octets(outer, 'The contents'), (error: unknown) => error instanceof DerError && /more than 65536 segments/.test((error as Error).message));
    assert.ok(performance.now() - started < 1000, `${performance.now() - started} ms`);
    // Empty constructed segments count too (security review R2): 64 of 2,048 each, holding nothing.
    const emptyConstructed = der.encode(CONSTRUCTED_OCTETS, Buffer.alloc(2 * 2048).fill(Buffer.from([CONSTRUCTED_OCTETS, 0])));
    const hollow = der.read(der.encode(CONSTRUCTED_OCTETS, ...Array<Buffer>(64).fill(emptyConstructed)));
    assert.throws(() => der.octets(hollow, 'The contents'), (error: unknown) => error instanceof DerError && /more than 65536 segments/.test((error as Error).message));
    // Nested segments still join, in order.
    const nested = der.encode(CONSTRUCTED_OCTETS, der.encode(der.OCTET_STRING, Buffer.from('ab')),
      der.encode(CONSTRUCTED_OCTETS, der.encode(der.OCTET_STRING, Buffer.from('cd')), der.encode(der.OCTET_STRING, Buffer.from('e'))),
      der.encode(der.OCTET_STRING));
    assert.equal(der.octets(der.read(nested), 'The contents').toString(), 'abcde');
  });

  it("refuses what isn't DER", () => {
    for (const data of [[0x30], [0x30, 0x05, 0x02, 0x01], [0x04, 0x80, 0x00, 0x00], [0x30, 0x80, 0x02, 0x01, 0x01], [0x30, 0x85, 0xff, 0xff, 0xff, 0xff, 0xff],
      [0x02, 0x01, 0x01, 0x00], [0x1f, 0x81, 0x00, 0x00]]) {
      assert.throws(() => der.read(Buffer.from(data)), DerError, String(data));
    }
  });

  it('reads back what it writes', () => {
    assert.equal(der.oid(der.read(der.encodeOid('1.2.840.113549.1.12.10.1.2'))), '1.2.840.113549.1.12.10.1.2');
    assert.equal(der.oid(der.read(der.encodeOid('2.999.3'))), '2.999.3');
    assert.equal(der.integer(der.read(der.encodeInteger(600000)), 'n'), 600000);
    assert.equal(der.integer(der.read(der.encodeInteger(128)), 'n'), 128);
    const long = Buffer.alloc(70000, 7);
    assert.deepEqual(der.octets(der.read(der.encode(der.OCTET_STRING, long)), 'x'), long);
    const spki = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'der', type: 'spki' });
    assert.ok(createPublicKey({ key: der.read(spki).encoding, format: 'der', type: 'spki' }));
  });
});
