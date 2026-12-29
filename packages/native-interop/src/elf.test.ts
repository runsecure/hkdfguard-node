import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { elfReadInterpreter, elfReadInterpreterFile, elfReadNeeded, elfReadNeededFile, elfReadSearchPaths, elfReadSearchPathsFile, elfReadVersionNote, elfReadVersionNoteFile } from './elf.js';
import { UntrustedError } from './errors.js';

const LOAD_ADDRESS = 0x40_0000n;

interface Options {
  withoutDynamic?: boolean;
  withoutStringTable?: boolean;
  withoutStringTableSize?: boolean;
  stringTableAddress?: bigint;
  neededOffset?: bigint;
  stringTableSizeAdjustment?: number;
  /** Raw bytes, so one can be invalid UTF-8. */
  rpath?: string | Uint8Array;
  runpath?: string | Uint8Array;
}

/** A minimal 64-bit little-endian ELF image: one PT_LOAD over the whole file, one PT_DYNAMIC, and a string table. */
function syntheticElf(needed: string[], o: Options = {}): Uint8Array {
  const header = 64, phdrs = 2 * 56;
  const strings: number[] = [0];
  const offsets: bigint[] = [];
  for (const name of needed) {
    offsets.push(o.neededOffset ?? BigInt(strings.length));
    for (const byte of new TextEncoder().encode(name)) strings.push(byte); // not spread: a name may be megabytes long
    strings.push(0);
  }
  const dynamic: [bigint, bigint][] = offsets.map((offset) => [1n, offset]);
  for (const [tag, value] of [[15n, o.rpath], [29n, o.runpath]] as const) {
    if (value === undefined) continue;
    dynamic.push([tag, BigInt(strings.length)]);
    strings.push(...(typeof value === 'string' ? new TextEncoder().encode(value) : value), 0);
  }
  const stringTableOffset = header + phdrs + (dynamic.length + 3) * 16;
  if (!o.withoutStringTable) {
    dynamic.push([5n, o.stringTableAddress ?? LOAD_ADDRESS + BigInt(stringTableOffset)]);
    if (!o.withoutStringTableSize) dynamic.push([10n, BigInt(strings.length + (o.stringTableSizeAdjustment ?? 0))]);
  }
  dynamic.push([0n, 0n]);

  const image = new Uint8Array(stringTableOffset + strings.length);
  const view = new DataView(image.buffer);
  image.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  view.setBigUint64(32, BigInt(header), true);
  view.setUint16(54, 56, true);
  view.setUint16(56, 2, true);
  const programHeader = (index: number, type: number, offset: bigint, address: bigint, size: bigint) => {
    const at = header + index * 56;
    view.setUint32(at, type, true);
    view.setBigUint64(at + 8, offset, true);
    view.setBigUint64(at + 16, address, true);
    view.setBigUint64(at + 32, size, true);
  };
  const dynamicOffset = header + phdrs;
  programHeader(0, 1, 0n, LOAD_ADDRESS, BigInt(image.length));
  programHeader(1, o.withoutDynamic ? 4 : 2, BigInt(dynamicOffset), LOAD_ADDRESS + BigInt(dynamicOffset), BigInt(dynamic.length * 16));
  dynamic.forEach(([tag, value], i) => {
    view.setBigInt64(dynamicOffset + i * 16, tag, true);
    view.setBigUint64(dynamicOffset + i * 16 + 8, value, true);
  });
  image.set(strings, stringTableOffset);
  return image;
}

const parse = (image: Uint8Array) => elfReadNeeded('test.so', (offset, count) => (offset + count <= image.length ? image.slice(offset, offset + count) : undefined));

describe('ELF DT_NEEDED', () => {
  it('reads every needed name in order', () => {
    assert.deepEqual(parse(syntheticElf(['libtss2-esys.so.0', 'libc.so.6'])), ['libtss2-esys.so.0', 'libc.so.6']);
  });

  it('finds no dependencies where there are none', () => {
    assert.deepEqual(parse(syntheticElf([])), []);
    assert.deepEqual(parse(syntheticElf([], { withoutStringTable: true })), []);
    assert.deepEqual(parse(syntheticElf(['ignored.so'], { withoutDynamic: true })), []);
  });

  it('refuses malformed images', () => {
    const base = () => syntheticElf(['x.so']);
    const edit = (f: (view: DataView, image: Uint8Array) => void) => { const image = base(); f(new DataView(image.buffer), image); return image; };
    const cases: [string, Uint8Array][] = [
      ['not an ELF file', edit((_, i) => { i[1] = 0x58; })],
      ['not a 64-bit little-endian', edit((_, i) => { i[4] = 1; })],
      ['not a 64-bit little-endian', edit((_, i) => { i[5] = 2; })],
      ['program header table is malformed', edit((v) => v.setUint16(56, 0, true))],
      ['out of range', edit((v) => v.setBigUint64(32, 0xffffffffffffffffn, true))],
      ['implausibly large', edit((v) => v.setBigUint64(64 + 56 + 32, 2n << 20n, true))],
      ['runs past the end', base().slice(0, 40)],
      ['runs past the end', base().slice(0, base().length - 3)],
      ['no string table', syntheticElf(['x.so'], { withoutStringTable: true })],
      ['no string table', syntheticElf(['x.so'], { withoutStringTableSize: true })],
      ['outside every loaded segment', syntheticElf(['x.so'], { stringTableAddress: 0x10n })],
      ['runs past its string table', syntheticElf(['x.so'], { neededOffset: 4096n })],
      ['runs past its string table', syntheticElf(['x.so'], { stringTableSizeAdjustment: -1 })],
    ];
    for (const [reason, image] of cases) {
      assert.throws(() => parse(image), (e: unknown) => e instanceof UntrustedError && e.message.includes('test.so') && e.message.includes(reason), reason);
    }
  });

  it('reads from a file', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'hkdfguard-elf-')), 'lib.so');
    writeFileSync(path, syntheticElf(['libc.so.6']));
    assert.deepEqual(elfReadNeededFile(path), ['libc.so.6']);
    writeFileSync(path, syntheticElf(['libc.so.6']).slice(0, 100));
    assert.throws(() => elfReadNeededFile(path), UntrustedError);
  });
});

describe('ELF DT_RPATH and DT_RUNPATH', () => {
  const searchPaths = (image: Uint8Array) => elfReadSearchPaths('test.so', (offset, count) => (offset + count <= image.length ? image.slice(offset, offset + count) : undefined));

  it('reads each, or none', () => {
    assert.deepEqual(searchPaths(syntheticElf(['libc.so.6'], { rpath: '$ORIGIN/../lib:/opt/é' })), { rpath: '$ORIGIN/../lib:/opt/é', runpath: undefined });
    assert.deepEqual(searchPaths(syntheticElf([], { rpath: '/a', runpath: '/b' })), { rpath: '/a', runpath: '/b' });
    assert.deepEqual(searchPaths(syntheticElf([], { rpath: '' })), { rpath: '', runpath: undefined });
    for (const image of [syntheticElf(['libc.so.6']), syntheticElf([], { withoutStringTable: true }), syntheticElf([], { withoutDynamic: true, rpath: '/a' })]) {
      assert.deepEqual(searchPaths(image), { rpath: undefined, runpath: undefined });
    }
    assert.deepEqual(parse(syntheticElf(['libc.so.6'], { rpath: '/a' })), ['libc.so.6']);
  });

  it('reads a string of any plausible length from a string table of any size', () => {
    // As node's own executable, whose table holds every V8 symbol it exports.
    const names = Array.from({ length: 30 }, (_, i) => `${i}`.padEnd(100_000, 'x'));
    const image = syntheticElf(names, { rpath: `/${'é'.repeat(4096)}` });
    assert.deepEqual(parse(image), names);
    assert.equal(searchPaths(image).rpath, `/${'é'.repeat(4096)}`);
    assert.throws(() => parse(syntheticElf(['x'.repeat(2 << 20)])), (e: unknown) => e instanceof UntrustedError && e.message.includes('a dependency name is implausibly long'));
  });

  it('refuses malformed ones', () => {
    const invalid = Uint8Array.of(0x2f, 0xff);
    for (const [reason, image] of [
      ['no string table', syntheticElf([], { rpath: '/a', withoutStringTable: true })],
      ['its DT_RPATH runs past its string table', syntheticElf([], { rpath: '/a', stringTableSizeAdjustment: -1 })],
      ['its DT_RUNPATH runs past its string table', syntheticElf([], { runpath: '/a', stringTableSizeAdjustment: -1 })],
      ["its DT_RPATH isn't valid UTF-8", syntheticElf([], { rpath: invalid })],
      ["its DT_RUNPATH isn't valid UTF-8", syntheticElf([], { runpath: invalid })],
    ] as const) {
      assert.throws(() => searchPaths(image), (e: unknown) => e instanceof UntrustedError && e.message.includes(reason), reason);
    }
  });

  it('reads from a file', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'hkdfguard-elf-')), 'exe');
    writeFileSync(path, syntheticElf(['libc.so.6'], { rpath: '$ORIGIN' }));
    assert.deepEqual(elfReadSearchPathsFile(path), { rpath: '$ORIGIN', runpath: undefined });
  });
});

/** One note, its name and contents padded to `alignment`. */
function note(name: string, type: number, contents: string | Uint8Array, alignment = 4): Uint8Array {
  const bytes = Buffer.from(contents as string);
  const padded = (size: number) => Math.ceil(size / alignment) * alignment;
  const contentsAt = padded(12 + name.length);
  const image = Buffer.alloc(contentsAt + padded(bytes.length));
  image.writeUInt32LE(name.length, 0);
  image.writeUInt32LE(bytes.length, 4);
  image.writeUInt32LE(type, 8);
  image.write(name, 12, 'latin1');
  bytes.copy(image, contentsAt);
  return image;
}

const versionNote = (version: string, alignment = 4) => note('HKDFGuard\0', 1, version, alignment);

/** A minimal ELF image with one PT_NOTE segment, of the alignment given, per element of `segments`. */
function noteElf(alignment: number, ...segments: Uint8Array[]): Uint8Array {
  const headers = Buffer.alloc(64 + 56 * segments.length);
  headers.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  headers.writeBigUInt64LE(64n, 32);
  headers.writeUInt16LE(56, 54);
  headers.writeUInt16LE(segments.length, 56);
  let offset = headers.length;
  segments.forEach((segment, i) => {
    const at = 64 + i * 56;
    headers.writeUInt32LE(4, at);
    headers.writeBigUInt64LE(BigInt(offset), at + 8);
    headers.writeBigUInt64LE(BigInt(segment.length), at + 32);
    headers.writeBigUInt64LE(BigInt(alignment), at + 48);
    offset += segment.length;
  });
  return new Uint8Array(Buffer.concat([headers, ...segments]));
}

describe('ELF version note', () => {
  const parseNote = (image: Uint8Array) => elfReadVersionNote('test.so', (offset, count) => (offset + count <= image.length ? image.slice(offset, offset + count) : undefined));
  const buildId = note('GNU\0', 3, new Uint8Array(20));

  it('is found among others', () => {
    for (const [what, image] of Object.entries({
      'alone': noteElf(4, versionNote('0.9.5')),
      'after the build id': noteElf(4, Buffer.concat([buildId, versionNote('0.9.5')])),
      'in a later segment': noteElf(4, buildId, versionNote('0.9.5')),
      'in an 8-byte aligned one': noteElf(8, Buffer.concat([note('GNU\0', 5, new Uint8Array(12), 8), versionNote('0.9.5', 8)])),
      'without trailing padding': noteElf(4, versionNote('0.9.5').subarray(0, 24 + 5)),
      'beside another type of it': noteElf(4, Buffer.concat([note('HKDFGuard\0', 2, 'x'), versionNote('0.9.5')])),
    })) assert.equal(parseNote(image), '0.9.5', what);
  });

  it('is undefined for a file without one', () => {
    for (const [what, image] of Object.entries({
      'no note segment': syntheticElf(['libc.so.6']),
      'only a build id': noteElf(4, buildId),
      'a similar name': noteElf(4, note('HKDFGuard', 1, '0.9.5')),
      'an empty segment': noteElf(4, new Uint8Array(0)),
    })) assert.equal(parseNote(image), undefined, what);
  });

  it('refuses malformed notes, and two versions', () => {
    const oversized = (at: number) => { const bytes = Buffer.from(versionNote('0.9.5')); bytes.writeUInt32LE(0xffffffff, at); return noteElf(4, bytes); };
    for (const [what, reason, image] of [
      ['two versions', 'states its version twice', noteElf(4, Buffer.concat([versionNote('0.9.5'), versionNote('9.9.9')]))],
      ['two, in two segments', 'states its version twice', noteElf(4, versionNote('0.9.5'), versionNote('0.9.5'))],
      ['contents past the end', 'runs past its segment', oversized(4)],
      ['name past the end', 'runs past its segment', oversized(0)],
      ['a header cut short', 'cut short', noteElf(4, Buffer.concat([versionNote('0.9.5'), Buffer.from([1, 0, 0, 0])]))],
      ['segment past the end of the file', 'runs past the end', noteElf(4, versionNote('0.9.5')).slice(0, -8)],
    ] as const) {
      assert.throws(() => parseNote(image), (e: unknown) => e instanceof UntrustedError && e.message.includes('test.so') && e.message.includes(reason), what);
    }
  });

  it('reads from a file', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'hkdfguard-elf-')), 'lib.so');
    writeFileSync(path, noteElf(4, versionNote('0.9.5')));
    assert.equal(elfReadVersionNoteFile(path), '0.9.5');
  });
});

/** A minimal 64-bit little-endian ELF executable: one program header, a PT_INTERP holding `interpreter` (raw bytes), or a PT_LOAD when undefined. */
function syntheticExecutable(interpreter: Uint8Array | undefined, size = interpreter?.length ?? 0): Uint8Array {
  const header = 64, phdrs = 56;
  const image = new Uint8Array(header + phdrs + (interpreter?.length ?? 0));
  const view = new DataView(image.buffer);
  image.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  view.setBigUint64(32, BigInt(header), true);
  view.setUint16(54, 56, true);
  view.setUint16(56, 1, true);
  view.setUint32(header, interpreter === undefined ? 1 : 3, true);
  view.setBigUint64(header + 8, BigInt(header + phdrs), true);
  view.setBigUint64(header + 32, BigInt(size), true);
  if (interpreter !== undefined) image.set(interpreter, header + phdrs);
  return image;
}

const encode = (s: string) => new TextEncoder().encode(s);
const parseInterpreter = (image: Uint8Array) => elfReadInterpreter('test', (offset, count) => (offset + count <= image.length ? image.slice(offset, offset + count) : undefined));

describe('ELF PT_INTERP', () => {
  it('reads the interpreter path, or none', () => {
    assert.equal(parseInterpreter(syntheticExecutable(encode('/lib64/ld-linux-x86-64.so.2\0'))), '/lib64/ld-linux-x86-64.so.2');
    assert.equal(parseInterpreter(syntheticExecutable(undefined)), undefined);
    assert.equal(parseInterpreter(syntheticElf(['libc.so.6'])), undefined); // a shared object names none
  });

  it('refuses malformed interpreter paths', () => {
    const cases: [string, Uint8Array][] = [
      ['empty or implausibly long', syntheticExecutable(new Uint8Array(0))],
      ['empty or implausibly long', syntheticExecutable(new Uint8Array(4097).fill(0x41))],
      ['not a NUL-terminated string', syntheticExecutable(encode('/lib64/ld-linux-x86-64.so.2'))],
      ['not a NUL-terminated string', syntheticExecutable(encode('\0/lib64/ld.so\0'))],
      ['runs past the end', syntheticExecutable(encode('/lib/ld.so\0'), 100)],
      ['not an ELF file', encode('#!/bin/sh\n'.padEnd(200, ' '))],
    ];
    for (const [reason, image] of cases) {
      assert.throws(() => parseInterpreter(image), (e: unknown) => e instanceof UntrustedError && e.message.includes('test') && e.message.includes(reason), reason);
    }
    assert.equal(parseInterpreter(syntheticExecutable(new Uint8Array(4096).fill(0x41, 0, 4095))), 'A'.repeat(4095));
  });

  it('reads from a file', { skip: process.platform !== 'linux' && 'reads /proc/self/exe on Linux' }, () => {
    const interpreter = elfReadInterpreterFile('/proc/self/exe');
    assert.ok(interpreter?.startsWith('/'), `PT_INTERP of /proc/self/exe is ${interpreter}`);
  });

  it('reads a synthetic file', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'hkdfguard-elf-')), 'exe');
    writeFileSync(path, syntheticExecutable(encode('/lib/ld-linux-aarch64.so.1\0')));
    assert.equal(elfReadInterpreterFile(path), '/lib/ld-linux-aarch64.so.1');
  });
});
