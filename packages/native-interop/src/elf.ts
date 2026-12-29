import { closeSync, openSync, readSync } from 'node:fs';
import { UntrustedError } from './errors.js';

/*
 * Reads the DT_NEEDED entries - the shared libraries an ELF object asks the dynamic linker to load -
 * its DT_RPATH and DT_RUNPATH - where that linker searches for them -
 * the PT_INTERP path - the dynamic linker an executable names - and the version the native library
 * states in a note, from a 64-bit little-endian ELF file (x64 and arm64 Linux). Only the ELF header,
 * the program headers, the interpreter path, the notes, the dynamic segment and the strings it names
 * are read, each bounded. Anything malformed is
 * refused: the caller is deciding whether to trust what the file pulled into the process.
 */

const HEADER_SIZE = 64;
const PROGRAM_HEADER_SIZE = 56;
const DYNAMIC_ENTRY_SIZE = 16;
const MAX_PROGRAM_HEADERS = 4096;
const MAX_SEGMENT_BYTES = 1 << 20;
/** Strings are read from the string table in pieces of this size, up to MAX_SEGMENT_BYTES each. */
const STRING_CHUNK_BYTES = 4096;
const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const PT_INTERP = 3;
const PT_NOTE = 4;
const NOTE_HEADER_SIZE = 12;
/** The owner and type of the note holding the native library's version. */
const VERSION_NOTE_NAME = 'HKDFGuard\0';
const VERSION_NOTE_TYPE = 1;
/** PT_INTERP is a path: PATH_MAX. */
const MAX_INTERPRETER_BYTES = 4096;
const DT_NULL = 0n;
const DT_NEEDED = 1n;
const DT_STRTAB = 5n;
const DT_STRSZ = 10n;
const DT_RPATH = 15n;
const DT_RUNPATH = 29n;

/** Reads exactly `count` bytes at `offset`, or undefined if the file is shorter. */
export type ReadAt = (offset: number, count: number) => Uint8Array | undefined;

function malformed(path: string, reason: string): UntrustedError {
  return new UntrustedError(`'${path}' is not a well-formed ELF shared object: ${reason}.`);
}

function read(path: string, readAt: ReadAt, offset: number, count: number, what: string): DataView {
  const bytes = readAt(offset, count);
  if (bytes === undefined || bytes.length !== count) {
    throw malformed(path, `its ${what} runs past the end of the file`);
  }
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

function offsetOf(path: string, value: bigint): number {
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw malformed(path, 'a file offset is out of range');
  return Number(value);
}

function sizeOf(path: string, value: bigint, what: string): number {
  if (value > BigInt(MAX_SEGMENT_BYTES)) throw malformed(path, `its ${what} is implausibly large`);
  return Number(value);
}

/** Validates the ELF header and returns the program header table, the size of one entry and the number of entries. */
function readProgramHeaders(path: string, readAt: ReadAt): { headers: DataView; size: number; count: number } {
  const header = read(path, readAt, 0, HEADER_SIZE, 'ELF header');
  if (header.getUint32(0) !== 0x7f454c46) throw malformed(path, 'it is not an ELF file');
  if (header.getUint8(4) !== 2 || header.getUint8(5) !== 1) throw malformed(path, 'it is not a 64-bit little-endian ELF file');

  const programHeaderOffset = offsetOf(path, header.getBigUint64(32, true));
  const programHeaderSize = header.getUint16(54, true);
  const programHeaderCount = header.getUint16(56, true);
  if (programHeaderSize < PROGRAM_HEADER_SIZE || programHeaderCount === 0 || programHeaderCount > MAX_PROGRAM_HEADERS) {
    throw malformed(path, 'its program header table is malformed');
  }

  // Both fields are 16-bit; bound the table like every other region read, before reading it.
  const tableBytes = sizeOf(path, BigInt(programHeaderSize * programHeaderCount), 'program header table');
  return { headers: read(path, readAt, programHeaderOffset, tableBytes, 'program headers'), size: programHeaderSize, count: programHeaderCount };
}

/**
 * The PT_INTERP path of an ELF image read through `readAt` - for an executable, the dynamic linker
 * the kernel started it with - or undefined if it has none. `path` names it in errors.
 */
export function elfReadInterpreter(path: string, readAt: ReadAt): string | undefined {
  const { headers, size: programHeaderSize, count: programHeaderCount } = readProgramHeaders(path, readAt);
  for (let i = 0; i < programHeaderCount; i++) {
    const at = i * programHeaderSize;
    if (headers.getUint32(at, true) !== PT_INTERP) continue;
    const offset = offsetOf(path, headers.getBigUint64(at + 8, true));
    const fileSize = headers.getBigUint64(at + 32, true);
    if (fileSize === 0n || fileSize > BigInt(MAX_INTERPRETER_BYTES)) {
      throw malformed(path, 'its interpreter path is empty or implausibly long');
    }
    const raw = read(path, readAt, offset, Number(fileSize), 'interpreter path');
    const bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
    const end = bytes.indexOf(0);
    if (end <= 0) throw malformed(path, 'its interpreter path is not a NUL-terminated string');
    return new TextDecoder().decode(bytes.subarray(0, end));
  }
  return undefined;
}

/**
 * The version the native library states in its own note, read through `readAt`: owner "HKDFGuard",
 * type 1, the version as text (hkdfguard-native-linux, src/version_note.rs). Undefined for a file
 * without one, as every release before 0.9.5 is. Malformed notes, or two version notes, are refused.
 * `path` names the file in errors.
 */
export function elfReadVersionNote(path: string, readAt: ReadAt): string | undefined {
  const { headers, size: programHeaderSize, count: programHeaderCount } = readProgramHeaders(path, readAt);
  let version: string | undefined;
  for (let i = 0; i < programHeaderCount; i++) {
    const at = i * programHeaderSize;
    if (headers.getUint32(at, true) !== PT_NOTE) continue;
    const offset = offsetOf(path, headers.getBigUint64(at + 8, true));
    const segment = read(path, readAt, offset, sizeOf(path, headers.getBigUint64(at + 32, true), 'note segment'), 'note segment');
    // A note's name and contents are each padded to the segment's alignment, 4 or 8.
    const alignment = headers.getBigUint64(at + 48, true) === 8n ? 8 : 4;
    const align = (value: number): number => Math.ceil(value / alignment) * alignment;
    // Latin-1: each byte its own character, so nothing but the bytes compared for can match.
    const text = (start: number, end: number): string => Buffer.from(segment.buffer, segment.byteOffset + start, end - start).toString('latin1');
    for (let note = 0; note < segment.byteLength;) {
      if (segment.byteLength - note < NOTE_HEADER_SIZE) throw malformed(path, 'a note is cut short');
      // Sums of 32-bit sizes: exact in a double.
      const nameSize = segment.getUint32(note, true);
      const contentsAt = align(NOTE_HEADER_SIZE + nameSize);
      const end = contentsAt + segment.getUint32(note + 4, true);
      if (end > segment.byteLength - note) throw malformed(path, 'a note runs past its segment');
      if (segment.getUint32(note + 8, true) === VERSION_NOTE_TYPE
        && text(note + NOTE_HEADER_SIZE, note + NOTE_HEADER_SIZE + nameSize) === VERSION_NOTE_NAME) {
        if (version !== undefined) throw malformed(path, 'it states its version twice');
        version = text(note + contentsAt, note + end);
      }
      note += align(end);
    }
  }
  return version;
}

/** The library search paths an ELF object carries, each undefined if it has none. */
export interface ElfSearchPaths {
  readonly rpath: string | undefined;
  readonly runpath: string | undefined;
}

/** The DT_NEEDED names of an ELF image read through `readAt`, in file order. `path` names it in errors. */
export function elfReadNeeded(path: string, readAt: ReadAt): string[] {
  return readDynamic(path, readAt).needed;
}

/** The DT_RPATH and DT_RUNPATH of an ELF image read through `readAt`. `path` names it in errors. */
export function elfReadSearchPaths(path: string, readAt: ReadAt): ElfSearchPaths {
  const { rpath, runpath } = readDynamic(path, readAt);
  return { rpath, runpath };
}

/** The dynamic segment's DT_NEEDED names, in file order, and its DT_RPATH and DT_RUNPATH. */
function readDynamic(path: string, readAt: ReadAt): ElfSearchPaths & { readonly needed: string[] } {
  const none = { needed: [], rpath: undefined, runpath: undefined };
  const { headers, size: programHeaderSize, count: programHeaderCount } = readProgramHeaders(path, readAt);
  const loads: { virtualAddress: bigint; fileSize: bigint; offset: number }[] = [];
  let dynamic: { offset: number; size: number } | undefined;
  for (let i = 0; i < programHeaderCount; i++) {
    const at = i * programHeaderSize;
    const type = headers.getUint32(at, true);
    const offset = offsetOf(path, headers.getBigUint64(at + 8, true));
    const virtualAddress = headers.getBigUint64(at + 16, true);
    const fileSize = headers.getBigUint64(at + 32, true);
    if (type === PT_LOAD) loads.push({ virtualAddress, fileSize, offset });
    else if (type === PT_DYNAMIC) dynamic = { offset, size: sizeOf(path, fileSize, 'dynamic segment') };
  }
  if (dynamic === undefined) return none;

  const entries = read(path, readAt, dynamic.offset, dynamic.size - (dynamic.size % DYNAMIC_ENTRY_SIZE), 'dynamic segment');
  const neededOffsets: bigint[] = [];
  let rpathOffset: bigint | undefined;
  let runpathOffset: bigint | undefined;
  let stringTableAddress: bigint | undefined;
  let stringTableSize: bigint | undefined;
  for (let at = 0; at + DYNAMIC_ENTRY_SIZE <= entries.byteLength; at += DYNAMIC_ENTRY_SIZE) {
    const tag = entries.getBigInt64(at, true);
    const value = entries.getBigUint64(at + 8, true);
    if (tag === DT_NULL) break;
    if (tag === DT_NEEDED) neededOffsets.push(value);
    else if (tag === DT_RPATH) rpathOffset = value;
    else if (tag === DT_RUNPATH) runpathOffset = value;
    else if (tag === DT_STRTAB) stringTableAddress = value;
    else if (tag === DT_STRSZ) stringTableSize = value;
  }
  if (neededOffsets.length === 0 && rpathOffset === undefined && runpathOffset === undefined) return none;
  if (stringTableAddress === undefined || stringTableSize === undefined) {
    throw malformed(path, 'it names dependencies or search paths but has no string table');
  }

  // DT_STRTAB is a virtual address; the PT_LOAD segment containing it maps it to the file.
  const address = stringTableAddress;
  const containing = loads.find((l) => address >= l.virtualAddress && address - l.virtualAddress < l.fileSize);
  if (containing === undefined) throw malformed(path, 'its string table lies outside every loaded segment');

  const tableOffset = offsetOf(path, BigInt(containing.offset) + (address - containing.virtualAddress));
  const tableSize = offsetOf(path, stringTableSize);
  // Strictly: a lossy decoding would name some other file or folder than the linker reads.
  const strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const stringAt = (offset: bigint, what: string): string => {
    // Only the string is read, never the whole table: node's own executable exports V8's symbols, so
    // its table is megabytes long.
    const chunks: Uint8Array[] = [];
    let length = 0;
    for (let at = Number(offset); ; at += STRING_CHUNK_BYTES) {
      if (at >= tableSize) throw malformed(path, `${what} runs past its string table`);
      if (length >= MAX_SEGMENT_BYTES) throw malformed(path, `${what} is implausibly long`);
      const piece = read(path, readAt, tableOffset + at, Math.min(STRING_CHUNK_BYTES, tableSize - at), 'string table');
      const bytes = new Uint8Array(piece.buffer, piece.byteOffset, piece.byteLength);
      const end = bytes.indexOf(0);
      chunks.push(end < 0 ? bytes : bytes.subarray(0, end));
      length += chunks.at(-1)!.length;
      if (end >= 0) break;
    }
    try {
      return strict.decode(Buffer.concat(chunks, length));
    } catch {
      throw malformed(path, `${what} isn't valid UTF-8`);
    }
  };
  return {
    needed: neededOffsets.map((offset) => stringAt(offset, 'a dependency name')),
    rpath: rpathOffset === undefined ? undefined : stringAt(rpathOffset, 'its DT_RPATH'),
    runpath: runpathOffset === undefined ? undefined : stringAt(runpathOffset, 'its DT_RUNPATH'),
  };
}

/** Opens `path` and parses it through `parse`, which reads it with a {@link ReadAt}. */
function withFile<T>(path: string, parse: (path: string, readAt: ReadAt) => T): T {
  const fd = openSync(path, 'r');
  try {
    return parse(path, (offset, count) => {
      const buffer = new Uint8Array(count);
      let total = 0;
      while (total < count) {
        const n = readSync(fd, buffer, total, count - total, offset + total);
        if (n === 0) return undefined;
        total += n;
      }
      return buffer;
    });
  } finally {
    closeSync(fd);
  }
}

/** The DT_NEEDED names of the ELF file at `path`. */
export function elfReadNeededFile(path: string): string[] {
  return withFile(path, elfReadNeeded);
}

/** The DT_RPATH and DT_RUNPATH of the ELF file at `path`. */
export function elfReadSearchPathsFile(path: string): ElfSearchPaths {
  return withFile(path, elfReadSearchPaths);
}

/** The version the native library at `path` states in its own note, or undefined if it has none. */
export function elfReadVersionNoteFile(path: string): string | undefined {
  return withFile(path, elfReadVersionNote);
}

/** The PT_INTERP path of the ELF file at `path`, or undefined if it has none. */
export function elfReadInterpreterFile(path: string): string | undefined {
  return withFile(path, elfReadInterpreter);
}
