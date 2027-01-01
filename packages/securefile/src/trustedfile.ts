import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';
import { constants as bufferConstants } from 'node:buffer';
import { win32 } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { InvalidArgumentError, wipe } from '@runsecure/hkdfguard-abstractions';
import { FILE_TOO_LARGE, KeyFileError, UnsupportedPlatformError } from './errors.js';
import { unixAddon, windowsAddon, type OpenFileHandle, type UnixAddon, type WindowsAddon } from './native.js';
import { KeyFileTrust } from './trust.js';
import {
  aclWriters, readLink, resolveTrusted, statusOrUndefined, untrusted as unixUntrusted, verifyLocalFilesystem, verifyLocalMount,
} from './unix.js';
import {
  DriveType, GUARDED_RIGHTS, GUARDED_ROOT_RIGHTS, INVALID_FILE_ATTRIBUTES, trustedPrincipals, untrusted as windowsUntrusted, verifyFinalPath,
  verifyNotReparsePoint, verifyPathForm, verifyTrustedOnly, type WinSecurity,
} from './windows.js';

/**
 * Reads the file at `path`, refusing it unless only the operating system's administrators and
 * `trust` could have written or replaced it - the symbolic-link, ownership and permission checks
 * the native library makes on a key file - or if it is longer than `maxBytes`, and with none of a key
 * file's rules about its contents: for secret files, certificates and anything else that must come
 * from where only administrators and {@link KeyFileTrust} principals could have put it. What the
 * contents must look like is the caller's to check. For contents that are not themselves secret - a
 * value encrypted elsewhere, a public certificate; use {@link readTrustedFileWith} for anything that is.
 *
 * At most one byte past `maxBytes` is read, whatever the file reports as its length, so a wrong path
 * (a log, a device) can't make it read without end; the buffer is allocated at that size up front,
 * so keep it close to the largest file expected. The checks and the read are made on the calling
 * thread, except the open on Windows, which is made on a worker thread: another account that may
 * read the file can hold it up with an opportunistic lock for up to five seconds, and that wait
 * stalls nothing else. Such a path is then refused at once, with 'EBUSY', for
 * {@link OPEN_TIMEOUT_BACKOFF_MS}. Limit who may read a trusted file to the service and its deployers.
 *
 * @param path The file's path, absolute or relative to the working directory.
 * @param trust Who besides administrators is trusted; {@link KeyFileTrust.administratorsOnly} for no one.
 * @param maxBytes The longest file accepted: a positive integer.
 * @param signal Checked before anything is examined.
 * @returns The file's contents, which may be empty, in a buffer the caller owns.
 * @throws KeyFileError 'ENOENT' (the file or a folder on its path doesn't exist), 'EACCES' (this
 *   account may not read it, or its location isn't trusted), ERR_HKDFGUARD_FILE_TOO_LARGE (longer
 *   than `maxBytes`), 'EBUSY' (Windows: another process has it open for writing, or without sharing
 *   it for reading, after a few attempts over about a third of a second; or the open didn't return
 *   within five seconds, held by another process's opportunistic lock, or did so within the last
 *   {@link OPEN_TIMEOUT_BACKOFF_MS}), or the system's code for another failure.
 * @throws InvalidArgumentError `path` is empty or holds a NUL, `trust` isn't a KeyFileTrust or names
 *   a Windows principal that can't be trusted, or `maxBytes` isn't a positive integer below Node's
 *   largest buffer.
 * @throws UnsupportedPlatformError not Windows, Linux or an Apple silicon Mac, or the Windows add-on isn't built.
 */
export async function readTrustedFile(path: string, trust: KeyFileTrust, maxBytes: number, signal?: AbortSignal): Promise<Uint8Array> {
  signal?.throwIfAborted();
  validateArguments(path, trust, maxBytes);
  return whileNotShared(() => withTrustedFileAsync(process.platform, process.arch, path, trust, (file) => readFileContents(file.read, file.path, maxBytes)),
    signal);
}

/**
 * Reads the file at `path` as {@link readTrustedFile} does and hands the contents to `parse` - for
 * contents that are themselves secret, such as a PFX or a PEM private key. The buffer is zeroed once
 * parse returns or throws, so parse must not keep the view it is given, and should zero any copy it
 * makes. (Node has no pinned memory: zeroing reaches the buffer's own bytes, not copies V8 may have
 * made.)
 *
 * @param path The file's path, absolute or relative to the working directory.
 * @param trust Who besides administrators is trusted; {@link KeyFileTrust.administratorsOnly} for no one.
 * @param maxBytes The longest file accepted: a positive integer.
 * @param parse Turns the contents, which may be empty, into the result.
 * @param signal Checked before anything is examined.
 * @returns What `parse` returned.
 * @throws KeyFileError, InvalidArgumentError, UnsupportedPlatformError as {@link readTrustedFile};
 *   InvalidArgumentError too when `parse` isn't a function. Whatever `parse` throws propagates.
 */
export async function readTrustedFileWith<T>(path: string, trust: KeyFileTrust, maxBytes: number, parse: (contents: Uint8Array) => T,
  signal?: AbortSignal): Promise<T> {
  signal?.throwIfAborted();
  validateArguments(path, trust, maxBytes);
  if (typeof parse !== 'function') throw new InvalidArgumentError('parse must be a function.');
  // parse is reached only once the file is open, so a retry never calls it twice.
  return whileNotShared(
    () => withTrustedFileAsync(process.platform, process.arch, path, trust, (file) => parseFileContents(file.read, file.path, maxBytes, parse)), signal);
}

// The errors open() threw for a file another process had open without sharing it: the one failure
// worth trying again, since such a hold is often a moment's (a scanner, a backup, a deployment's copy).
const sharingViolations = new WeakSet<Error>();

/** The waits before each further attempt at a file another process holds, in milliseconds. */
export const SHARING_RETRY_DELAYS_MS: readonly number[] = [25, 50, 100, 200];

/**
 * `attempt`'s result, trying again after each of {@link SHARING_RETRY_DELAYS_MS} while it fails only
 * because another process has the file open without sharing it (Windows); the last such failure is
 * thrown. Anything else it throws, and the abort of `signal` while waiting, ends it at once.
 * Exported from this module for the tests, never from the package index.
 */
export async function whileNotShared<T>(attempt: () => T | Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  for (let retry = 0; ; retry++) {
    try {
      return await attempt();
    } catch (error) {
      if (retry >= SHARING_RETRY_DELAYS_MS.length || !(error instanceof Error) || !sharingViolations.has(error)) throw error;
    }
    await delay(SHARING_RETRY_DELAYS_MS[retry], undefined, signal === undefined ? undefined : { signal }).catch(() => undefined);
    signal?.throwIfAborted();
  }
}

/**
 * {@link readTrustedFile}, synchronously - for code that must read a file where it can't wait, such
 * as a constructor that reads its TLS certificates. The checks and the read are the same, made on
 * the calling thread, the Windows open included (which an opportunistic lock can hold up for five
 * seconds); only the result isn't a promise, and a file another process holds open ('EBUSY') is
 * refused at once, with none of readTrustedFile's further attempts. For contents that are themselves
 * secret, zero the buffer once it is used.
 *
 * @param path The file's path, absolute or relative to the working directory.
 * @param trust Who besides administrators is trusted; {@link KeyFileTrust.administratorsOnly} for no one.
 * @param maxBytes The longest file accepted: a positive integer.
 * @returns The file's contents, which may be empty, in a buffer the caller owns.
 * @throws KeyFileError, InvalidArgumentError, UnsupportedPlatformError as {@link readTrustedFile}.
 */
export function readTrustedFileSync(path: string, trust: KeyFileTrust, maxBytes: number): Uint8Array {
  validateArguments(path, trust, maxBytes);
  return withTrustedFile(process.platform, process.arch, path, trust, (file) => readFileContents(file.read, file.path, maxBytes));
}

function validateArguments(path: string, trust: KeyFileTrust, maxBytes: number): void {
  if (typeof path !== 'string' || path === '') throw new InvalidArgumentError('A file path is required.');
  if (path.includes('\0')) throw new InvalidArgumentError("A file path can't contain a NUL character.");
  if (!(trust instanceof KeyFileTrust)) throw new InvalidArgumentError('trust must be a KeyFileTrust.');
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0 || maxBytes >= bufferConstants.MAX_LENGTH) {
    throw new InvalidArgumentError(`maxBytes must be a positive integer below ${bufferConstants.MAX_LENGTH}, got ${String(maxBytes)}.`);
  }
}

/** A file opened once its location passed the platform's checks: read it, then it is closed. */
export interface TrustedFile {
  /** The path the platform names in its messages: the full path on Windows, the path as given on Linux and macOS. */
  readonly path: string;
  /** Reads into the view it is given, returning the count; 0 at the end. */
  read(view: Uint8Array): number;
  /** When this open file was last written - read through it, not its path - in milliseconds since the Unix epoch. */
  modifiedMs(): number;
}

/**
 * Opens `path` for reading once the platform's checks have passed - refusing it if another process
 * has it open for writing or without sharing it, and while it's open no one can open it for writing - hands it to `use`,
 * and closes it whatever `use` does. The arguments must already be valid. Exported from this module
 * for the tests, which check the platform dispatch, never from the package index.
 *
 * @throws KeyFileError 'ENOENT', 'EACCES', 'EBUSY' or the system's code, as {@link readTrustedFile}.
 * @throws InvalidArgumentError `trust` names a Windows principal that can't be trusted.
 * @throws UnsupportedPlatformError not Windows, Linux or an Apple silicon Mac, or the Windows add-on isn't built.
 */
export function withTrustedFile<T>(platform: string, arch: string, path: string, trust: KeyFileTrust, use: (file: TrustedFile) => T): T {
  // Dispatches to one platform's wiring; each is exercised by the real-file tests on its own platform.
  switch (platform) {
    case 'win32':
      return withWindowsFile(windowsAddon(), path, trust, use);
    case 'linux':
      return withUnixFile(path, trust, use, (given, resolved, _addon, accepted) => verifyLocalFilesystem(given, resolved, undefined, undefined, accepted));
    case 'darwin':
      // .NET and Java read struct stat at arm64 offsets; Node's lstat has no such limit, but the
      // supported platforms are kept the same in every port.
      if (arch !== 'arm64') throw new UnsupportedPlatformError(`Trusted files are read on Apple silicon Macs only; this process is ${arch}.`);
      return withUnixFile(path, trust, use, verifyLocalOnMac);
    default:
      throw new UnsupportedPlatformError('Trusted files are read on Windows, Linux and macOS only.');
  }
}

/**
 * {@link withTrustedFile} for the async API: on Windows the open is made off the JavaScript thread,
 * so an open an opportunistic lock holds up stalls nothing else; elsewhere the same calls.
 */
export async function withTrustedFileAsync<T>(platform: string, arch: string, path: string, trust: KeyFileTrust, use: (file: TrustedFile) => T): Promise<T> {
  if (platform === 'win32') return withWindowsFileAsync(windowsAddon(), path, trust, use);
  return withTrustedFile(platform, arch, path, trust, use);
}

/**
 * Reads at most one byte past `maxBytes` through `read`, refusing a longer file, and returns what was
 * read. The read buffer is zeroed once copied out or refused. Exported from this module for the tests.
 *
 * @param read Reads into the view it is given, returning the count; 0 at the end.
 * @param path The path, for messages.
 * @returns The contents, which may be empty, in a buffer the caller owns.
 * @throws KeyFileError ERR_HKDFGUARD_FILE_TOO_LARGE when the contents are longer than maxBytes.
 */
export function readFileContents(read: (view: Uint8Array) => number, path: string, maxBytes: number): Uint8Array {
  // Copied straight from the buffer: no intermediate copy outlives the zeroing.
  return parseFileContents(read, path, maxBytes, (contents) => contents.slice());
}

/**
 * Reads as {@link readFileContents} does and returns what `parse` makes of the contents, a view of
 * the read buffer; the buffer is zeroed whether parse returns or throws, and parse isn't called for a
 * file that is too long. Exported from this module for the tests.
 *
 * @throws KeyFileError ERR_HKDFGUARD_FILE_TOO_LARGE when the contents are longer than maxBytes.
 */
export function parseFileContents<T>(read: (view: Uint8Array) => number, path: string, maxBytes: number, parse: (contents: Uint8Array) => T): T {
  const buffer = new Uint8Array(maxBytes + 1);
  try {
    const total = fillBounded(read, buffer);
    if (total === buffer.length) {
      throw new KeyFileError(FILE_TOO_LARGE, path, `'${path}' is larger than ${maxBytes} bytes, the most it may be.`);
    }
    return parse(buffer.subarray(0, total));
  } finally {
    wipe(buffer);
  }
}

/**
 * Fills `buffer` through `read` as far as the file goes, returning the count. Callers make buffer one
 * byte longer than the longest file they accept, so filling it means the file is too long.
 */
export function fillBounded(read: (view: Uint8Array) => number, buffer: Uint8Array): number {
  let total = 0;
  while (total < buffer.length) {
    const count = read(buffer.subarray(total));
    if (count <= 0) break;
    total += count;
  }
  return total;
}

// Windows errors (winerror.h) the read reports by Node's codes.
const ERROR_FILE_NOT_FOUND = 2;
const ERROR_PATH_NOT_FOUND = 3;
const ERROR_ACCESS_DENIED = 5;
const ERROR_SHARING_VIOLATION = 32;
const ERROR_INVALID_NAME = 123;
const ERROR_OPERATION_ABORTED = 995;
// What the add-on reports for a handle that is a reparse point, or isn't a file on disk.
const ERROR_REPARSE_POINT_ENCOUNTERED = 4395;
const ERROR_BAD_FILE_TYPE = 222;

/**
 * Wires the windows.ts rules to real files through the add-on, opening the file on the calling
 * thread. Exported from this module for the tests, which drive it with a fake add-on as well as the
 * real one.
 */
export function withWindowsFile<T>(addon: WindowsAddon, path: string, trust: KeyFileTrust, use: (file: TrustedFile) => T): T {
  const { full, trusted } = beforeWindowsOpen(addon, path, trust);
  return afterWindowsOpen(addon, full, trusted, addon.openFile(full), use);
}

/**
 * {@link withWindowsFile}, the open made on one of the add-on's own open threads (openFileAsync): an
 * open an opportunistic lock holds up - for up to 5 seconds - keeps the JavaScript thread free
 * meanwhile, and libuv's thread pool too. An add-on built before it existed opens on the calling
 * thread. Exported for the tests.
 */
export async function withWindowsFileAsync<T>(addon: WindowsAddon, path: string, trust: KeyFileTrust, use: (file: TrustedFile) => T): Promise<T> {
  const { full, trusted } = beforeWindowsOpen(addon, path, trust);
  if (addon.openFileAsync === undefined) return afterWindowsOpen(addon, full, trusted, addon.openFile(full), use);
  const openAsync = addon.openFileAsync.bind(addon);
  // One open of a path at a time: a lookup waits for the one in flight, then checks again whether
  // that one timed out - so concurrent lookups of a file held up by an opportunistic lock take one
  // thread for 5 seconds between them, not one each (security review LM6). Nothing awaits between
  // the last check and claiming the path.
  const key = full.toLowerCase();
  for (let pending = opensInFlight.get(key); pending !== undefined; pending = opensInFlight.get(key)) {
    await pending;
    refuseWhileTimedOut(full);
  }
  let done!: () => void;
  const claim = new Promise<void>((resolve) => {
    done = resolve;
  });
  opensInFlight.set(key, claim);
  try {
    const opened = await withAsyncOpenSlot(() => openAsync(full));
    return afterWindowsOpen(addon, full, trusted, opened, use);
  } finally {
    if (opensInFlight.get(key) === claim) opensInFlight.delete(key);
    done();
  }
}

/**
 * The most opens {@link withWindowsFileAsync} hands the add-on at once, across every path, from this
 * copy of the module. The add-on itself makes every open on two threads of its own, shared by the
 * whole process - every Worker and every installed copy of this package - and never on libuv's
 * pool, which dns.lookup, async fs, crypto and zlib run on; it also opens a path once at a time, and
 * refuses one whose open timed out in the last 30 seconds, whoever asked (security review L30).
 * This cap, the per-path queue and the timed-out paths below are this module's own first line: they
 * answer at once, with the reason, without queueing in the add-on.
 */
export const MAX_ASYNC_OPENS = 2;
let asyncOpens = 0;
const asyncOpenWaiters: (() => void)[] = [];
// The lookup holding each path, by full path in lower case: settled once it is done with the file.
const opensInFlight = new Map<string, Promise<void>>();

async function withAsyncOpenSlot<T>(open: () => Promise<T>): Promise<T> {
  while (asyncOpens >= MAX_ASYNC_OPENS) {
    await new Promise<void>((resolve) => {
      asyncOpenWaiters.push(resolve);
    });
  }
  asyncOpens++;
  try {
    return await open();
  } finally {
    asyncOpens--;
    asyncOpenWaiters.shift()?.();
  }
}

// Everything checked before the file is opened: the path's form and drive, and every folder from
// the drive's root down - so a link on the path to a server, a pipe or a device is refused before
// anything follows it, and "not found" is an answer only from a trusted place, as it is on Linux and
// macOS (where an untrusted account can write a folder on the path, it can remove the file as
// easily as replace it, and a caller that takes a missing file to mean "no value here" would look
// elsewhere). Then a path whose open timed out moments ago is refused at once.
function beforeWindowsOpen(addon: WindowsAddon, path: string, trust: KeyFileTrust): { full: string; trusted: readonly string[] } {
  const trusted = trustedPrincipals(trust, addon.canonicalSid, addon.accountName);
  const full = fullPath(addon, path, trusted, false);
  // A missing folder is an answer from the trusted folder above it: nothing is opened, so a junction
  // made at its name after this walk can't lead the open anywhere (security review L21).
  if (verifyFolders(addon, full, trusted, true) === MISSING) throw notFound(full);
  refuseWhileTimedOut(full);
  return { full, trusted };
}

const notFound = (full: string) => new KeyFileError('ENOENT', full, `'${full}' was not found.`);

/**
 * On Windows, the checks {@link readTrustedFile} makes before it opens a file - the path's form, and
 * every folder above it (with `folder`, the path itself too) from the drive's root down: none a
 * reparse point, each owned and writable only by the trusted - without opening anything. Run it
 * before touching a trusted location with Node's own fs (stat, readdir), which follows links and
 * reparse points: once it passes, no untrusted account can have put a link where fs would follow it
 * to a server (security review L21). Elsewhere it does nothing: on Linux and macOS a stat can't be
 * steered into authenticating to a server, and the read itself checks the path before following it.
 *
 * @param path The file or folder, absolute or relative to the working directory.
 * @param trust Who besides administrators is trusted.
 * @param kind Whether `path` is a 'file' (its folders are checked) or a 'folder' (it is checked too).
 * @throws KeyFileError 'ENOENT' a folder on the path is missing; 'EACCES' as readTrustedFile.
 * @throws InvalidArgumentError, UnsupportedPlatformError as {@link readTrustedFile}.
 */
export function verifyTrustedLocationSync(path: string, trust: KeyFileTrust, kind: 'file' | 'folder' = 'file'): void {
  validateArguments(path, trust, 1);
  if (process.platform === 'win32') verifyWindowsLocation(windowsAddon(), path, trust, kind);
}

/** {@link verifyTrustedLocationSync}'s Windows checks, through `addon`. Exported from this module for the tests. */
export function verifyWindowsLocation(addon: WindowsAddon, path: string, trust: KeyFileTrust, kind: 'file' | 'folder'): void {
  const trusted = trustedPrincipals(trust, addon.canonicalSid, addon.accountName);
  const full = fullPath(addon, path, trusted, kind === 'folder');
  if (verifyFolders(addon, full, trusted, true, kind === 'folder') === MISSING) throw notFound(full);
}

// The checks once the file is open, through its handle, then `use`; the handle is closed whatever happens.
function afterWindowsOpen<T>(addon: WindowsAddon, full: string, trusted: readonly string[], opened: OpenFileHandle | number,
  use: (file: TrustedFile) => T): T {
  // Read sharing only: refused if another process has it open for writing, and no one can open it
  // for writing while it's read.
  const file = open(opened, full);
  try {
    verifyFinalPath(full, native(full, () => addon.finalPath(file)));

    // The file through its own handle; the folders by path, which the final-path check ties to the
    // folders it was opened through, and which no untrusted principal can then change.
    verifyTrustedOnly(security(addon.fileSecurity(file), full, full), full, full, GUARDED_RIGHTS, trusted, addon.accountName);
    verifyFolders(addon, full, trusted, false);

    return use({
      path: full,
      read: (view) => native(full, () => addon.readFile(file, view)),
      modifiedMs: () => native(full, () => addon.fileTime(file)),
    });
  } finally {
    addon.closeFile(file);
  }
}

const MISSING = Symbol('missing');

// Checks every folder above `full` (with `includeSelf`, `full` too), from its drive's root down: none
// a reparse point, each owned and writable only by the trusted. A folder's attributes (read without
// following a link) are checked before its permissions (read through it), and each folder before the
// ones beneath it, so nothing is ever read through a link. With `skipMissing` - before the file is
// opened - the walk stops at the first folder that doesn't exist, answering MISSING: nothing beneath
// it exists either, and the folder above it, just checked, is one no untrusted account can write.
function verifyFolders(addon: WindowsAddon, full: string, trusted: readonly string[], skipMissing: boolean, includeSelf = false): typeof MISSING | undefined {
  const folders: string[] = [];
  for (let folder = includeSelf ? full : win32.dirname(full); ; folder = win32.dirname(folder)) {
    folders.unshift(folder);
    if (win32.dirname(folder) === folder) break;
  }
  for (const [index, folder] of folders.entries()) {
    const root = index === 0;
    if (!root) {
      const attributes = addon.fileAttributes(folder);
      // Missing, or its attributes can't be read: the open meets the same, and once open the walk
      // without skipMissing refuses an unreadable folder.
      if (skipMissing && attributes === INVALID_FILE_ATTRIBUTES) return MISSING;
      verifyNotReparsePoint(attributes, full, folder);
    }
    const found = addon.namedSecurity(folder);
    if (skipMissing && (found === ERROR_FILE_NOT_FOUND || found === ERROR_PATH_NOT_FOUND || found === ERROR_INVALID_NAME)) return MISSING;
    verifyTrustedOnly(security(found, full, folder), full, folder, root ? GUARDED_ROOT_RIGHTS : GUARDED_RIGHTS, trusted, addon.accountName);
  }
}

/**
 * How long a path whose open was cancelled - held up past 5 seconds by an opportunistic lock - is
 * refused at once afterwards, with the same 'EBUSY', rather than waited on again: 30 seconds.
 */
export const OPEN_TIMEOUT_BACKOFF_MS = 30_000;
// The paths whose open timed out, by full path in lower case (as Windows compares them), and until
// when they're refused; at most this many, the oldest forgotten first.
const MAX_TIMED_OUT_PATHS = 256;
const timedOut = new Map<string, { until: number; error: KeyFileError }>();

function refuseWhileTimedOut(full: string): void {
  const key = full.toLowerCase();
  const entry = timedOut.get(key);
  if (entry === undefined) return;
  if (performance.now() < entry.until) {
    throw new KeyFileError('EBUSY', full, `${entry.error.message} It is not tried again until ${OPEN_TIMEOUT_BACKOFF_MS / 1000} seconds after that.`);
  }
  timedOut.delete(key);
}

function rememberTimedOut(full: string, error: KeyFileError): void {
  const key = full.toLowerCase();
  timedOut.delete(key);
  if (timedOut.size >= MAX_TIMED_OUT_PATHS) timedOut.delete(timedOut.keys().next().value!);
  timedOut.set(key, { until: performance.now() + OPEN_TIMEOUT_BACKOFF_MS, error });
}

/** Tests only: forgets every path whose open timed out. */
export function forgetTimedOutOpens(): void {
  timedOut.clear();
}

/**
 * What .NET's Path.GetFullPath returns: GetFullPathNameW's absolute, normalized form (a relative path
 * resolved against the working directory), with every 8.3 short name that exists on disk expanded to
 * its long name. A short name for something that doesn't exist stays short, and the final-path check
 * then refuses it.
 */
//
// The path's form - a local fixed drive, not UNC or a device - is checked on GetFullPathNameW's
// answer, which touches nothing on disk, before any short name is expanded (security review L21).
// GetLongPathNameW reads each folder, following a directory link or junction on the way, which the
// form can't show: so the folders above the path as given (with `includeSelf`, the path too) are
// walked first, as they will be once expanded - none a reparse point, each trusted - and only then is
// a short name expanded, through folders already checked (security review L29). A walk that meets a
// missing folder has checked every folder above it, so expanding is safe then too; the caller's own
// walk of the expanded path reports it. The form is checked again once expanded.
function fullPath(addon: WindowsAddon, path: string, trusted: readonly string[], includeSelf: boolean): string {
  const full = native(path, () => addon.fullPath(path));
  verifyForm(addon, full);
  if (!full.includes('~')) return full;
  verifyFolders(addon, full, trusted, true, includeSelf);
  const expanded = expandShortNames(full, addon.longPath);
  verifyForm(addon, expanded);
  return expanded;
}

function verifyForm(addon: WindowsAddon, full: string): void {
  // A UNC root is never asked about: GetDriveTypeW would contact it.
  verifyPathForm(full, full.startsWith('\\\\') || full.startsWith('//') ? DriveType.network : addon.driveType(win32.parse(full).root));
}

/**
 * Expands the longest leading part of `full` that exists, as .NET does: GetLongPathNameW fails
 * outright for a path whose last component is missing. Exported from this module for the tests.
 */
export function expandShortNames(full: string, longPath: (path: string) => string | null): string {
  let prefix = full;
  let rest = '';
  for (;;) {
    const expanded = longPath(prefix);
    if (expanded !== null) return expanded + rest;
    const separator = prefix.lastIndexOf('\\');
    // Stop at the root ("C:\" or "\\server\share\"): nothing left to expand.
    if (separator <= 2) return full;
    rest = prefix.slice(separator) + rest;
    prefix = prefix.slice(0, separator);
  }
}

function open(opened: OpenFileHandle | number, full: string): OpenFileHandle {
  if (typeof opened !== 'number') return opened;
  switch (opened) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
      throw new KeyFileError('ENOENT', full, `'${full}' was not found.`);
    case ERROR_ACCESS_DENIED:
      throw new KeyFileError('EACCES', full, `This account may not read '${full}' (or it is a folder).`);
    case ERROR_SHARING_VIOLATION: {
      const busy = new KeyFileError('EBUSY', full, `'${full}' is held open by another process, for writing or without sharing it for reading.`);
      sharingViolations.add(busy);
      throw busy;
    }
    case ERROR_OPERATION_ABORTED: {
      // The add-on cancelled an open that didn't return (OPEN_TIMEOUT_MS in hkdfguard_securefile.c).
      const busy = new KeyFileError('EBUSY', full, `'${full}' didn't open within 5 seconds: another process holds an opportunistic lock on it `
        + "and hasn't released it.");
      rememberTimedOut(full, busy);
      throw busy;
    }
    case ERROR_REPARSE_POINT_ENCOUNTERED:
      // Opened as the link itself (FILE_FLAG_OPEN_REPARSE_POINT), never followed.
      throw windowsUntrusted(full, 'it is a symbolic link, junction or other reparse point');
    case ERROR_BAD_FILE_TYPE:
      throw windowsUntrusted(full, 'it is not a file on disk (a pipe or a device)');
    default:
      throw new KeyFileError('EIO', full, `Could not open '${full}' (Windows error ${opened}).`);
  }
}

function security(descriptor: WinSecurity | number, full: string, item: string): WinSecurity {
  if (typeof descriptor !== 'number') return descriptor;
  if (descriptor === ERROR_ACCESS_DENIED) {
    throw new KeyFileError('EACCES', full, `'${full}': this account may not read the permissions of '${item}'.`);
  }
  throw new KeyFileError('EIO', full, `'${full}': could not read the security descriptor of '${item}' (Windows error ${descriptor}).`);
}

// A call into the add-on, whose own failures are reported as the file's.
function native<T>(path: string, call: () => T): T {
  try {
    return call();
  } catch (error) {
    throw new KeyFileError('EIO', path, `Could not read '${path}': ${(error as Error).message}.`, { cause: error });
  }
}

// macOS: the kernel says whether each filesystem on the way is local; an add-on built before it
// could be asked is refused, never taken to mean "local".
function verifyLocalOnMac(path: string, resolved: string, addon: UnixAddon, accepted: readonly string[]): void {
  const filesystem = addon.filesystem;
  if (filesystem === undefined) {
    throw new UnsupportedPlatformError('The native add-on of @runsecure/hkdfguard-securefile is out of date: it can\'t say which filesystem a '
      + 'file is on. Run "npm rebuild @runsecure/hkdfguard-securefile".');
  }
  verifyLocalMount(path, resolved, (item) => filesystem(item), accepted);
}

// Wires the unix.ts rules to real files; exercised by the Unix-only real-file tests.
function withUnixFile<T>(path: string, trust: KeyFileTrust, use: (file: TrustedFile) => T,
  verifyLocal: (path: string, resolved: string, addon: UnixAddon, accepted: readonly string[]) => void): T {
  // The working directory is already a resolved path; resolveTrusted handles ".." itself.
  let absolute = path;
  if (!path.startsWith('/')) {
    const workingDirectory = process.cwd();
    absolute = workingDirectory.endsWith('/') ? workingDirectory + path : `${workingDirectory}/${path}`;
  }
  const addon = unixAddon(); // loaded first: no file is trusted unless its ACL can be read
  const accepted: string[] = [];
  const resolved = resolveTrusted(absolute, trust, statusOrUndefined, readLink, (p) => aclWriters(p, addon), (p) => accepted.push(p));
  // Nothing on the way - the resolved file's folders, or any folder a symbolic link led away from -
  // is on a network filesystem, or one a user mounted, whose own permissions the checks above can't see.
  verifyLocal(path, resolved, addon, accepted);

  // resolved holds no symbolic link, so O_NOFOLLOW changes nothing for a file that passed; it only
  // makes certain the last component is still not one when it is opened. (libuv adds O_CLOEXEC.)
  let descriptor: number;
  try {
    descriptor = openSync(resolved, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? 'EIO';
    if (code === 'ELOOP') throw unixUntrusted(path, `'${resolved}' became a symbolic link after it was checked`);
    throw new KeyFileError(code, path, `Could not open '${path}' (${code}).`, { cause: error });
  }
  try {
    // The descriptor itself is still a regular file: never a FIFO or device swapped in, which an
    // untrusted account can't do here anyway.
    if (!fstatSync(descriptor).isFile()) throw unixUntrusted(path, `'${resolved}' is no longer a regular file`);
    return use({
      path,
      read: (view) => readSync(descriptor, view, 0, view.length, null),
      modifiedMs: () => fstatSync(descriptor).mtimeMs,
    });
  } finally {
    closeSync(descriptor);
  }
}
