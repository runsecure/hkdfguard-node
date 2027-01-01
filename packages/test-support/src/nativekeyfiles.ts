import { execFileSync, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { join, win32 } from 'node:path';
import type { TestContext } from 'node:test';
import { linuxKeyFileRoot } from './keyfiles.js';
import { icacls, windowsCurrentUserSid } from './windowsaccounts.js';

/*
 * Folders for the key files and protected-secret files the real native library reads, and the
 * hkdfguard command that writes them - for the native integration tests. Each platform's library
 * reads key files only beneath its policy's key file roots, refusing any other with
 * FILE_OUTSIDE_ROOTS (-40) without opening it, and refuses (-39) one an untrusted account could
 * change:
 *
 * - Linux: [key_files] roots, by default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys. The
 *   folders are private (0700) ones inside /var/lib/hkdfguard/keys/<user>-tests, which
 *   scripts/provision-linux-test-key.sh creates, owned by the test account. Without it a test that
 *   needs one is skipped, saying why - never passed.
 * - macOS: KeyFileRoots, by default /Library/Application Support/HkdfGuard/keys (root only) and, in
 *   development mode (no policy installed), the account's ~/.hkdfguard. The folders are private ones
 *   inside ~/.hkdfguard/node-tests, created on first use; "~" is the account's home from the user
 *   database, as the library reads it, never $HOME. A Mac with a policy installed must list
 *   ~/.hkdfguard in KeyFileRoots, or these tests fail with FileOutsideRoots.
 * - Windows: KeyRootPaths under HKLM\Software\Policies\HkdfGuard, by default
 *   %SystemDrive%\HkdfGuardKeys. The folders are inside <first root>\<user>-tests, which
 *   scripts/provision-windows-test-key.ps1 creates (an administrator must); without it a test that
 *   needs one is skipped.
 *
 * Each folder is removed when its test ends.
 */

/** A default key file root of the Linux library, which its packages create. */
export const LINUX_KEY_ROOT = '/var/lib/hkdfguard/keys';

/** The folder inside the macOS development root (~/.hkdfguard) that holds the tests' key file folders. */
export const MAC_TEST_FOLDER_NAME = 'node-tests';

/** The Windows library's default key file root, on the system drive. */
export const WINDOWS_DEFAULT_KEY_ROOT_NAME = 'HkdfGuardKeys';

/** The variable that says the installed library enforces key file roots (so -40 can be asserted). */
export const KEY_FILE_ROOTS_VARIABLE = 'HKDFGUARD_TEST_KEY_FILE_ROOTS';

/** The folder the tests' key file folders go in on this platform: `<root>/<user>-tests`, or the macOS one. */
export function nativeKeyFileRoot(): { root?: string; skipReason?: string } {
  nativeRoot ??= resolveNativeRoot();
  return nativeRoot;
}

let nativeRoot: { root?: string; skipReason?: string } | undefined;

function resolveNativeRoot(): { root?: string; skipReason?: string } {
  const user = userInfo().username;
  switch (process.platform) {
    case 'linux': {
      const folder = join(LINUX_KEY_ROOT, `${user}-tests`);
      if (!existsSync(folder)) {
        return { skipReason: `'${folder}' does not exist: the Linux library reads key files only beneath its key file roots, by default `
          + `${LINUX_KEY_ROOT}; run sudo scripts/provision-linux-test-key.sh, as the account that runs the tests.` };
      }
      return { root: folder };
    }
    case 'darwin': {
      const folder = join(userInfo().homedir, '.hkdfguard', MAC_TEST_FOLDER_NAME);
      mkdirSync(folder, { recursive: true, mode: 0o700 });
      chmodSync(join(userInfo().homedir, '.hkdfguard'), 0o700);
      chmodSync(folder, 0o700);
      return { root: realpathSync(folder) };
    }
    case 'win32': {
      const { roots, problem } = windowsKeyFileRoots();
      const remedy = 'run scripts/provision-windows-test-key.ps1 from an elevated PowerShell, as the account that runs the tests';
      if (roots === undefined) return { skipReason: `${problem!.replace(/\.$/, '')}; ${remedy}.` };
      const folder = win32.join(roots[0]!, `${user}-tests`);
      if (!existsSync(folder)) {
        return { skipReason: `'${folder}' does not exist: the Windows library reads key files only beneath its key file roots (KeyRootPaths; `
          + `by default %SystemDrive%\\${WINDOWS_DEFAULT_KEY_ROOT_NAME}), and only an administrator can make a folder there; ${remedy}.` };
      }
      return { root: folder };
    }
    default:
      return { skipReason: `The native library has no build for ${process.platform}.` };
  }
}

/**
 * The key file roots the Windows library reads: HKLM\Software\Policies\HkdfGuard\KeyRootPaths, each
 * entry trimmed, '/' read as '\' and trailing separators dropped, as the library reads them; or,
 * when the value is absent, %SystemDrive%\HkdfGuardKeys. Undefined, with the problem, when the value
 * isn't a REG_MULTI_SZ of at least one folder: the library then refuses every key file.
 */
export function windowsKeyFileRoots(): { roots?: string[]; problem?: string } {
  const reg = join(process.env['SystemRoot'] ?? 'C:\\Windows', 'System32', 'reg.exe');
  const query = spawnSync(reg, ['query', 'HKLM\\Software\\Policies\\HkdfGuard', '/v', 'KeyRootPaths'], { encoding: 'utf8' });
  if (query.status !== 0) {
    const drive = (process.env['SystemDrive'] ?? 'C:').toUpperCase();
    return { roots: [`${drive}\\${WINDOWS_DEFAULT_KEY_ROOT_NAME}`] };
  }
  const line = query.stdout.split(/\r?\n/).find((l) => l.includes('KeyRootPaths'));
  const match = line === undefined ? null : /KeyRootPaths\s+(REG_\w+)(.*)/.exec(line.trim());
  if (match === null || match[1] !== 'REG_MULTI_SZ') {
    return { problem: 'HKLM\\Software\\Policies\\HkdfGuard\\KeyRootPaths is not a REG_MULTI_SZ, so the library refuses every key file (POLICY_INVALID).' };
  }
  const roots = match[2]!.split('\\0').map((e) => withoutTrailingBackslashes(e.trim().replaceAll('/', '\\'))).filter((e) => e.length > 0);
  return roots.length > 0 ? { roots }
    : { problem: 'HKLM\\Software\\Policies\\HkdfGuard\\KeyRootPaths lists no folder, so the library refuses every key file (POLICY_INVALID).' };
}

function withoutTrailingBackslashes(path: string): string {
  let end = path.length;
  while (end > 0 && path[end - 1] === '\\') end--;
  return path.slice(0, end);
}

/**
 * A fresh, empty folder beneath this platform's key file roots (see the top of this file), removed
 * when the test ends; undefined, with the test skipped, when this host has none.
 */
export function nativeKeyFileDirectory(t: TestContext, prefix = 'hkdfguard-'): string | undefined {
  const { root, skipReason } = nativeKeyFileRoot();
  if (root === undefined) {
    t.skip(skipReason);
    return undefined;
  }
  let directory: string;
  if (process.platform === 'win32') {
    directory = win32.join(root, `${prefix}${randomUUID().replaceAll('-', '')}`);
    mkdirSync(directory);
  } else {
    directory = mkdtempSync(join(root, prefix)); // 0700
  }
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

/**
 * A fresh, trusted folder outside every key file root, removed when the test ends: a key file in it
 * is refused with FILE_OUTSIDE_ROOTS (-40) by a library that enforces roots. On macOS and Windows a
 * folder in the temporary folder (on Windows, by its long path); on Linux, the private folder the
 * other tests use (keyFileDirectory's), which is trusted but outside the roots.
 */
export function directoryOutsideKeyRoots(t: TestContext, prefix = 'hkdfguard-outside-'): string | undefined {
  let base: string;
  if (process.platform === 'linux') {
    const { root, skipReason } = linuxKeyFileRoot();
    if (root === undefined) {
      t.skip(skipReason);
      return undefined;
    }
    base = root;
  } else {
    base = tmpdir();
  }
  const directory = realpathSync.native(mkdtempSync(join(base, prefix)));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

/**
 * Writes a key file the way hkdfguard wrap does: readable and writable by its owner only, replacing
 * any existing file's contents and permissions. On Linux and macOS that is mode 0600, whatever the
 * umask. On Windows it is a protected ACL granting this account read, write and delete and nobody
 * else anything: under the production security model the library refuses a key file that inherits
 * its folder's ACL.
 */
export function writeNativeKeyFile(path: string, contents: Uint8Array): void {
  writeFileSync(path, contents, { mode: 0o600 });
  if (process.platform === 'win32') {
    icacls(path, '/inheritance:r', '/grant:r', `*${windowsCurrentUserSid()}:(R,W,D)`);
  } else {
    chmodSync(path, 0o600);
  }
}

const TOOL_TIMEOUT_MS = 60_000;

/** The hkdfguard command installed with the native library, or undefined if it can't be found. */
export function hkdfguardTool(): string | undefined {
  let tool: string;
  switch (process.platform) {
    case 'linux':
      tool = '/usr/bin/hkdfguard';
      break;
    case 'darwin': {
      // The system install, else the per-user one, as the loader chooses.
      const system = '/Library/Application Support/HkdfGuard/v1/hkdfguard';
      tool = existsSync(system) ? system : join(userInfo().homedir, '.hkdfguard', 'v1', 'hkdfguard');
      break;
    }
    case 'win32': {
      // The known folder, read from the registry by PowerShell, not the ProgramFiles variable.
      const programFiles = execFileSync(join(process.env['SystemRoot'] ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
        ['-NoProfile', '-Command', '[Environment]::GetFolderPath("ProgramFiles")'], { encoding: 'utf8' }).trim();
      tool = win32.join(programFiles, 'HkdfGuard', 'v1', 'hkdfguard.exe');
      break;
    }
    default:
      return undefined;
  }
  return existsSync(tool) && statSync(tool).isFile() ? tool : undefined;
}

/**
 * Runs the hkdfguard command with `args`, writing `input` to its standard input; throws, with what it
 * printed, unless it exits 0. A missing command fails the test: the native suite must run in full.
 */
export function runHkdfguard(args: string[], input?: string | Uint8Array): string {
  const tool = hkdfguardTool();
  if (tool === undefined) throw new Error('The hkdfguard command was not found beside the installed native library; it is installed with the library\'s package.');
  const result = spawnSync(tool, args, { input, encoding: 'utf8', timeout: TOOL_TIMEOUT_MS });
  if (result.error !== undefined) throw result.error;
  if (result.status !== 0) throw new Error(`hkdfguard ${args[0]} exited ${result.status}: ${result.stdout}${result.stderr}`);
  return `${result.stdout}${result.stderr}`;
}

/**
 * Delivers `dek` into a new key file in `directory` with `hkdfguard wrap --dek-stdin`, as a pipeline
 * does (the DEK as base64 on standard input), and returns the key file's path.
 */
export function wrapDekWithTool(directory: string, service: string, dek: Uint8Array): string {
  const path = join(directory, `${randomUUID().replaceAll('-', '')}.key`);
  runHkdfguard(['wrap', '--key-file-path', path, '--service-name', service, '--dek-stdin'], Buffer.from(dek).toString('base64'));
  return path;
}

/**
 * A payload in the layout hkdfguard wrote before 0.9.4 added dek_created_at: `payload` with those
 * 8 bytes taken out. They sit at offset 77 on macOS (after the 32-byte fingerprint, suite byte,
 * 32-byte salt and 12-byte nonce), at 40 on Windows (after the version, provider type, reserved, key
 * id and 32-byte salt), and at 48 + key_id_len on Linux.
 */
export function pre094Payload(payload: Uint8Array): Uint8Array {
  const at = process.platform === 'darwin' ? 32 + 1 + 32 + 12
    : process.platform === 'win32' ? 1 + 1 + 2 + 4 + 32
      : 48 + (payload[2]! | (payload[3]! << 8)); // key_id_len, little-endian
  const old = new Uint8Array(payload.length - 8);
  old.set(payload.subarray(0, at));
  old.set(payload.subarray(at + 8), at);
  return old;
}
