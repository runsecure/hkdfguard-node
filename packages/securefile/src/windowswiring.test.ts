import { strict as assert } from 'node:assert';
import { afterEach, describe, it } from 'node:test';
import { KeyFileError } from './errors.js';
import type { OpenFileHandle, WindowsAddon } from './native.js';
import { KeyFileTrust } from './trust.js';
import {
  forgetTimedOutOpens, MAX_ASYNC_OPENS, OPEN_TIMEOUT_BACKOFF_MS, readFileContents, verifyWindowsLocation, withWindowsFile, withWindowsFileAsync,
} from './trustedfile.js';
import { FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES, SYSTEM, type WinSecurity } from './windows.js';

/*
 * The Windows wiring - which add-on call comes when - driven by a fake add-on, so it runs on every
 * platform. The Windows-only real-file tests (windows.test.ts, trustedfile.test.ts) drive the real one.
 */

const FILE = 'C:\\keys\\app\\secret.txt';
const DIRECTORY = 0x10;
const TRUSTED: WinSecurity = { owner: SYSTEM, daclAbsent: false, aces: [] };
const SOMEONE: WinSecurity = { owner: 'S-1-5-21-1-2-3-1001', daclAbsent: false, aces: [] };
const ERROR_PATH_NOT_FOUND = 3;
const ERROR_OPERATION_ABORTED = 995;
const ERROR_REPARSE_POINT_ENCOUNTERED = 4395;
const ERROR_BAD_FILE_TYPE = 222;

interface Fake {
  addon: WindowsAddon;
  calls: string[];
}

// A fake add-on: every folder a trusted, plain directory and the file "secret" unless `change` says otherwise.
function fake(change: Partial<WindowsAddon> = {}): Fake {
  const calls: string[] = [];
  const contents = Buffer.from('secret');
  const handle = {} as OpenFileHandle;
  let offset = 0;
  const addon: WindowsAddon = {
    fullPath: (path) => path,
    longPath: (path) => path,
    driveType: () => 3,
    fileAttributes: (path) => { calls.push(`attributes ${path}`); return DIRECTORY; },
    openFile: (path) => { calls.push(`open ${path}`); return handle; },
    openFileAsync: async (path) => { calls.push(`openAsync ${path}`); return handle; },
    finalPath: () => `\\\\?\\${FILE}`,
    fileSecurity: () => TRUSTED,
    fileTime: () => 0,
    readFile: (_file, view) => {
      const count = contents.copy(view, 0, offset);
      offset += count;
      return count;
    },
    closeFile: () => { calls.push('close'); },
    namedSecurity: (path) => { calls.push(`security ${path}`); return TRUSTED; },
    sddlSecurity: () => null,
    canonicalSid: (sid) => sid,
    accountName: () => null,
  };
  // Each replacement still records its call.
  for (const [name, replacement] of Object.entries(change) as [keyof WindowsAddon, (...args: unknown[]) => unknown][]) {
    (addon as unknown as Record<string, unknown>)[name] = (...args: unknown[]) => {
      if (name === 'fileAttributes') calls.push(`attributes ${String(args[0])}`);
      if (name === 'namedSecurity') calls.push(`security ${String(args[0])}`);
      if (name === 'openFile') calls.push(`open ${String(args[0])}`);
      if (name === 'openFileAsync') calls.push(`openAsync ${String(args[0])}`);
      return replacement(...args);
    };
  }
  return { addon, calls };
}

const read = (addon: WindowsAddon) => withWindowsFile(addon, FILE, KeyFileTrust.administratorsOnly, (file) => Buffer.from(readFileContents(file.read, file.path, 100)).toString());

function refused(fn: () => unknown, code: string, ...contains: string[]): void {
  assert.throws(fn, (error: unknown) => {
    assert.ok(error instanceof KeyFileError, String(error));
    assert.equal(error.code, code);
    for (const text of contains) assert.ok(error.message.includes(text), `'${error.message}' does not contain '${text}'`);
    return true;
  });
}

afterEach(() => forgetTimedOutOpens());

describe('the Windows wiring, before the file is opened', () => {
  it('checks every folder from the drive root down, attributes before permissions, then opens', () => {
    const { addon, calls } = fake();
    assert.equal(read(addon), 'secret');
    const opened = calls.indexOf(`open ${FILE}`);
    assert.deepEqual(calls.slice(0, opened), [
      'security C:\\', 'attributes C:\\keys', 'security C:\\keys', 'attributes C:\\keys\\app', 'security C:\\keys\\app',
    ]);
  });

  it('refuses a folder that is a link before reading through it or opening anything', () => {
    const { addon, calls } = fake({ fileAttributes: (path: string) => (path === 'C:\\keys' ? DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT : DIRECTORY) });
    refused(() => read(addon), 'EACCES', "'C:\\keys' is a symbolic link, junction or other reparse point");
    assert.deepEqual(calls, ['security C:\\', 'attributes C:\\keys']);
  });

  it('refuses an untrusted folder before opening anything', () => {
    const { addon, calls } = fake({ namedSecurity: (path: string) => (path === 'C:\\keys' ? SOMEONE : TRUSTED) });
    refused(() => read(addon), 'EACCES', 'C:\\keys');
    assert.ok(!calls.some((call) => call.startsWith('open')));
  });

  it("answers 'not found' for a missing folder, once the folders above it are trusted", () => {
    const missing = fake({
      fileAttributes: (path: string) => (path === 'C:\\keys\\app' ? INVALID_FILE_ATTRIBUTES : DIRECTORY),
      openFile: () => ERROR_PATH_NOT_FOUND,
    });
    refused(() => read(missing.addon), 'ENOENT');
    assert.ok(!missing.calls.includes('security C:\\keys\\app'));

    const untrustedAbove = fake({
      fileAttributes: (path: string) => (path === 'C:\\keys\\app' ? INVALID_FILE_ATTRIBUTES : DIRECTORY),
      namedSecurity: (path: string) => (path === 'C:\\keys' ? SOMEONE : TRUSTED),
      openFile: () => ERROR_PATH_NOT_FOUND,
    });
    refused(() => read(untrustedAbove.addon), 'EACCES');
  });

  // Security review L21: the walk stopped at a missing folder and the open went ahead, so a junction
  // made there in between would be followed by it.
  it('opens nothing once a folder is found missing', async () => {
    const missing = fake({ fileAttributes: (path: string) => (path === 'C:\\keys\\app' ? INVALID_FILE_ATTRIBUTES : DIRECTORY) });
    refused(() => read(missing.addon), 'ENOENT', 'was not found');
    await assert.rejects(withWindowsFileAsync(missing.addon, FILE, KeyFileTrust.administratorsOnly, () => undefined), { code: 'ENOENT' });
    assert.ok(!missing.calls.some((call) => call.startsWith('open')), missing.calls.join(', '));
  });

  it("refuses a UNC path before expanding a short name in it, which would contact the server", () => {
    let expanded = 0;
    const { addon, calls } = fake({
      fullPath: () => '\\\\host\\share\\KEYS~1\\secret.txt',
      longPath: (path: string) => { expanded++; return path; },
      driveType: () => { throw new Error('asked the drive type of a UNC root'); },
    });
    refused(() => read(addon), 'EACCES', 'UNC');
    assert.equal(expanded, 0);
    assert.deepEqual(calls, []);
  });
});

describe('the Windows wiring, expanding short names', () => {
  // Security review L29: GetLongPathNameW reads every folder, following a link or junction, and the
  // walk came only after it.
  it('refuses a link on a path with a short name before expanding it', async () => {
    const short = 'C:\\KEYS~1\\app\\secret.txt';
    const linked = () => {
      let expanded = 0;
      const made = fake({
        fullPath: () => short,
        longPath: (path: string) => { expanded++; return path; },
        fileAttributes: (path: string) => (path === 'C:\\KEYS~1' ? DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT : DIRECTORY),
      });
      return { ...made, expanded: () => expanded };
    };
    const sync = linked();
    refused(() => read(sync.addon), 'EACCES', 'C:\\KEYS~1');
    assert.equal(sync.expanded(), 0);
    const async = linked();
    await assert.rejects(withWindowsFileAsync(async.addon, short, KeyFileTrust.administratorsOnly, () => undefined), { code: 'EACCES' });
    assert.equal(async.expanded(), 0);
    const location = linked();
    assert.throws(() => verifyWindowsLocation(location.addon, 'C:\\KEYS~1\\app', KeyFileTrust.administratorsOnly, 'folder'), { code: 'EACCES' });
    assert.equal(location.expanded(), 0);
  });

  it('expands a short name once the folders as given pass, then walks the expanded path', () => {
    const { addon, calls } = fake({
      fullPath: () => 'C:\\KEYS~1\\app\\secret.txt',
      longPath: (path: string) => { calls.push(`expand ${path}`); return path.replace('KEYS~1', 'keys'); },
    });
    assert.equal(read(addon), 'secret');
    const expandedAt = calls.indexOf('expand C:\\KEYS~1\\app\\secret.txt');
    const walkedAt = calls.indexOf('security C:\\KEYS~1\\app');
    assert.ok(walkedAt >= 0 && expandedAt > walkedAt, calls.join(', '));
    assert.ok(calls.indexOf('security C:\\keys\\app') > expandedAt, calls.join(', '));
  });
});

describe('the Windows wiring, checking a location without opening it', () => {
  it('checks the folders above a file, or a folder and the folders above it, opening nothing', () => {
    const file = fake();
    verifyWindowsLocation(file.addon, FILE, KeyFileTrust.administratorsOnly, 'file');
    assert.deepEqual(file.calls, ['security C:\\', 'attributes C:\\keys', 'security C:\\keys', 'attributes C:\\keys\\app', 'security C:\\keys\\app']);

    const folder = fake();
    verifyWindowsLocation(folder.addon, 'C:\\keys\\app', KeyFileTrust.administratorsOnly, 'folder');
    assert.deepEqual(folder.calls, ['security C:\\', 'attributes C:\\keys', 'security C:\\keys', 'attributes C:\\keys\\app', 'security C:\\keys\\app']);
  });

  it('refuses an untrusted folder or a link, and answers a missing one as not found', () => {
    const untrusted = fake({ namedSecurity: (path: string) => (path === 'C:\\keys\\app' ? SOMEONE : TRUSTED) });
    assert.throws(() => verifyWindowsLocation(untrusted.addon, 'C:\\keys\\app', KeyFileTrust.administratorsOnly, 'folder'), { code: 'EACCES' });
    const link = fake({ fileAttributes: (path: string) => (path === 'C:\\keys' ? DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT : DIRECTORY) });
    assert.throws(() => verifyWindowsLocation(link.addon, FILE, KeyFileTrust.administratorsOnly, 'file'), { code: 'EACCES' });
    const missing = fake({ fileAttributes: (path: string) => (path === 'C:\\keys' ? INVALID_FILE_ATTRIBUTES : DIRECTORY) });
    assert.throws(() => verifyWindowsLocation(missing.addon, FILE, KeyFileTrust.administratorsOnly, 'file'), { code: 'ENOENT' });
    for (const { calls } of [untrusted, link, missing]) assert.ok(!calls.some((call) => call.startsWith('open')));
  });
});

describe('the Windows wiring, opening the file', () => {
  it('refuses a file that is a link, or that is not a file on disk', () => {
    refused(() => read(fake({ openFile: () => ERROR_REPARSE_POINT_ENCOUNTERED }).addon), 'EACCES', 'reparse point');
    refused(() => read(fake({ openFile: () => ERROR_BAD_FILE_TYPE }).addon), 'EACCES', 'not a file on disk');
  });

  it('opens on a worker thread for the async API, and on the calling thread without one', async () => {
    const { addon, calls } = fake();
    const text = await withWindowsFileAsync(addon, FILE, KeyFileTrust.administratorsOnly, (file) => Buffer.from(readFileContents(file.read, file.path, 100)).toString());
    assert.equal(text, 'secret');
    assert.ok(calls.includes(`openAsync ${FILE}`) && !calls.includes(`open ${FILE}`));

    const old = fake();
    delete (old.addon as { openFileAsync?: unknown }).openFileAsync;
    await withWindowsFileAsync(old.addon, FILE, KeyFileTrust.administratorsOnly, () => undefined);
    assert.ok(old.calls.includes(`open ${FILE}`));
  });

  // Security review LM6: every concurrent lookup passed the quarantine check before the first open
  // timed out, and each held a thread-pool thread for 5 seconds.
  it('opens a path once for concurrent lookups, refusing them all when that open times out', async () => {
    const pending: ((result: number) => void)[] = [];
    const { addon } = fake({ openFileAsync: () => new Promise((resolve) => { pending.push(resolve); }) });
    const lookups = Promise.allSettled(Array.from({ length: 100 }, () => withWindowsFileAsync(addon, FILE, KeyFileTrust.administratorsOnly, () => 'read')));
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(pending.length, 1);
    pending[0]!(ERROR_OPERATION_ABORTED);
    const results = await lookups;
    assert.ok(results.every((result) => result.status === 'rejected' && (result.reason as KeyFileError).code === 'EBUSY'));
    assert.equal(pending.length, 1);
  });

  it('still reads a path concurrent lookups share, one open after another', async () => {
    let open = 0;
    let most = 0;
    const { addon } = fake({
      openFileAsync: async () => {
        most = Math.max(most, ++open);
        await new Promise((resolve) => setTimeout(resolve, 2));
        open--;
        return {} as OpenFileHandle;
      },
    });
    const read = await Promise.all(Array.from({ length: 5 }, () => withWindowsFileAsync(addon, FILE, KeyFileTrust.administratorsOnly, () => 'read')));
    assert.deepEqual(read, Array<string>(5).fill('read'));
    assert.equal(most, 1);
  });

  it(`keeps at most ${MAX_ASYNC_OPENS} opens in flight across paths`, async () => {
    const pending: ((result: number) => void)[] = [];
    const { addon } = fake({ openFileAsync: () => new Promise((resolve) => { pending.push(resolve); }) });
    const lookups = Promise.allSettled(Array.from({ length: 10 }, (_, i) => withWindowsFileAsync(addon, `C:\\keys\\app\\secret${i}.txt`, KeyFileTrust.administratorsOnly, () => 'read')));
    let settled = 0;
    while (settled < 10) {
      await new Promise((resolve) => setImmediate(resolve));
      assert.ok(pending.length - settled <= MAX_ASYNC_OPENS, `${pending.length - settled} opens in flight`);
      assert.ok(pending.length > settled, 'an open is waiting with none in flight');
      pending[settled++]!(ERROR_OPERATION_ABORTED);
    }
    const results = await lookups;
    assert.ok(results.every((result) => result.status === 'rejected'));
    assert.equal(pending.length, 10);
  });

  it('refuses a path whose open timed out at once, for a while, without opening it again', async () => {
    let opens = 0;
    const { addon } = fake({ openFile: () => { opens++; return ERROR_OPERATION_ABORTED; }, openFileAsync: async () => { opens++; return ERROR_OPERATION_ABORTED; } });
    refused(() => read(addon), 'EBUSY', 'within 5 seconds');
    refused(() => read(addon), 'EBUSY', `${OPEN_TIMEOUT_BACKOFF_MS / 1000} seconds`);
    await assert.rejects(withWindowsFileAsync(addon, FILE.toUpperCase(), KeyFileTrust.administratorsOnly, () => undefined), { code: 'EBUSY' });
    assert.equal(opens, 1);
    forgetTimedOutOpens();
    refused(() => read(addon), 'EBUSY', 'within 5 seconds');
    assert.equal(opens, 2);
  });
});
