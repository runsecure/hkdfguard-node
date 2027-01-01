import { strict as assert } from 'node:assert';
import { randomBytes } from 'node:crypto';
import { linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { describe, it, type TestContext } from 'node:test';
import { Worker } from 'node:worker_threads';
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { keyFileDirectory, windowsCurrentUserSid } from '@runsecure/hkdfguard-test-support';
import { FILE_TOO_LARGE, KeyFileError, UnsupportedPlatformError } from './errors.js';
import { KeyFileTrust } from './trust.js';
import { parseFileContents, readFileContents, readTrustedFile, readTrustedFileSync, readTrustedFileWith, withTrustedFile } from './trustedfile.js';

const isWindows = process.platform === 'win32';
const isUnix = process.platform === 'linux' || (process.platform === 'darwin' && process.arch === 'arm64');
const isRoot = process.getuid?.() === 0;

const LIMIT = 64;

/** A reader over `contents`, as the platform reads hand readFileContents, recording how far it read. */
function reader(contents: Uint8Array): { read: (view: Uint8Array) => number; position: () => number } {
  let offset = 0;
  return {
    read: (view) => {
      const count = Math.min(view.length, contents.length - offset);
      view.set(contents.subarray(offset, offset + count));
      offset += count;
      return count;
    },
    position: () => offset,
  };
}

const random = (length: number) => new Uint8Array(randomBytes(length));
const readBytes = (contents: Uint8Array, maxBytes = LIMIT) => readFileContents(reader(contents).read, 'secret.enc', maxBytes);
const readLength = (contents: Uint8Array, maxBytes = LIMIT) => parseFileContents(reader(contents).read, 'secret.enc', maxBytes, (c) => c.length);

/** A predicate for assert.throws/rejects: a KeyFileError with `code` whose message holds every one of `contains`. */
function fileError(code: string, ...contains: string[]): (e: unknown) => boolean {
  return (e: unknown) => {
    assert.ok(e instanceof KeyFileError, String(e));
    assert.equal(e.code, code, e.message);
    for (const s of contains) assert.ok(e.message.includes(s), `"${e.message}" lacks "${s}"`);
    return true;
  };
}

describe('trusted file contents', () => {
  it('returns the contents exactly, in a buffer the caller owns', () => {
    const contents = random(40);
    const result = readBytes(contents);
    assert.deepEqual(result, contents);
    assert.notEqual(result.buffer, contents.buffer);
  });

  it('accepts exactly the limit', () => {
    const contents = random(LIMIT);
    assert.deepEqual(readBytes(contents), contents);
    assert.equal(readLength(contents), LIMIT);
  });

  it('returns an empty file empty', () => {
    assert.deepEqual(readBytes(new Uint8Array(0)), new Uint8Array(0));
    assert.equal(readLength(new Uint8Array(0)), 0);
  });

  it('refuses a file over the limit, reading only one byte past it, without calling the parser', () => {
    let source = reader(new Uint8Array(LIMIT * 4));
    assert.throws(() => readFileContents(source.read, 'secret.enc', LIMIT), fileError(FILE_TOO_LARGE, `larger than ${LIMIT} bytes`, 'secret.enc'));
    assert.equal(source.position(), LIMIT + 1);

    let parsed = false;
    source = reader(new Uint8Array(LIMIT * 4));
    assert.throws(() => parseFileContents(source.read, 'secret.enc', LIMIT, () => { parsed = true; }), fileError(FILE_TOO_LARGE));
    assert.ok(!parsed);
    assert.equal(source.position(), LIMIT + 1);
  });

  it('applies none of a key file\'s rules', () => {
    // The native library refuses a 32-byte key file as a probable plaintext key; a trusted file
    // leaves its contents to its caller.
    const contents = random(32);
    assert.deepEqual(readBytes(contents), contents);
  });

  it('reads until the end however the reads are split', () => {
    const contents = random(50);
    const chunks = [contents.subarray(0, 1), contents.subarray(1, 20), contents.subarray(20)];
    const read = (view: Uint8Array) => {
      const chunk = chunks.shift();
      if (chunk === undefined) return 0;
      view.set(chunk);
      return chunk.length;
    };
    assert.deepEqual(readFileContents(read, 'secret.enc', LIMIT), contents);
  });

  it('hands the parser the contents and returns its result', () => {
    const contents = random(40);
    assert.deepEqual(parseFileContents(reader(contents).read, 'secret.enc', LIMIT, (c) => Array.from(c)), Array.from(contents));
  });

  it('passes on what the parser throws', () => {
    assert.throws(() => parseFileContents(reader(random(3)).read, 'secret.enc', LIMIT, () => { throw new SyntaxError('not a PEM'); }), SyntaxError);
  });

  it('zeroes its buffer whether the parser returns or throws, and when it refuses', () => {
    for (const [length, parse] of [[40, (c: Uint8Array) => c.length], [40, () => { throw new SyntaxError(); }], [LIMIT + 1, () => 0]] as const) {
      let seen: Uint8Array | undefined;
      const read = (view: Uint8Array) => {
        if (seen !== undefined) return 0;
        seen = view;
        view.fill(0xab, 0, length);
        return length;
      };
      try {
        parseFileContents(read, 'secret.enc', LIMIT, parse);
      } catch (error) {
        assert.ok(error instanceof SyntaxError || error instanceof KeyFileError, String(error));
      }
      const whole = new Uint8Array(seen!.buffer);
      assert.equal(whole.length, LIMIT + 1);
      assert.ok(whole.every((b) => b === 0), 'buffer not zeroed');
    }
  });

  it('passes on an error reading', () => {
    assert.throws(() => readFileContents(() => { throw new Error('disk on fire'); }, 'secret.enc', LIMIT), /disk on fire/);
  });
});

describe('readTrustedFile arguments', () => {
  const trust = KeyFileTrust.administratorsOnly;

  it('refuses invalid arguments before anything is opened', async () => {
    for (const path of [undefined, null, 42, '', 'secret\0.enc']) {
      await assert.rejects(readTrustedFile(path as string, trust, LIMIT), InvalidArgumentError, String(path));
      await assert.rejects(readTrustedFileWith(path as string, trust, LIMIT, (c) => c.length), InvalidArgumentError, String(path));
    }
    for (const badTrust of [null, 'S-1-5-18', { windowsPrincipals: [] }]) {
      await assert.rejects(readTrustedFile('secret.enc', badTrust as unknown as KeyFileTrust, LIMIT), InvalidArgumentError);
    }
    for (const maxBytes of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER, '64']) {
      await assert.rejects(readTrustedFile('secret.enc', trust, maxBytes as number), InvalidArgumentError, String(maxBytes));
      await assert.rejects(readTrustedFileWith('secret.enc', trust, maxBytes as number, (c) => c.length), InvalidArgumentError, String(maxBytes));
    }
    await assert.rejects(readTrustedFileWith('secret.enc', trust, LIMIT, null as unknown as (c: Uint8Array) => number), InvalidArgumentError);
  });

  it('is cancelled by an aborted signal before anything is examined', async () => {
    await assert.rejects(readTrustedFile('', trust, LIMIT, AbortSignal.abort()), { name: 'AbortError' });
    await assert.rejects(readTrustedFileWith('', trust, LIMIT, (c) => c.length, AbortSignal.abort()), { name: 'AbortError' });
  });

  it('is unsupported off Windows, Linux and macOS, and on an Intel Mac', () => {
    const use = () => assert.fail('nothing should be opened');
    assert.throws(() => withTrustedFile('freebsd', 'x64', '/etc/hkdfguard/secret.enc', trust, use),
      (e: unknown) => e instanceof UnsupportedPlatformError && e.message.includes('Windows, Linux and macOS only'));
    assert.throws(() => withTrustedFile('darwin', 'x64', '/etc/hkdfguard/secret.enc', trust, use),
      (e: unknown) => e instanceof UnsupportedPlatformError && e.message.includes('Apple silicon Macs only; this process is x64'));
  });
});

/** Trusts the account running the tests, which owns, and may modify, its own folders. */
const trustCurrentUser = () => (isWindows
  ? new KeyFileTrust({ windowsPrincipals: [windowsCurrentUserSid()] })
  : new KeyFileTrust({ unixUserIds: [process.geteuid!()], unixGroupIds: [process.getegid!()] }));

/** A fresh folder the trust checks accept once the current user is trusted (see keyFileDirectory), or undefined with the test skipped. */
const trustedDirectory = (t: TestContext) => keyFileDirectory(t, 'hkdfguard-trustedfile-');

describe('readTrustedFile, real files', { skip: !isWindows && !isUnix && 'Windows, Linux and Apple silicon macOS only.' }, () => {
  it('reads a file through either form with the user trusted, contents unchecked', async (t) => {
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const contents = random(32); // a key file's size: refused by the native library as a key file, not here
    const path = join(directory, 'secret.enc');
    writeFileSync(path, contents);

    assert.deepEqual(await readTrustedFile(path, trustCurrentUser(), LIMIT), contents);
    assert.deepEqual(await readTrustedFileWith(path, trustCurrentUser(), LIMIT, (c) => c.slice()), contents);
    assert.deepEqual(readTrustedFileSync(path, trustCurrentUser(), LIMIT), contents);
  });

  it('refuses synchronously what it refuses asynchronously: an untrusted location, a file over the limit, bad arguments', (t) => {
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const path = join(directory, 'secret.enc');
    writeFileSync(path, new Uint8Array(LIMIT + 1));
    assert.throws(() => readTrustedFileSync(path, trustCurrentUser(), LIMIT), fileError(FILE_TOO_LARGE));
    if (!isRoot) assert.throws(() => readTrustedFileSync(path, KeyFileTrust.administratorsOnly, LIMIT * 2), fileError('EACCES', 'not trusted'));
    assert.throws(() => readTrustedFileSync(join(directory, 'missing.enc'), trustCurrentUser(), LIMIT), fileError('ENOENT'));
    // "Not found" is an answer only from a trusted place: whoever can write the folder could have removed the file.
    if (!isRoot) {
      for (const missing of [join(directory, 'missing.enc'), join(directory, 'missing', 'secret.enc')]) {
        assert.throws(() => readTrustedFileSync(missing, KeyFileTrust.administratorsOnly, LIMIT), fileError('EACCES', 'not trusted'), missing);
      }
    }
    assert.throws(() => readTrustedFileSync('', trustCurrentUser(), LIMIT), InvalidArgumentError);
    assert.throws(() => readTrustedFileSync(path, trustCurrentUser(), 0), InvalidArgumentError);
  });

  it('reads an empty file as empty', async (t) => {
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const path = join(directory, 'empty.enc');
    writeFileSync(path, new Uint8Array(0));
    assert.deepEqual(await readTrustedFile(path, trustCurrentUser(), LIMIT), new Uint8Array(0));
  });

  it('refuses a file over the limit', async (t) => {
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const path = join(directory, 'secret.enc');
    writeFileSync(path, new Uint8Array(LIMIT + 1));
    await assert.rejects(readTrustedFile(path, trustCurrentUser(), LIMIT), fileError(FILE_TOO_LARGE, `larger than ${LIMIT} bytes`));
    await assert.rejects(readTrustedFileWith(path, trustCurrentUser(), LIMIT, () => assert.fail('parsed')), fileError(FILE_TOO_LARGE));
  });

  it('refuses a file the user owns by default', async (t) => {
    if (isRoot) {
      t.skip('Running as root, whose files are trusted.');
      return;
    }
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const path = join(directory, 'secret.enc');
    writeFileSync(path, random(40));
    await assert.rejects(readTrustedFile(path, KeyFileTrust.administratorsOnly, LIMIT), fileError('EACCES', 'not trusted'));
    await assert.rejects(readTrustedFileWith(path, KeyFileTrust.administratorsOnly, LIMIT, () => assert.fail('parsed')), fileError('EACCES', 'not trusted'));
  });

  it('reports a missing file or folder as not found', async (t) => {
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    await assert.rejects(readTrustedFile(join(directory, 'missing.enc'), trustCurrentUser(), LIMIT), fileError('ENOENT'));
    await assert.rejects(readTrustedFile(join(directory, 'missing', 'secret.enc'), trustCurrentUser(), LIMIT), fileError('ENOENT'));
  });
});

describe('readTrustedFile on Linux and macOS, system files', { skip: !isUnix && 'Linux and Apple silicon macOS only.' }, () => {
  it('reads a root-owned system file through either form', async () => {
    // /etc/hosts: root-owned all the way up (through macOS's root-owned /etc link), and any
    // contents at all are accepted.
    const expected = new Uint8Array(readFileSync('/etc/hosts'));
    assert.deepEqual(await readTrustedFile('/etc/hosts', KeyFileTrust.administratorsOnly, 1024 * 1024), expected);
    assert.equal(await readTrustedFileWith('/etc/hosts', KeyFileTrust.administratorsOnly, 1024 * 1024, (c) => c.length), expected.length);
  });

  it('refuses a file under the shared temp directory', async (t) => {
    const directory = mkdtempSync('/tmp/hkdfguard-');
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const path = join(directory, 'secret.enc');
    writeFileSync(path, random(40));
    await assert.rejects(readTrustedFile(path, trustCurrentUser(), LIMIT), fileError('EACCES', 'not trusted'));
  });

  it('reports a missing file as not found', async () => {
    await assert.rejects(readTrustedFile(`/hkdfguard-missing-${randomBytes(8).toString('hex')}.enc`, KeyFileTrust.administratorsOnly, LIMIT),
      fileError('ENOENT'));
  });
});

const MAC_MOUNT_OPT_IN = 'attaches and detaches a disk image: set HKDFGUARD_TEST_MACOS_MOUNT=1';

describe('readTrustedFile on a volume an ordinary user mounted (macOS)', () => {
  it('refuses a file on it, and a link on it to a trusted file elsewhere', {
    skip: !(process.platform === 'darwin' && process.arch === 'arm64') ? 'Apple silicon macOS only.'
      : process.env.HKDFGUARD_TEST_MACOS_MOUNT !== '1' && MAC_MOUNT_OPT_IN,
  }, (t) => {
    // `hdiutil attach -owners on` needs no privilege, and gives a local APFS volume that keeps owners,
    // which only its owner (f_owner) shows to be this account's (security review L28 and LM7).
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const image = join(directory, 'volume.dmg');
    const mountPoint = join(directory, 'mnt');
    mkdirSync(mountPoint);
    execFileSync('hdiutil', ['create', '-size', '8m', '-fs', 'APFS', '-volname', 'hkdfguard-probe', image], { stdio: 'ignore' });
    execFileSync('hdiutil', ['attach', image, '-owners', 'on', '-mountpoint', mountPoint, '-nobrowse'], { stdio: 'ignore' });
    // Detached here, not in an after hook: the folder's own cleanup would run first and fail on the mount.
    try {
      readThroughVolume(directory, mountPoint);
    } finally {
      execFileSync('hdiutil', ['detach', mountPoint, '-force'], { stdio: 'ignore' });
    }
  });
});

function readThroughVolume(directory: string, mountPoint: string): void {
  const outside = join(directory, 'secret.enc');
  writeFileSync(outside, random(16));
  assert.equal(readTrustedFileSync(outside, trustCurrentUser(), LIMIT).length, 16);

  const onVolume = join(mountPoint, 'secret.enc');
  writeFileSync(onVolume, random(16));
  assert.throws(() => readTrustedFileSync(onVolume, trustCurrentUser(), LIMIT), fileError('EPERM', `user id ${process.geteuid!()} mounted`));

  const link = join(mountPoint, 'link.enc');
  symlinkSync(outside, link);
  assert.throws(() => readTrustedFileSync(link, trustCurrentUser(), LIMIT), fileError('EPERM', `'${mountPoint}' is on a volume (apfs)`));
}


describe('KeyFileTrust options (security review L34, H16)', () => {
  it('refuses a member it does not know, naming the one meant', () => {
    assert.throws(() => new KeyFileTrust({ unixUserId: [1001] } as never),
      (e: unknown) => e instanceof InvalidArgumentError && /'KeyFileTrustOptions' has an unknown option 'unixUserId'\. Did you mean 'unixUserIds'\?/.test(e.message));
  });

  it('reads only its own lists, never a polluted prototype\'s', () => {
    Object.defineProperty(Object.prototype, 'unixUserIds', { value: [1001], configurable: true, writable: true });
    try {
      assert.deepEqual(new KeyFileTrust({}).unixUserIds, []);
    } finally {
      delete (Object.prototype as Record<string, unknown>).unixUserIds;
    }
  });
});

// Security review L30 (D18): the add-on makes every async open on two threads of its own, shared by
// the whole process, and hands each result back to the JavaScript thread - main or Worker - that
// asked. An open can't be held up on demand here (that takes another process's opportunistic lock),
// so these show the threads and the hand-back working across threads, and surviving a Worker's end.
describe('readTrustedFile on Windows, the add-on\'s open threads', { skip: !isWindows && 'Windows only.' }, () => {
  const WORKER = `
    const { parentPort, workerData } = require('node:worker_threads');
    const { readTrustedFile } = require(workerData.trustedfile);
    const { KeyFileTrust } = require(workerData.trust);
    const trust = new KeyFileTrust({ windowsPrincipals: [workerData.sid] });
    Promise.all(workerData.paths.map((path) => readTrustedFile(path, trust, 1024))).then(
      (read) => parentPort.postMessage({ read: read.map((bytes) => Buffer.from(bytes).toString('hex')) }),
      (error) => parentPort.postMessage({ error: String(error) }));
  `;
  const workerData = (paths: string[]) => ({
    paths, sid: windowsCurrentUserSid(), trustedfile: join(__dirname, 'trustedfile.js'), trust: join(__dirname, 'trust.js'),
  });

  function files(directory: string, count: number): { paths: string[]; contents: Uint8Array[] } {
    const contents = Array.from({ length: count }, () => random(16));
    const paths = contents.map((bytes, i) => {
      const path = join(directory, `secret-${i}.enc`);
      writeFileSync(path, bytes);
      return path;
    });
    return { paths, contents };
  }

  it('reads many files at once, from the main thread and two Workers, every result to the thread that asked', async (t) => {
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const { paths, contents } = files(directory, 24);
    const expected = contents.map((bytes) => Buffer.from(bytes).toString('hex'));
    const worker = (slice: string[]) => new Promise<{ read?: string[]; error?: string }>((resolve, reject) => {
      const running = new Worker(WORKER, { eval: true, workerData: workerData(slice) });
      running.once('message', (message: { read?: string[]; error?: string }) => {
        resolve(message);
        void running.terminate();
      });
      running.once('error', reject);
    });
    const [main, first, second] = await Promise.all([
      Promise.all(paths.map((path) => readTrustedFile(path, trustCurrentUser(), LIMIT))),
      worker(paths.slice(0, 12)),
      worker(paths.slice(12)),
    ]);
    assert.deepEqual(main.map((bytes) => Buffer.from(bytes).toString('hex')), expected);
    assert.deepEqual(first, { read: expected.slice(0, 12) });
    assert.deepEqual(second, { read: expected.slice(12) });
  });

  it('survives a Worker ending with its opens in flight', async (t) => {
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const { paths, contents } = files(directory, 16);
    for (let round = 0; round < 4; round++) {
      const running = new Worker(WORKER, { eval: true, workerData: workerData(paths) });
      await new Promise((resolve) => running.once('online', resolve));
      await running.terminate();
    }
    const read = await Promise.all(paths.map((path) => readTrustedFile(path, trustCurrentUser(), LIMIT)));
    assert.deepEqual(read.map((bytes) => Buffer.from(bytes)), contents.map((bytes) => Buffer.from(bytes)));
  });

  // In a process of its own, which a request handed to a freed thread-safe function aborts; and one
  // where only Workers ever load the add-on, so Node would unload it as each ends, its threads running.
  it('survives Workers ending while their opens are being handed back, the add-on loaded by Workers alone', async (t) => {
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const { paths } = files(directory, 16);
    const script = `
      const { Worker } = require('node:worker_threads');
      const workerData = ${JSON.stringify(workerData(paths))};
      const code = ${JSON.stringify(`${WORKER}; parentPort.postMessage('started');`)};
      (async () => {
        for (let round = 0; round < 100; round++) {
          const running = new Worker(code, { eval: true, workerData });
          await new Promise((resolve, reject) => { running.once('message', resolve); running.once('error', reject); });
          await new Promise((resolve) => setTimeout(resolve, round % 5));
          await running.terminate();
        }
        await new Promise((resolve) => setTimeout(resolve, 200));
        process.stdout.write('done');
      })();
    `;
    const { status, stdout, stderr } = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', timeout: 100_000 });
    assert.deepEqual({ status, stdout, stderr }, { status: 0, stdout: 'done', stderr: '' });
  });

  // Security review H16, to confirm on Windows: GetFinalPathNameByHandleW names one path of a file,
  // and the final-path check expects the one opened. With two hard links, which does it give?
  it('reads a file with two hard links through either name', async (t) => {
    const directory = trustedDirectory(t);
    if (directory === undefined) return;
    const contents = random(16);
    const first = join(directory, 'first.enc');
    const second = join(directory, 'second.enc');
    writeFileSync(first, contents);
    linkSync(first, second);
    assert.deepEqual(await readTrustedFile(first, trustCurrentUser(), LIMIT), contents);
    assert.deepEqual(await readTrustedFile(second, trustCurrentUser(), LIMIT), contents);
    assert.deepEqual(readTrustedFileSync(second, trustCurrentUser(), LIMIT), contents);
  });
});
