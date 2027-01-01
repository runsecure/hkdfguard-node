import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { describe, it, type TestContext } from 'node:test';
import { createDecipheriv, randomBytes } from 'node:crypto';
import { AeadAlgorithm, aeadValueLength, isValidServiceName, isZero, MAX_SERVICE_NAME_LENGTH } from '@runsecure/hkdfguard-abstractions';
import {
  keyFileDirectory, linuxKeyFileRoot, nativeKeyFileDirectory, untrustedDirectoryChain, wrapDekWithTool, writeNativeKeyFile,
} from '@runsecure/hkdfguard-test-support';
import { unixProbe } from './darwin.js';
import { elfReadInterpreterFile, elfReadNeededFile } from './elf.js';
import { noteElf, versionNote } from './elf.test-support.js';
import { NotInstalledError, UntrustedError } from './errors.js';
import { HkdfGuardNative } from './hkdfguardnative.js';
import { hostLibrary } from './host.js';
import { WRAPPED_MAX_LENGTH } from './library.js';
import { linuxExecutableSearchPaths, linuxListDependencies, linuxQueryPackages, linuxReadLink, linuxStatus, linuxTrustedFile, linuxVerifyBeforeLoading, linuxVerifyVersion } from './linux.js';
import {
  ENV_AUDIT, ENV_LIBRARY_PATH, ENV_PRELOAD, linuxParseListing, linuxReadEnvironment, linuxResolveTrusted, linuxVerifyDependencies,
  linuxVerifyEnvironment, linuxVerifyExecutableSearchPath, linuxVerifyListing, linuxVerifyLoadedImage,
} from './linuxpolicy.js';
import { PROBE_EXPORT } from './macpolicy.js';
import { nativeAddon } from './native.js';
import { Status } from './status.js';
import { ENOENT, FileType } from './unixpath.js';
import { installedLinuxLibraryPath, newKeyFile, newPayload, provisionedService } from './installed.test-support.js';
import { TEST_OTHER_SERVICE_VARIABLE, UNPROVISIONED_SERVICE_NAME } from './testservices.test-support.js';

/*
 * Linux only: the Linux loader against this machine's real filesystem and dynamic linker, and the
 * Linux native library's contract against the real KEK provider - on a TPM host, provisioned by
 * scripts/provision-linux-test-key.sh:
 *
 *   sudo scripts/provision-linux-test-key.sh
 *   HKDFGUARD_TEST_SERVICE=com.hkdfguard.integration.test.221 \
 *   npm test --workspace packages/native-interop
 *
 * native.test.ts covers what every platform shares; these pin down the exact Linux status codes,
 * the native library's own input checks (which the binding's validation normally keeps it from
 * seeing), the key file checks beneath the key file roots, and the deployment path through
 * hkdfguard. The ports of the .NET LinuxNativeLibraryLoaderSystemTests and
 * LinuxNativeIntegrationTests, and the Go TestLinuxSystem_* and TestLinuxNative_* tests.
 */

const POLICY_PATH = '/etc/hkdfguard/policy.toml';
const CLI = '/usr/bin/hkdfguard';
const CLI_TIMEOUT_MS = 60_000;

/** The installed library's path; skips the test when the package isn't installed. */
function installedPath(t: TestContext): string | undefined {
  const path = installedLinuxLibraryPath();
  if (path === undefined) t.skip('The libhkdfguard1 package is not installed.');
  return path;
}

interface Needs {
  /** HKDFGUARD_TEST_SERVICE_OTHER: a second provisioned service, with its own KEK. */
  otherService?: boolean;
  /** The policy's provisioning allowlist (tpm.require_pinned_names), so an unlisted service has no KEK. */
  pinnedNamesAllowlist?: boolean;
  /** The hkdfguard package's /usr/bin/hkdfguard. */
  cli?: boolean;
}

interface Provisioned {
  service: string;
}

/**
 * The installed library and the provisioned test service (HKDFGUARD_TEST_SERVICE); skips the test,
 * saying why, without the package, the service, or what `needs` asks for.
 */
async function provisioned(t: TestContext, needs: Needs = {}): Promise<Provisioned | undefined> {
  if (installedPath(t) === undefined) return undefined;
  const service = await provisionedService(t);
  if (service === undefined) return undefined;
  if (needs.otherService && !process.env[TEST_OTHER_SERVICE_VARIABLE]) {
    t.skip(`Set ${TEST_OTHER_SERVICE_VARIABLE} to a second provisioned service.`);
    return undefined;
  }
  if (needs.pinnedNamesAllowlist && !policyRequiresPinnedNames()) {
    t.skip(`${POLICY_PATH} does not set tpm.require_pinned_names = true (scripts/provision-linux-test-key.sh does).`);
    return undefined;
  }
  if (needs.cli && !existsSync(CLI)) {
    t.skip(`${CLI} is not installed (the hkdfguard package).`);
    return undefined;
  }
  return { service };
}

function policyRequiresPinnedNames(): boolean {
  try {
    return readFileSync(POLICY_PATH, 'utf8').split('\n').some((line) => line.replaceAll(' ', '').trim() === 'require_pinned_names=true');
  } catch {
    return false;
  }
}

/** The KEK fingerprint that ends every Linux payload, after the ciphertext and its tag. */
const LINUX_FINGERPRINT_LENGTH = 32;

/** `actual` is `expected`, and the library describes it when it is a failure. */
function assertStatus(expected: number, actual: number, message?: string): void {
  assert.equal(actual, expected, `${message === undefined ? '' : `${message}: `}status ${actual} (${HkdfGuardNative.describe(actual)}), want ${expected} (${HkdfGuardNative.describe(expected)})`);
  // Every failure is described; success (HKDFGUARD_OK) never is - see the status tables.
  if (actual !== Status.ok) assert.notEqual(HkdfGuardNative.describe(actual), undefined, `status ${actual} has no description`);
}

/** The status of encrypting an empty plaintext with the wrapped key, its value buffer checked for zeroing on failure. */
function encryptWrappedStatus(service: string, payload: Uint8Array): number {
  const value = filled(0xaa, 41);
  const [status] = HkdfGuardNative.encryptWrapped(service, payload, AeadAlgorithm.Aes256Gcm, undefined, new Uint8Array(0), value);
  if (status !== Status.ok) assert.ok(isZero(value), 'the value buffer was not zeroed');
  return status;
}

/** The status of the session-opening probe for a key file. */
function probe(service: string, path: string): number {
  return HkdfGuardNative.encrypt(service, path, AeadAlgorithm.Aes256Gcm, undefined, new Uint8Array(0), new Uint8Array(41))[0];
}

const filled = (value: number, length: number) => new Uint8Array(length).fill(value);
const resolveReal = (path: string, expected: FileType, allowMissing = false) => linuxResolveTrusted(path, expected, linuxStatus, linuxReadLink, allowMissing);

function temporaryDirectory(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

describe('the Linux loader against the real system', { skip: process.platform !== 'linux' && 'Linux only' }, () => {
  it('trusts the root and system library directories', () => {
    for (const directory of ['/', '/usr/lib']) assert.equal(resolveReal(directory, FileType.Directory), directory);
  });

  it("loads this process's libc from a trusted file", () => {
    const libc = nativeAddon().loadedPath!('libc.so.6');
    assert.ok(libc !== null, 'libc.so.6 is not loaded');
    assert.ok(linuxTrustedFile(libc).startsWith('/'));
  });

  it('has no loaded path for a name nothing is loaded under', () => {
    assert.equal(nativeAddon().loadedPath!('libhkdfguard-never-loaded.so.0'), null);
  });

  it('does not trust a directory this user created for the library path', () => {
    // The attack this loader exists to stop: a directory the service's own user (or anyone) can
    // write, put on LD_LIBRARY_PATH so a dependency is found there first.
    const directory = temporaryDirectory('hkdfguard-ldpath-');
    try {
      assert.throws(() => linuxVerifyEnvironment(new Map([[ENV_LIBRARY_PATH, [directory]]]), (p, type) => { resolveReal(p, type, true); }),
        (e: unknown) => e instanceof UntrustedError && e.message.includes(directory));
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it("reads the linker's variables from /proc/self/environ", () => {
    // Whatever this process started with, /proc/self/environ must be readable for the loader to
    // see it - and parse to the variables it checks.
    const block = readFileSync('/proc/self/environ');
    const values = linuxReadEnvironment({}, block);
    assert.deepEqual([...values.keys()].sort(), [ENV_AUDIT, 'LD_DYNAMIC_WEAK', ENV_LIBRARY_PATH, ENV_PRELOAD, 'LD_PROFILE']);
  });

  it("reads and trusts this process's executable's search path", () => {
    const { executable, searchPaths } = linuxExecutableSearchPaths();
    assert.ok(executable.startsWith('/') && existsSync(executable), executable);
    linuxVerifyExecutableSearchPath(executable, searchPaths, (p, type) => { resolveReal(p, type, true); });
  });

  it('probes tell a missing path from a present one', () => {
    assert.equal(unixProbe('/'), 0);
    assert.equal(unixProbe('/definitely/not/here'), ENOENT);
  });

  it("describes this user's files through status and readlink", () => {
    const directory = temporaryDirectory('hkdfguard-status-');
    try {
      const file = join(directory, 'file');
      const link = join(directory, 'link');
      writeFileSync(file, 'x');
      chmodSync(file, 0o640);
      symlinkSync('file', link);

      const status = linuxStatus(file);
      assert.deepEqual([status?.type, status?.uid, (status?.perm ?? 0) & 0o777], [FileType.Regular, process.getuid!(), 0o640]);
      const linkStatus = linuxStatus(link);
      assert.deepEqual([linkStatus?.type, linkStatus?.uid], [FileType.Symlink, process.getuid!()]);
      assert.equal(linuxReadLink(link), 'file');
      assert.equal(linuxStatus(join(directory, 'missing')), undefined);

      // Owned by this user (or, as root, under the world-writable temp directory), so the loader
      // refuses it - however it is reached.
      assert.throws(() => linuxTrustedFile(file), UntrustedError);
      assert.throws(() => linuxTrustedFile(link), UntrustedError);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it("passes the post-load checks for this process's libc", () => {
    // The checks the loader runs after mapping the library, against a library every Linux host has:
    // an export of libc is placed in libc's own file, and libc's dependency closure is trusted.
    const native = nativeAddon();
    const libc = native.loadedPath!('libc.so.6');
    assert.ok(libc !== null, 'libc.so.6 is not loaded');
    const trusted = linuxTrustedFile(libc);
    const handle = native.load(trusted); // already mapped: only another reference
    try {
      const mapped = native.symbolImagePath!(handle, 'getpid');
      linuxVerifyLoadedImage(trusted, mapped === null ? null : linuxTrustedFile(mapped));
    } finally {
      native.unload(handle);
    }
    linuxVerifyDependencies(trusted, elfReadNeededFile, (soname) => native.loadedPath!(soname), linuxTrustedFile);
  });

  it('reports the library as not installed, naming libhkdfguard1, without the package', (t) => {
    if (installedLinuxLibraryPath() !== undefined) {
      t.skip('The libhkdfguard1 package is installed.');
      return;
    }
    assert.throws(() => hostLibrary(), (e: unknown) => e instanceof NotInstalledError && e.message.includes('libhkdfguard1'));
  });

  it('finds the installed library needing the TPM stack and libc', (t) => {
    const path = installedPath(t);
    if (path === undefined) return;
    const needed = elfReadNeededFile(linuxTrustedFile(path));
    for (const name of ['libtss2-esys.so.0', 'libc.so.6']) assert.ok(needed.includes(name), `DT_NEEDED is ${needed.join(', ')}`);
  });

  it('loads the installed library through the verified loader, its dependencies trusted', async (t) => {
    const path = installedPath(t);
    if (path === undefined) return;
    const library = hostLibrary(); // installed: a failure here fails the test
    assert.equal(hostLibrary(), library); // once per process

    // Through the binding: a generate for a service nobody provisioned. Whatever this host's
    // providers say, the answer is a status code the binding can describe.
    const [status] = await library.generateAndWrapDek('hkdfguard.loadertest.unprovisioned', new Uint8Array(WRAPPED_MAX_LENGTH));
    assert.ok(status === Status.ok || library.describeStatus(status) !== undefined, `undescribed status ${status}`);

    // What the dynamic linker mapped is the verified file, and every dependency it pulled in came
    // from a trusted file. Opening the verified path again only takes another reference to it.
    const native = nativeAddon();
    const expected = linuxTrustedFile(path);
    const handle = native.load(expected);
    try {
      const mapped = native.symbolImagePath!(handle, PROBE_EXPORT);
      assert.ok(mapped !== null, `no image for ${PROBE_EXPORT}`);
      assert.equal(linuxTrustedFile(mapped), expected);
    } finally {
      native.unload(handle);
    }
    linuxVerifyDependencies(expected, elfReadNeededFile, (soname) => native.loadedPath!(soname), linuxTrustedFile);
  });
});

describe("the Linux dynamic linker's list mode, before loading", { skip: process.platform !== 'linux' && 'Linux only' }, () => {
  // The real dynamic linker in list mode, against files every Linux system has: what the loader
  // asks it before dlopen.

  function interpreter(): string {
    const path = elfReadInterpreterFile('/proc/self/exe');
    assert.ok(path !== undefined, 'node has no PT_INTERP');
    return path;
  }

  function listing(target: string, environment: Record<string, string> = {}): string[] {
    const output = linuxListDependencies(interpreter(), target, environment);
    return linuxParseListing(target, output);
  }

  function libcOf(paths: readonly string[]): string | undefined {
    return paths.find((p) => basename(p).startsWith('libc.so'));
  }

  it("runs under node's own dynamic linker, a trusted file", () => {
    assert.ok(linuxTrustedFile(interpreter()).startsWith('/'));
  });

  it('lists a system binary naming libc, and every file passes the path checks', () => {
    const paths = listing('/bin/sh');
    assert.ok(libcOf(paths) !== undefined, `the listing of /bin/sh names no libc: ${paths.join(', ')}`);
    linuxVerifyListing('/bin/sh', paths, linuxTrustedFile);
  });

  it('refuses a dependency found in a writable folder before anything loads', (t) => {
    // The real dynamic linker, told by LD_LIBRARY_PATH to look in a folder anyone can write, finds a
    // copy of libc there; the check refuses it whoever owns it, since the folder is 0777.
    const libc = libcOf(listing('/bin/sh'));
    if (libc === undefined) {
      t.skip("no libc in /bin/sh's listing");
      return;
    }
    const folder = temporaryDirectory('hkdfguard-ldlist-');
    try {
      chmodSync(folder, 0o777);
      const planted = join(folder, basename(libc));
      writeFileSync(planted, readFileSync(libc), { mode: 0o755 });

      const paths = listing('/bin/sh', { [ENV_LIBRARY_PATH]: folder });
      assert.ok(paths.includes(planted), `the linker did not pick up the planted copy: ${paths.join(', ')}`);
      assert.throws(() => linuxVerifyListing('/bin/sh', paths, linuxTrustedFile),
        (e: unknown) => e instanceof UntrustedError && e.message.includes(planted) && e.message.includes('nothing was loaded'));
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });

  it('fails to list a file that does not exist', () => {
    assert.throws(() => linuxListDependencies(interpreter(), '/nonexistent/libhkdfguard.so.1', {}),
      (e: unknown) => e instanceof UntrustedError && e.message.includes('/nonexistent/libhkdfguard.so.1'));
  });

  it('lists a shared library, naming the dynamic linker', (t) => {
    // libhkdfguard.so.1 is a shared object, not an executable; list mode works on those too.
    const libc = libcOf(listing('/bin/sh'));
    if (libc === undefined) {
      t.skip("no libc in /bin/sh's listing");
      return;
    }
    const paths = listing(libc);
    assert.ok(paths.some((p) => basename(p).includes('ld-linux')), `the listing of ${libc} names no dynamic linker: ${paths.join(', ')}`);
    linuxVerifyListing(libc, paths, linuxTrustedFile);
  });

  it('passes the pre-load check for a system library under this process', () => {
    // The loader's whole pre-load step, against libc and this process's startup environment.
    const libc = libcOf(listing('/bin/sh'));
    assert.ok(libc !== undefined);
    linuxVerifyBeforeLoading(linuxTrustedFile(libc), readFileSync('/proc/self/environ'));
  });
});

describe('the Linux native library against a provisioned service', { skip: process.platform !== 'linux' && 'Linux only' }, () => {
  it('generates distinct DEKs, each a payload that fits the wrapped-key limit', async (t) => {
    const p = await provisioned(t);
    if (p === undefined) return;
    const payloads = await Promise.all(Array.from({ length: 4 }, () => newPayload(p.service)));
    try {
      for (const payload of payloads) assert.ok(payload.length > 32 && payload.length <= WRAPPED_MAX_LENGTH, `payload is ${payload.length} bytes`);
      // Each payload's DEK is its own: a value under one fails under every other.
      const value = new Uint8Array(41);
      assertStatus(Status.ok, HkdfGuardNative.encryptWrapped(p.service, payloads[0]!, 1, undefined, new Uint8Array(0), value)[0]);
      for (const other of payloads.slice(1)) {
        assertStatus(Status.ciphertextAuthFailed, HkdfGuardNative.decryptWrapped(p.service, other, 1, undefined, value.subarray(0, 40), new Uint8Array(0))[0]);
      }
    } finally {
      for (const payload of payloads) await HkdfGuardNative.releaseWrappedKey(p.service, payload);
    }
  });

  it('refuses a payload under another provisioned service as a fingerprint mismatch, zeroing the whole buffer', async (t) => {
    const p = await provisioned(t, { otherService: true });
    if (p === undefined) return;
    const other = process.env[TEST_OTHER_SERVICE_VARIABLE]!;
    assertStatus(Status.kekFingerprintMismatch, encryptWrappedStatus(other, await newPayload(p.service)));
  });

  it('has no KEK for a service the allowlist does not name', async (t) => {
    const p = await provisioned(t, { pinnedNamesAllowlist: true });
    if (p === undefined) return;
    const [generateStatus] = await HkdfGuardNative.generateAndWrapDek(UNPROVISIONED_SERVICE_NAME, new Uint8Array(WRAPPED_MAX_LENGTH));
    assertStatus(Status.kekNotFound, generateStatus);
    assert.ok(HkdfGuardNative.describe(Status.kekNotFound)!.includes('provision'));
  });

  it('refuses a change to any byte of the payload, revealing nothing', async (t) => {
    // Every byte is either ciphertext or bound into the AEAD's associated data and the HKDF info,
    // so no single-byte change may open - to the original DEK or to any other. Each refusal can
    // cost a TPM ECDH, so this changes the first and last eight bytes and every fifth byte
    // between: a spread that lands in every field of the payload.
    const p = await provisioned(t);
    if (p === undefined) return;
    const payload = await newPayload(p.service);
    // A changed header byte makes the payload malformed or of an unknown version; a changed
    // fingerprint routes it to no KEK; anything else fails authentication.
    const refusals: number[] = [Status.payloadAuthFailed, Status.payloadMalformed, Status.payloadUnsupported, Status.kekFingerprintMismatch];
    for (let i = 0; i < payload.length; i++) {
      if (!(i < 8 || i >= payload.length - 8 || i % 5 === 0)) continue;
      const tampered = Uint8Array.from(payload);
      tampered[i]! ^= 0x01;
      const status = encryptWrappedStatus(p.service, tampered);
      assert.ok(refusals.includes(status), `byte ${i} of ${payload.length}: status ${status}`);
    }
  });

  it('refuses a truncated or extended payload', async (t) => {
    const p = await provisioned(t);
    if (p === undefined) return;
    const payload = await newPayload(p.service);
    const extended = new Uint8Array(payload.length + 1);
    extended.set(payload);
    for (const [what, bytes] of [['truncated', payload.subarray(0, payload.length - 1)], ['extended', extended], ['8 bytes', payload.subarray(0, 8)]] as const) {
      assertStatus(Status.payloadMalformed, encryptWrappedStatus(p.service, bytes), what);
    }
  });

  it('refuses an empty payload', async (t) => {
    const p = await provisioned(t);
    if (p === undefined) return;
    const status = encryptWrappedStatus(p.service, new Uint8Array(0));
    assert.ok(status === Status.invalidArgument || status === Status.payloadMalformed, `status ${status}`);
  });

  it('checks service names itself', async (t) => {
    // The binding's callers normally stop these before the boundary; the library must refuse them
    // on its own too, for every operation.
    const p = await provisioned(t);
    if (p === undefined) return;
    const payload = await newPayload(p.service);
    for (const service of ['', '.leading.dot', 'double..dot', 'has space', 'slash/inside', 'dash-inside', `caf${String.fromCharCode(0xe9)}`, 'a'.repeat(129)]) {
      assert.ok(!isValidServiceName(service), `'${service}' is a valid service name`);
      const [generateStatus] = await HkdfGuardNative.generateAndWrapDek(service, new Uint8Array(WRAPPED_MAX_LENGTH));
      assertStatus(Status.invalidServiceName, generateStatus, `generate under '${service}'`);
      assertStatus(Status.invalidServiceName, encryptWrappedStatus(service, payload), `encrypt under '${service}'`);
      assertStatus(Status.invalidServiceName, probe(service, '/var/lib/hkdfguard/keys/none.key'), `encrypt with a key file under '${service}'`);
    }
  });

  it('accepts a service name of the maximum length', async (t) => {
    // 128 characters is valid; with the allowlist it simply has no KEK, without one it may.
    const p = await provisioned(t);
    if (p === undefined) return;
    const [status] = await HkdfGuardNative.generateAndWrapDek('a'.repeat(MAX_SERVICE_NAME_LENGTH), new Uint8Array(WRAPPED_MAX_LENGTH));
    assert.notEqual(status, Status.invalidServiceName);
  });

  it('reports a too-small buffer with a capacity that suffices', async (t) => {
    // The reported capacity is an upper bound for any payload, not the exact size of this one.
    const p = await provisioned(t);
    if (p === undefined) return;
    const [tooSmall, required] = await HkdfGuardNative.generateAndWrapDek(p.service, new Uint8Array(1));
    assertStatus(Status.bufferTooSmall, tooSmall);
    assert.ok(required > 32 && required <= WRAPPED_MAX_LENGTH, `required capacity ${required}`);
    const buffer = new Uint8Array(required);
    const [status, written] = await HkdfGuardNative.generateAndWrapDek(p.service, buffer);
    assertStatus(Status.ok, status);
    assert.ok(written > 32 && written <= required, `wrote ${written} bytes into ${required}`);

    const value = filled(0xaa, aeadValueLength(5));
    assertStatus(Status.bufferTooSmall, HkdfGuardNative.encryptWrapped(p.service, buffer.subarray(0, written), 1, undefined, new Uint8Array(5), value)[0], 'no room for the NUL');
    assert.ok(isZero(value));
  });

  it('gives concurrent callers each their own DEK', async (t) => {
    // generate_and_wrap_dek runs on libuv's thread pool, so these overlap in the native library.
    const p = await provisioned(t);
    if (p === undefined) return;
    const payloads = await Promise.all(Array.from({ length: 8 }, () => newPayload(p.service)));
    assert.equal(new Set(payloads.map((payload) => Buffer.from(payload).toString('hex'))).size, 8);
  });

  it('decrypts values made in managed code under a DEK delivered with hkdfguard wrap', async (t) => {
    // The deployment path: a pipeline encrypts with a DEK in managed code, hkdfguard wraps that DEK
    // into a key file on the host, in its own process, and the application decrypts through this
    // binding - and what the library encrypts, managed code reads back.
    const p = await provisioned(t, { cli: true });
    if (p === undefined) return;
    const directory = nativeKeyFileDirectory(t, 'hkdfguard-cli-');
    if (directory === undefined) return;
    const dek = randomBytes(32);
    const keyFile = wrapDekWithTool(directory, p.service, dek);
    assert.equal(statSync(keyFile).mode & 0o777, 0o600);

    const plaintext = randomBytes(77);
    const value = new Uint8Array(aeadValueLength(77) + 1);
    const [status, written] = HkdfGuardNative.encrypt(p.service, keyFile, AeadAlgorithm.Aes256Gcm, filled(1, 3), Uint8Array.from(plaintext), value);
    assertStatus(Status.ok, status);
    const raw = Buffer.from(Buffer.from(value.subarray(0, written)).toString('latin1'), 'base64');
    const decipher = createDecipheriv('aes-256-gcm', dek, raw.subarray(0, 12), { authTagLength: 16 });
    decipher.setAAD(filled(1, 3));
    decipher.setAuthTag(raw.subarray(raw.length - 16));
    assert.deepEqual(Buffer.concat([decipher.update(raw.subarray(12, raw.length - 16)), decipher.final()]), plaintext);
  });

  it('reports the test service as provisioned through the provisioning tool', async (t) => {
    const p = await provisioned(t, { cli: true });
    if (p === undefined) return;
    const { status, output } = runCli('provision', '--service-name', p.service);
    assert.equal(status, 0, `hkdfguard provision exited ${status}: ${output}`);
  });
});

describe('key files read through the Linux native library', { skip: process.platform !== 'linux' && 'Linux only' }, () => {
  // The checks hkdfguard_encrypt makes when it opens a key file's session, against a real wrapped
  // payload. The library reads a key file only beneath its key file roots, and refuses one below
  // any group- or other-writable directory, so every key file here is in nativeKeyFileDirectory's
  // private folder beneath /var/lib/hkdfguard/keys unless the test is about where it may not be.

  interface KeyFiles extends Provisioned {
    /** A fresh private folder beneath the key file roots, removed after the test. */
    directory: string;
    /** A real payload wrapped under the test service. */
    wrapped: Uint8Array;
  }

  /** The provisioned service, a private key-file folder and one wrapped payload; skips the test, saying why, without any of them. */
  async function keyFiles(t: TestContext, prefix: string): Promise<KeyFiles | undefined> {
    const p = await provisioned(t);
    if (p === undefined) return undefined;
    const directory = nativeKeyFileDirectory(t, prefix);
    if (directory === undefined) return undefined;
    return { ...p, directory, wrapped: await newPayload(p.service) };
  }

  function writeKeyFile(directory: string, name: string, contents: Uint8Array): string {
    const path = join(directory, name);
    writeNativeKeyFile(path, contents);
    return path;
  }

  it('opens a key file exactly as hkdfguard wrap writes one', async (t) => {
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    assertStatus(Status.ok, probe(k.service, writeKeyFile(k.directory, 'key.bin', k.wrapped)));
  });

  it('refuses a key file of the wrong size as too short or too long', async (t) => {
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    const length = k.wrapped.length;
    for (const [size, status] of [[0, Status.fileTooShort], [100, Status.fileTooShort], [length - 1, Status.fileTooShort],
      [length + 1, Status.fileTooLong], [4096, Status.fileTooLong]] as const) {
      const contents = new Uint8Array(size);
      contents.set(k.wrapped.subarray(0, Math.min(size, length)));
      assertStatus(status, probe(k.service, writeKeyFile(k.directory, `size-${size}.bin`, contents)), `${size} bytes`);
    }
  });

  it('refuses a file holding what looks like an unwrapped DEK as a key exposure', async (t) => {
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    const dek = randomBytes(32);
    const forms: Record<string, Uint8Array> = {
      raw: dek,
      hex: Buffer.from(dek.toString('hex').toUpperCase(), 'ascii'),
      'lower-hex': Buffer.from(dek.toString('hex'), 'ascii'),
      base64: Buffer.from(dek.toString('base64'), 'ascii'),
      'base64-with-newline': Buffer.from(`${dek.toString('base64')}\n`, 'ascii'),
    };
    for (const [form, contents] of Object.entries(forms)) {
      assertStatus(Status.filePlaintextKey, probe(k.service, writeKeyFile(k.directory, `plaintext-${form}.bin`, contents)), form);
    }
  });

  it("refuses a change to the payload's structure, or to its tag", async (t) => {
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    for (const position of [0, k.wrapped.length >> 1]) {
      const tampered = Uint8Array.from(k.wrapped);
      tampered[position]! ^= 0x01;
      const status = probe(k.service, writeKeyFile(k.directory, `structure-${position}.bin`, tampered));
      assert.ok(status === Status.fileMalformed || status === Status.payloadAuthFailed, `byte ${position}: status ${status}`);
    }
    // The Linux payload ends with the ciphertext's 16-byte AES-GCM tag, then the KEK's 32-byte
    // fingerprint, which unwrap checks before decrypting (hkdfguard-native-linux src/payload.rs).
    const tag = Uint8Array.from(k.wrapped);
    tag[tag.length - LINUX_FINGERPRINT_LENGTH - 1]! ^= 0x01;
    assertStatus(Status.payloadAuthFailed, probe(k.service, writeKeyFile(k.directory, 'tag.bin', tag)), 'tag');
    const fingerprint = Uint8Array.from(k.wrapped);
    fingerprint[fingerprint.length - 1]! ^= 0x01;
    assertStatus(Status.kekFingerprintMismatch, probe(k.service, writeKeyFile(k.directory, 'fingerprint.bin', fingerprint)), 'fingerprint');
  });

  it('refuses a missing file or folder as not found, and a folder as not a key file', async (t) => {
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    for (const path of [join(k.directory, 'missing.bin'), join(k.directory, 'missing', 'key.bin')]) {
      assertStatus(Status.fileNotFound, probe(k.service, path), path);
    }
    assertStatus(Status.fileIo, probe(k.service, k.directory));
  });

  it('follows a link only where it leads is trusted, and beneath a root, too', async (t) => {
    // The library judges where a link leads, not the link: within private folders beneath a root it
    // is followed; into /tmp (sticky, world-writable, and outside every root) it is refused.
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    const key = writeKeyFile(k.directory, 'key.bin', k.wrapped);
    const fileLink = join(k.directory, 'file-link.bin');
    symlinkSync(key, fileLink);
    const folderLink = join(k.directory, 'folder-link');
    symlinkSync(k.directory, folderLink);

    assertStatus(Status.ok, probe(k.service, fileLink));
    assertStatus(Status.ok, probe(k.service, join(folderLink, 'key.bin')));

    const shared = mkdtempSync('/tmp/hkdfguard-shared-');
    try {
      assert.ok(untrustedDirectoryChain(shared) !== undefined, `${shared} is trusted`);
      const exposed = writeKeyFile(shared, 'key.bin', k.wrapped);
      const intoShared = join(k.directory, 'into-tmp.bin');
      symlinkSync(exposed, intoShared);
      const sharedFolderLink = join(k.directory, 'tmp-folder');
      symlinkSync(shared, sharedFolderLink);

      for (const path of [exposed, intoShared, join(sharedFolderLink, 'key.bin')]) {
        const status = probe(k.service, path);
        assert.ok(status === Status.fileUntrusted || status === Status.fileOutsideRoots, `${path}: status ${status}`);
      }
    } finally {
      rmSync(shared, { recursive: true, force: true });
    }
  });

  it('refuses a key file another account could rewrite, while owner-only and group or other read are not', async (t) => {
    // A group- or other-writable key file could be replaced by another account, so the library
    // refuses it (-39) whatever the folders above it. Group read is fine: hkdfguard wrap --group
    // hands a key file to a service's group as 0640. Each mode is a new file: an open session
    // would answer from memory.
    const k = await keyFiles(t, 'hkdfguard-mode-');
    if (k === undefined) return;
    for (const mode of [0o664, 0o646]) {
      const path = writeKeyFile(k.directory, `key-${mode.toString(8)}.bin`, k.wrapped);
      chmodSync(path, mode);
      assertStatus(Status.fileUntrusted, probe(k.service, path), mode.toString(8));
    }
    for (const mode of [0o600, 0o640, 0o644]) {
      const path = writeKeyFile(k.directory, `key-${mode.toString(8)}.bin`, k.wrapped);
      chmodSync(path, mode);
      assertStatus(Status.ok, probe(k.service, path), mode.toString(8));
    }
  });

  it('opens a key file the test support wrote with a fresh payload', async (t) => {
    const k = await keyFiles(t, 'hkdfguard-new-');
    if (k === undefined) return;
    assertStatus(Status.ok, probe(k.service, await newKeyFile(k.directory, k.service)));
  });
});

describe('the private key-file folder the Linux tests use (test support)', { skip: process.platform !== 'linux' && 'Linux only' }, () => {
  // keyFileDirectory: the Linux native library refuses a key file whose directory chain has a group-
  // or other-writable directory, sticky or not, so the tests that write key files use this instead
  // of the temp directory.

  /** The trusted root the folders are made in; skips the test, saying why, without one. */
  function root(t: TestContext): string | undefined {
    const { root: directory, skipReason } = linuxKeyFileRoot();
    if (directory === undefined) t.skip(skipReason);
    return directory;
  }

  it('makes a private folder outside the temp directories, trusted all the way up, and removes it after the test', async (t) => {
    if (root(t) === undefined) return;
    let made: string | undefined;
    await t.test('a test using it', (inner) => {
      made = keyFileDirectory(inner, 'hkdfguard-helper-');
      assert.ok(made !== undefined, 'the test was skipped');
      const status = statSync(made);
      assert.deepEqual([status.isDirectory(), status.uid, status.mode & 0o7777], [true, process.getuid!(), 0o700]);
      assert.equal(untrustedDirectoryChain(made), undefined);
      for (const sticky of ['/tmp/', '/var/tmp/', '/dev/shm/']) assert.ok(!made.startsWith(sticky), made);
      writeFileSync(join(made, 'key.bin'), new Uint8Array(4), { mode: 0o600 });
    });
    assert.ok(made !== undefined && !existsSync(made), `${made} is still there after its test`);
  });

  it('finds the sticky, world-writable temp directories untrusted', () => {
    for (const directory of ['/tmp', '/var/tmp', '/dev/shm']) {
      if (!existsSync(directory)) continue;
      assert.match(untrustedDirectoryChain(directory) ?? 'trusted', /writable by its group or others \(mode 1777\)/, directory);
    }
  });

  it('finds a group-writable or sticky directory untrusted, and every directory under one', (t) => {
    const directory = keyFileDirectory(t, 'hkdfguard-helper-');
    if (directory === undefined) return;
    const shared = join(directory, 'shared');
    const inside = join(shared, 'private');
    mkdirSync(inside, { recursive: true, mode: 0o700 });
    chmodSync(inside, 0o700);
    for (const mode of [0o770, 0o707, 0o1777, 0o1770]) {
      chmodSync(shared, mode);
      assert.match(untrustedDirectoryChain(shared) ?? 'trusted', /writable by its group or others/, mode.toString(8));
      const why = untrustedDirectoryChain(inside) ?? 'trusted';
      assert.ok(why.startsWith(`${shared} is writable by its group or others`), `${mode.toString(8)}: ${why}`);
    }
    chmodSync(shared, 0o755);
    assert.equal(untrustedDirectoryChain(inside), undefined);
  });
});

function runCli(...args: string[]): { status: number | null; output: string } {
  const result = spawnSync(CLI, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: CLI_TIMEOUT_MS });
  if (result.error !== undefined) throw result.error;
  return { status: result.status, output: `${result.stdout}${result.stderr}` };
}

describe('linuxVerifyVersion', { skip: process.platform !== 'linux' && 'Linux only' }, () => {
  it('decides by the version the file states, before any package record is asked for', (t) => {
    // Nothing owns these files, so asking the package manager would refuse them all alike.
    const folder = mkdtempSync(join(tmpdir(), 'hkdfguard-version-'));
    t.after(() => rmSync(folder, { recursive: true, force: true }));
    const verify = (...notes: Uint8Array[]): string => {
      const path = join(folder, 'libhkdfguard.so.1');
      writeFileSync(path, noteElf(4, ...notes));
      return linuxVerifyVersion(path, path);
    };
    const refused = (reason: string) => (e: unknown) => e instanceof UntrustedError && e.message.includes(reason);
    assert.equal(verify(versionNote('0.9.5')), '0.9.5');
    assert.throws(() => verify(versionNote('0.9.3')), refused('older than the minimum'));
    assert.throws(() => verify(versionNote('0.9.5'), versionNote('0.9.5')), refused('Could not read the version'));
  });
});

describe('linuxQueryPackages', () => {
  it("runs the package manager from / with a HOME that names nothing, so no file of this account's applies",
    { skip: !(process.platform === 'linux' && process.getuid?.() === 0) && 'Linux, as root (it puts a program in a root-owned folder)' }, (t) => {
      // A stand-in for rpm: reports the HOME and working directory it was given, where rpm would read
      // ~/.rpmmacros and ~/.rpmrc (security review L32).
      const folder = mkdtempSync('/opt/hkdfguard-query-');
      t.after(() => rmSync(folder, { recursive: true, force: true }));
      chmodSync(folder, 0o755);
      const program = join(folder, 'rpm');
      writeFileSync(program, '#!/bin/sh\necho "HOME=$HOME cwd=$(pwd)"\n', { mode: 0o755 });
      const cwd = process.cwd();
      process.chdir(folder);
      try {
        assert.equal(linuxQueryPackages(program, []), 'HOME=/nonexistent cwd=/\n');
      } finally {
        process.chdir(cwd);
      }
    });
});

