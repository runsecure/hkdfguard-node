import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { describe, it, type TestContext } from 'node:test';
import { isValidServiceName, isZero, MAX_SERVICE_NAME_LENGTH } from '@runsecure/hkdfguard-abstractions';
import { MAX_WRAPPED_KEY_BYTES } from './library.js';
import { keyFileDirectory, linuxKeyFileRoot, untrustedDirectoryChain } from '@runsecure/hkdfguard-test-support';
import { unixProbe } from './darwin.js';
import { elfReadInterpreterFile, elfReadNeededFile } from './elf.js';
import { INVALID_KEY_FILE, KeyFileRefusedError, NotInstalledError, StatusError, UntrustedError } from './errors.js';
import { hostLibrary } from './host.js';
import type { KmsLibrary } from './library.js';
import { linuxListDependencies, linuxReadLink, linuxStatus, linuxTrustedFile, linuxVerifyBeforeLoading } from './linux.js';
import {
  ENV_AUDIT, ENV_LIBRARY_PATH, ENV_PRELOAD, linuxParseListing, linuxReadEnvironment, linuxResolveTrusted, linuxVerifyDependencies,
  linuxVerifyEnvironment, linuxVerifyListing, linuxVerifyLoadedImage,
} from './linuxpolicy.js';
import { PROBE_EXPORT } from './macpolicy.js';
import { nativeAddon } from './native.js';
import { Status } from './status.js';
import { ENOENT, FileType } from './unixpath.js';
import { DEK_LENGTH, NativeKeyWrapperV1 } from './wrapper.js';
import { installedLinuxLibraryPath, provisionedWrapper, randomDek } from './installed.test-support.js';
import { TEST_OTHER_SERVICE_VARIABLE, UNPROVISIONED_SERVICE_NAME } from './testservices.test-support.js';

/*
 * Linux only: the Linux loader against this machine's real filesystem and dynamic linker, and the
 * Linux native library's contract against the real KEK provider - on a TPM host, provisioned by
 * scripts/provision-linux-test-key.sh:
 *
 *   sudo scripts/provision-linux-test-key.sh
 *   HKDFGUARD_TEST_SERVICE=com.hkdfguard.integration.test.221 \
 *   npm test --workspace packages/keywrapping-native-v1
 *
 * native.test.ts covers what every platform shares; these pin down the exact Linux status codes,
 * the native library's own input checks (which the wrapper's validation normally keeps it from
 * seeing), what a failed unwrap leaves in the caller's buffer, and the deployment path through
 * hkdfguard. The ports of the .NET LinuxNativeLibraryLoaderSystemTests and
 * LinuxNativeIntegrationTests, and the Go TestLinuxSystem_* and TestLinuxNative_* tests.
 *
 * The add-on hands the library its own zeroed output buffer and copies a result back only on
 * success, so the library's own zeroing of a failed unwrap can't be seen from here; what the
 * caller's buffer holds afterwards is checked through NativeKeyWrapperV1.unwrap, which zeroes it.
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
  library: KmsLibrary;
  service: string;
  wrapper: NativeKeyWrapperV1;
}

/**
 * The installed library and the provisioned test service (HKDFGUARD_TEST_SERVICE); skips the test,
 * saying why, without the package, the service, or what `needs` asks for.
 */
async function provisioned(t: TestContext, needs: Needs = {}): Promise<Provisioned | undefined> {
  if (installedPath(t) === undefined) return undefined;
  const wrapper = await provisionedWrapper(t);
  if (wrapper === undefined) return undefined;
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
  return { library: hostLibrary(), service: wrapper.serviceName, wrapper };
}

function policyRequiresPinnedNames(): boolean {
  try {
    return readFileSync(POLICY_PATH, 'utf8').split('\n').some((line) => line.replaceAll(' ', '').trim() === 'require_pinned_names=true');
  } catch {
    return false;
  }
}

/** `actual` is `expected`, and the binding describes it. */
function assertStatus(library: KmsLibrary, expected: number, actual: number, message?: string): void {
  assert.equal(actual, expected, `${message === undefined ? '' : `${message}: `}status ${actual} (${library.describeStatus(actual)}), want ${expected} (${library.describeStatus(expected)})`);
  assert.notEqual(library.describeStatus(actual), undefined, `status ${actual} has no description`);
}

async function wrap(p: Provisioned, dek: Uint8Array): Promise<Uint8Array> {
  const buffer = new Uint8Array(MAX_WRAPPED_KEY_BYTES);
  const [status, written] = await p.library.wrapDek(p.service, dek, buffer);
  assertStatus(p.library, Status.ok, status, 'wrap');
  return buffer.slice(0, written);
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

    // Through the binding: a wrap for a service nobody provisioned. Whatever this host's providers
    // say, the answer is a status code the binding can describe.
    const [status] = await library.wrapDek('hkdfguard.loadertest.unprovisioned', new Uint8Array(DEK_LENGTH), new Uint8Array(MAX_WRAPPED_KEY_BYTES));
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
  it('round-trips a wrapped DEK that fits the key-file limit', async (t) => {
    const p = await provisioned(t);
    if (p === undefined) return;
    const dek = randomDek();
    const wrapped = await wrap(p, dek);
    const recovered = new Uint8Array(DEK_LENGTH);
    const [status, written] = await p.library.unwrapDek(p.service, wrapped, recovered);
    assertStatus(p.library, Status.ok, status);
    assert.equal(written, DEK_LENGTH);
    assert.deepEqual(recovered, dek);
    assert.ok(wrapped.length > DEK_LENGTH && wrapped.length <= MAX_WRAPPED_KEY_BYTES, `payload is ${wrapped.length} bytes`);
  });

  it('gives different payloads for the same DEK wrapped twice', async (t) => {
    // A fresh salt per payload: equal DEKs must not be recognizable from their wrapped form.
    const p = await provisioned(t);
    if (p === undefined) return;
    const dek = randomDek();
    assert.notDeepEqual(await wrap(p, dek), await wrap(p, dek));
  });

  it('generates distinct DEKs', async (t) => {
    const p = await provisioned(t);
    if (p === undefined) return;
    const seen = new Set<string>();
    for (let i = 0; i < 4; i++) {
      const wrapped = new Uint8Array(MAX_WRAPPED_KEY_BYTES);
      const [status, written] = await p.library.generateAndWrapDek(p.service, wrapped);
      assertStatus(p.library, Status.ok, status);
      const dek = new Uint8Array(DEK_LENGTH);
      const [unwrapStatus] = await p.library.unwrapDek(p.service, wrapped.subarray(0, written), dek);
      assertStatus(p.library, Status.ok, unwrapStatus);
      seen.add(Buffer.from(dek).toString('hex'));
    }
    assert.equal(seen.size, 4);
  });

  it('refuses an unwrap under another provisioned service as a fingerprint mismatch, zeroing the whole buffer', async (t) => {
    const p = await provisioned(t, { otherService: true });
    if (p === undefined) return;
    const other = process.env[TEST_OTHER_SERVICE_VARIABLE]!;
    const wrapped = await wrap(p, randomDek());

    const [status] = await p.library.unwrapDek(other, wrapped, filled(0xaa, 64));
    assertStatus(p.library, Status.kekFingerprintMismatch, status);

    const destination = filled(0xaa, 64);
    const otherWrapper = NativeKeyWrapperV1.create(other);
    await assert.rejects(otherWrapper.unwrap(wrapped, destination), (e: unknown) => e instanceof StatusError && e.status === Status.kekFingerprintMismatch);
    assert.ok(isZero(destination), 'the destination was not zeroed');
  });

  it('has no KEK for a service the allowlist does not name', async (t) => {
    const p = await provisioned(t, { pinnedNamesAllowlist: true });
    if (p === undefined) return;
    const [wrapStatus] = await p.library.wrapDek(UNPROVISIONED_SERVICE_NAME, new Uint8Array(DEK_LENGTH), new Uint8Array(MAX_WRAPPED_KEY_BYTES));
    assertStatus(p.library, Status.kekNotFound, wrapStatus);
    const [generateStatus] = await p.library.generateAndWrapDek(UNPROVISIONED_SERVICE_NAME, new Uint8Array(MAX_WRAPPED_KEY_BYTES));
    assertStatus(p.library, Status.kekNotFound, generateStatus);
    assert.ok(p.library.describeStatus(Status.kekNotFound)!.includes('provision'));
  });

  it('refuses a change to any byte of the payload, revealing nothing', async (t) => {
    // Every byte is either ciphertext or bound into the AEAD's associated data and the HKDF info,
    // so no single-byte change may unwrap - to the original DEK or to any other. Each refusal can
    // cost a TPM ECDH, so this changes the first and last eight bytes and every fifth byte
    // between: a spread that lands in every field of the payload.
    const p = await provisioned(t);
    if (p === undefined) return;
    const wrapped = await wrap(p, randomDek());
    // A changed header byte makes the payload malformed or of an unknown version; a changed
    // fingerprint routes it to no KEK; anything else fails authentication.
    const refusals: number[] = [Status.payloadAuthFailed, Status.payloadMalformed, Status.payloadUnsupported, Status.kekFingerprintMismatch];
    for (let i = 0; i < wrapped.length; i++) {
      if (!(i < 8 || i >= wrapped.length - 8 || i % 5 === 0)) continue;
      const tampered = Uint8Array.from(wrapped);
      tampered[i]! ^= 0x01;
      const destination = filled(0xaa, DEK_LENGTH);
      await assert.rejects(p.wrapper.unwrap(tampered, destination), (e: unknown) =>
        e instanceof StatusError && refusals.includes(e.status) && p.library.describeStatus(e.status) !== undefined, `byte ${i} of ${wrapped.length}`);
      assert.ok(isZero(destination), `the destination after changing byte ${i}`);
    }
  });

  it('refuses a truncated or extended payload', async (t) => {
    const p = await provisioned(t);
    if (p === undefined) return;
    const wrapped = await wrap(p, randomDek());
    const extended = new Uint8Array(wrapped.length + 1);
    extended.set(wrapped);
    for (const [what, payload] of [['truncated', wrapped.subarray(0, wrapped.length - 1)], ['extended', extended], ['8 bytes', wrapped.subarray(0, 8)]] as const) {
      const [status] = await p.library.unwrapDek(p.service, payload, new Uint8Array(DEK_LENGTH));
      assertStatus(p.library, Status.payloadMalformed, status, what);
    }
  });

  it('refuses an empty payload', async (t) => {
    const p = await provisioned(t);
    if (p === undefined) return;
    const [status] = await p.library.unwrapDek(p.service, new Uint8Array(0), new Uint8Array(DEK_LENGTH));
    assert.ok(status === Status.invalidArgument || status === Status.payloadMalformed, `status ${status}`);
  });

  it('refuses a DEK of the wrong length as an invalid argument', async (t) => {
    const p = await provisioned(t);
    if (p === undefined) return;
    for (const length of [0, 16, DEK_LENGTH - 1, DEK_LENGTH + 1, 64]) {
      const [status] = await p.library.wrapDek(p.service, new Uint8Array(length), new Uint8Array(MAX_WRAPPED_KEY_BYTES));
      assertStatus(p.library, Status.invalidArgument, status, `${length} bytes`);
    }
  });

  it('checks service names itself', async (t) => {
    // The wrapper's validation normally stops these before the boundary; the library must refuse
    // them on its own too, for every operation.
    const p = await provisioned(t);
    if (p === undefined) return;
    for (const service of ['', '.leading.dot', 'double..dot', 'has space', 'slash/inside', 'dash-inside', `caf${String.fromCharCode(0xe9)}`, 'a'.repeat(129)]) {
      assert.ok(!isValidServiceName(service), `'${service}' is a valid service name`);
      const [wrapStatus] = await p.library.wrapDek(service, new Uint8Array(DEK_LENGTH), new Uint8Array(MAX_WRAPPED_KEY_BYTES));
      assertStatus(p.library, Status.invalidServiceName, wrapStatus, `wrap under '${service}'`);
      const [generateStatus] = await p.library.generateAndWrapDek(service, new Uint8Array(MAX_WRAPPED_KEY_BYTES));
      assertStatus(p.library, Status.invalidServiceName, generateStatus, `generate under '${service}'`);
      const [unwrapStatus] = await p.library.unwrapDek(service, new Uint8Array(100), new Uint8Array(DEK_LENGTH));
      assertStatus(p.library, Status.invalidServiceName, unwrapStatus, `unwrap under '${service}'`);
    }
  });

  it('accepts a service name of the maximum length', async (t) => {
    // 128 characters is valid; with the allowlist it simply has no KEK, without one it may.
    const p = await provisioned(t);
    if (p === undefined) return;
    const [status] = await p.library.wrapDek('a'.repeat(MAX_SERVICE_NAME_LENGTH), new Uint8Array(DEK_LENGTH), new Uint8Array(MAX_WRAPPED_KEY_BYTES));
    assert.notEqual(status, Status.invalidServiceName);
  });

  it('reports a too-small buffer with a capacity that suffices', async (t) => {
    // The reported capacity is an upper bound for any payload, not the exact size of this one; it
    // must fit a key file and be enough.
    const p = await provisioned(t);
    if (p === undefined) return;
    const dek = randomDek();

    const [tooSmall, required] = await p.library.wrapDek(p.service, dek, new Uint8Array(1));
    assertStatus(p.library, Status.bufferTooSmall, tooSmall);
    assert.ok(required > DEK_LENGTH && required <= MAX_WRAPPED_KEY_BYTES, `required capacity ${required}`);

    const buffer = new Uint8Array(required);
    const [status, written] = await p.library.wrapDek(p.service, dek, buffer);
    assertStatus(p.library, Status.ok, status);
    assert.ok(written > DEK_LENGTH && written <= required, `wrote ${written} bytes into ${required}`);
    const exact = buffer.subarray(0, written);

    const [generateTooSmall, generateRequired] = await p.library.generateAndWrapDek(p.service, new Uint8Array(1));
    assertStatus(p.library, Status.bufferTooSmall, generateTooSmall);
    assert.equal(generateRequired, required);

    const [unwrapTooSmall, unwrapRequired] = await p.library.unwrapDek(p.service, exact, filled(0xaa, DEK_LENGTH - 1));
    assertStatus(p.library, Status.bufferTooSmall, unwrapTooSmall);
    assert.equal(unwrapRequired, DEK_LENGTH);
    const short = filled(0xaa, DEK_LENGTH - 1);
    await assert.rejects(p.wrapper.unwrap(exact, short), (e: unknown) => e instanceof StatusError && e.status === Status.bufferTooSmall);
    assert.ok(isZero(short), 'the short destination was not zeroed');
  });

  it('gives concurrent callers each their own DEK back', async (t) => {
    // Every call runs on libuv's thread pool, so these overlap in the native library.
    const p = await provisioned(t);
    if (p === undefined) return;
    const results = await Promise.all(Array.from({ length: 8 }, async () => {
      const dek = randomDek();
      const wrapped = new Uint8Array(MAX_WRAPPED_KEY_BYTES);
      const [wrapStatus, written] = await p.library.wrapDek(p.service, dek, wrapped);
      const recovered = new Uint8Array(DEK_LENGTH);
      const [unwrapStatus] = wrapStatus === Status.ok ? await p.library.unwrapDek(p.service, wrapped.subarray(0, written), recovered) : [wrapStatus];
      return { wrapStatus, unwrapStatus, same: Buffer.compare(dek, recovered) === 0 };
    }));
    for (const result of results) assert.deepEqual(result, { wrapStatus: Status.ok, unwrapStatus: Status.ok, same: true });
  });

  it('reveals the DEK of a key file wrapped by the provisioning tool through the wrapper', async (t) => {
    // The deployment path: hkdfguard wraps a delivered DEK on the host, in its own process, and the
    // application unwraps the key file through this binding.
    const p = await provisioned(t, { cli: true });
    if (p === undefined) return;
    // Not under /tmp: the library refuses a key file in any group- or other-writable directory chain.
    const directory = keyFileDirectory(t, 'hkdfguard-cli-');
    if (directory === undefined) return;
    const dek = randomDek();
    const dekFile = join(directory, 'dek');
    const keyFile = join(directory, 'key.bin');
    writeFileSync(dekFile, Buffer.from(dek).toString('base64'), { mode: 0o600, flag: 'wx' });

    const { status, output } = runCli('wrap', '--key-file-path', keyFile, '--service-name', p.service, '--dek-file', dekFile);
    assert.equal(status, 0, `hkdfguard wrap exited ${status}: ${output}`);
    assert.equal(statSync(keyFile).mode & 0o777, 0o600);

    // Read back as an application does - through the library's hkdfguard_open_file - and unwrapped.
    const wrapped = await p.wrapper.readKeyFile(keyFile);
    assert.deepEqual(wrapped, new Uint8Array(readFileSync(keyFile)));
    const recovered = new Uint8Array(DEK_LENGTH);
    assert.equal(await p.wrapper.unwrap(wrapped, recovered), DEK_LENGTH);
    assert.deepEqual(recovered, dek);
  });

  it('reports the test service as provisioned through the provisioning tool', async (t) => {
    const p = await provisioned(t, { cli: true });
    if (p === undefined) return;
    const { status, output } = runCli('provision', '--service-name', p.service);
    assert.equal(status, 0, `hkdfguard provision exited ${status}: ${output}`);
  });
});

describe('key files read through the Linux native library', { skip: process.platform !== 'linux' && 'Linux only' }, () => {
  // hkdfguard_open_file, through NativeKeyWrapperV1.readKeyFile, against a real wrapped payload. The
  // library refuses a key file below any group- or other-writable directory, so every key file here
  // is in keyFileDirectory's private folder unless the test is about where it may not be.

  interface KeyFiles extends Provisioned {
    /** A fresh private folder, removed after the test. */
    directory: string;
    /** A real payload wrapped under the test service. */
    wrapped: Uint8Array;
  }

  /** The provisioned service, a private key-file folder and one wrapped payload; skips the test, saying why, without any of them. */
  async function keyFiles(t: TestContext, prefix: string): Promise<KeyFiles | undefined> {
    const p = await provisioned(t);
    if (p === undefined) return undefined;
    const directory = keyFileDirectory(t, prefix);
    if (directory === undefined) return undefined;
    return { ...p, directory, wrapped: await wrap(p, randomDek()) };
  }

  /**
   * Writes a key file as hkdfguard wrap does: 0600 whatever the umask, replacing any existing file's
   * contents and mode (writeFileSync's mode applies only when it creates the file). An Ubuntu desktop
   * session's umask of 002 would otherwise leave it group-writable, which the library refuses.
   */
  function writeKeyFile(directory: string, name: string, contents: Uint8Array): string {
    const path = join(directory, name);
    writeFileSync(path, contents, { mode: 0o600 });
    chmodSync(path, 0o600);
    return path;
  }

  const refused = (status: number, code: string, path: string) => (e: unknown) =>
    e instanceof KeyFileRefusedError && e.status === status && e.code === code && e.path === path
    && e.message.startsWith(`Key file '${path}' was refused by the native library with status ${status} (`);

  it('reads a key file back exactly as written', async (t) => {
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    assert.deepEqual(await k.wrapper.readKeyFile(writeKeyFile(k.directory, 'key.bin', k.wrapped)), k.wrapped);
  });

  it('refuses a key file of the wrong size as too short or too long', async (t) => {
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    const length = k.wrapped.length;
    for (const [size, status] of [[0, Status.fileTooShort], [100, Status.fileTooShort], [length - 1, Status.fileTooShort],
      [length + 1, Status.fileTooLong], [4096, Status.fileTooLong]] as const) {
      const contents = new Uint8Array(size);
      contents.set(k.wrapped.subarray(0, Math.min(size, length)));
      const path = writeKeyFile(k.directory, `size-${size}.bin`, contents);
      await assert.rejects(k.wrapper.readKeyFile(path), refused(status, INVALID_KEY_FILE, path), `${size} bytes`);
    }
  });

  it('refuses a file holding what looks like an unwrapped DEK as a key exposure', async (t) => {
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    const dek = Buffer.from(randomDek());
    const forms: Record<string, Uint8Array> = {
      raw: dek,
      hex: Buffer.from(dek.toString('hex').toUpperCase(), 'ascii'),
      'lower-hex': Buffer.from(dek.toString('hex'), 'ascii'),
      base64: Buffer.from(dek.toString('base64'), 'ascii'),
      'base64-with-newline': Buffer.from(`${dek.toString('base64')}\n`, 'ascii'),
    };
    for (const [form, contents] of Object.entries(forms)) {
      const path = writeKeyFile(k.directory, `plaintext-${form}.bin`, contents);
      await assert.rejects(k.wrapper.readKeyFile(path), refused(Status.filePlaintextKey, INVALID_KEY_FILE, path), form);
    }
  });

  it("refuses a change to the payload's structure when read, but a changed tag only at unwrap", async (t) => {
    // The version byte and a byte mid-payload are checked when the file is read; the AEAD tag can
    // only be checked with the KEK, so a changed tag reads fine and fails unwrap.
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    for (const position of [0, k.wrapped.length >> 1]) {
      const tampered = Uint8Array.from(k.wrapped);
      tampered[position]! ^= 0x01;
      const path = writeKeyFile(k.directory, `structure-${position}.bin`, tampered);
      await assert.rejects(k.wrapper.readKeyFile(path), refused(Status.fileMalformed, INVALID_KEY_FILE, path), `byte ${position}`);
    }

    const tag = Uint8Array.from(k.wrapped);
    tag[tag.length - 1]! ^= 0x01;
    const read = await k.wrapper.readKeyFile(writeKeyFile(k.directory, 'tag.bin', tag));
    assert.deepEqual(read, tag);
    const destination = filled(0xaa, DEK_LENGTH);
    await assert.rejects(k.wrapper.unwrap(read, destination), StatusError);
    assert.ok(isZero(destination), 'the destination was not zeroed');
  });

  it('refuses a missing file or folder as not found, and a folder as not a key file', async (t) => {
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    for (const path of [join(k.directory, 'missing.bin'), join(k.directory, 'missing', 'key.bin')]) {
      await assert.rejects(k.wrapper.readKeyFile(path), refused(Status.fileNotFound, 'ENOENT', path), path);
    }
    await assert.rejects(k.wrapper.readKeyFile(k.directory), refused(Status.fileIo, 'EIO', k.directory));
  });

  it('follows a link only where it leads is trusted too', async (t) => {
    // The library judges where a link leads, not the link: within private folders it is followed;
    // into /tmp (sticky, world-writable) it is refused, as is /tmp itself.
    const k = await keyFiles(t, 'hkdfguard-open-');
    if (k === undefined) return;
    const key = writeKeyFile(k.directory, 'key.bin', k.wrapped);
    const fileLink = join(k.directory, 'file-link.bin');
    symlinkSync(key, fileLink);
    const folderLink = join(k.directory, 'folder-link');
    symlinkSync(k.directory, folderLink);

    assert.deepEqual(await k.wrapper.readKeyFile(fileLink), k.wrapped);
    assert.deepEqual(await k.wrapper.readKeyFile(join(folderLink, 'key.bin')), k.wrapped);

    const shared = mkdtempSync('/tmp/hkdfguard-shared-');
    try {
      assert.ok(untrustedDirectoryChain(shared) !== undefined, `${shared} is trusted`);
      const exposed = writeKeyFile(shared, 'key.bin', k.wrapped);
      const intoShared = join(k.directory, 'into-tmp.bin');
      symlinkSync(exposed, intoShared);
      const sharedFolderLink = join(k.directory, 'tmp-folder');
      symlinkSync(shared, sharedFolderLink);

      for (const path of [exposed, intoShared, join(sharedFolderLink, 'key.bin')]) {
        await assert.rejects(k.wrapper.readKeyFile(path), refused(Status.fileUntrusted, 'EACCES', path), path);
      }
    } finally {
      rmSync(shared, { recursive: true, force: true });
    }
  });

  it('refuses a key file another account could rewrite, while owner-only and group or other read are not', async (t) => {
    // A group- or other-writable key file could be replaced by another account, so the library
    // refuses it (-39) whatever the folders above it. Group read is fine: hkdfguard wrap --group
    // hands a key file to a service's group as 0640.
    const k = await keyFiles(t, 'hkdfguard-mode-');
    if (k === undefined) return;
    const path = writeKeyFile(k.directory, 'key.bin', k.wrapped);

    for (const mode of [0o664, 0o646]) {
      chmodSync(path, mode);
      await assert.rejects(k.wrapper.readKeyFile(path), refused(Status.fileUntrusted, 'EACCES', path), mode.toString(8));
    }
    for (const mode of [0o600, 0o640, 0o644]) {
      chmodSync(path, mode);
      assert.deepEqual(await k.wrapper.readKeyFile(path), k.wrapped, mode.toString(8));
    }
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

