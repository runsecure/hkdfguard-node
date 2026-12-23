import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, type TestContext } from 'node:test';
import { AeadAlgorithm, aeadValueLength, isZero } from '@runsecure/hkdfguard-abstractions';
import {
  directoryOutsideKeyRoots, KEY_FILE_ROOTS_VARIABLE, MAC_ACE_GENERIC_ALL, MAC_ACE_GENERIC_READ, MAC_ACE_GENERIC_WRITE, NATIVE_ACCESS_TIMEOUT_MS,
  pre094Payload, rawMacAclSetter, writeNativeKeyFile,
} from '@runsecure/hkdfguard-test-support';
import { lstatStatus, unixProbe } from './darwin.js';
import { UntrustedError } from './errors.js';
import { HkdfGuardNative } from './hkdfguardnative.js';
import { hostLibrary } from './host.js';
import { BoundNativeLibrary, NativeCapabilities, WRAPPED_MAX_LENGTH } from './library.js';
import {
  MAC_CODE_REQUIREMENT, MAC_FILE_NAME, MAC_MINIMUM_LIBRARY_VERSION, MAC_SYSTEM_DIRECTORY, MAC_TEAM_ID, macChoosePath, macFormatVersion, macRevocationRefuses,
  macVerifyLocation, macVerifyNotRevoked, macVerifySignature,
} from './macpolicy.js';
import { nativeAddon } from './native.js';
import { linuxStatusDescriptions, macStatusDescriptions, Status, windowsStatusDescriptions } from './status.js';
import { ENOENT, FileType, statusFromMode } from './unixpath.js';
import {
  accessibleOtherServiceName, defaultServiceProvisioned, installedLibrary, macProvisioningTool, newKeyFile, newPayload, provisionedKeyFiles,
  provisionedService,
} from './installed.test-support.js';
import { DEFAULT_TEST_SERVICE, UNPROVISIONED_SERVICE_NAME } from './testservices.test-support.js';

/*
 * The binding against this platform's installed native library: encrypt and decrypt through key
 * files and wrapped keys, the session-opening call, and the library's refusals. No native library
 * creates a KEK when it encrypts, so these run against a provisioned service: HKDFGUARD_TEST_SERVICE
 * when set, otherwise DEFAULT_TEST_SERVICE, which every platform's script under scripts/ provisions
 * - found by the tests themselves on Windows and macOS, and named by the variables the Linux script
 * prints. Key files are written beneath the library's key file roots (nativeKeyFileDirectory, in
 * the test-support package). Without the library installed every test here is skipped; without a
 * service or a key file folder the round trips are - reported as skipped, never as passed. A library
 * that is installed but fails verification fails the run. The tests never create or delete a KEK.
 * The gating is in installed.test-support.ts; the Linux-only and Windows-only system and contract
 * tests are in linux.test.ts and windows.test.ts.
 */

/** The AAD the session-opening probe uses (spec §6.2): it matches no purpose a protector or cache produces. */
const OPEN_AAD = new TextEncoder().encode('HkdfGuard.Native:open');
const ALGORITHMS = [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305] as const;
const text = (s: string) => new TextEncoder().encode(s);

/** `actual` is `expected`, and the library describes it. */
function assertStatus(expected: number, actual: number, message?: string): void {
  assert.equal(actual, expected, `${message === undefined ? '' : `${message}: `}status ${actual} (${HkdfGuardNative.describe(actual)}), want ${expected} (${HkdfGuardNative.describe(expected)})`);
}

/** Encrypts `plaintext` (a copy) under the key file, asserting OK: the value, exactly. */
function encryptFile(service: string, path: string, algorithm: number, plaintext: Uint8Array, aad?: Uint8Array): Uint8Array {
  const value = new Uint8Array(aeadValueLength(plaintext.length) + 1);
  const [status, written] = HkdfGuardNative.encrypt(service, path, algorithm, aad, Uint8Array.from(plaintext), value);
  assertStatus(Status.ok, status, 'encrypt');
  assert.equal(written, aeadValueLength(plaintext.length));
  assert.equal(value[written], 0, 'the NUL after the value');
  return value.slice(0, written);
}

/** The status of the session-opening probe for a key file: an empty plaintext under OPEN_AAD. */
function probe(service: string, path: string, algorithm: number = AeadAlgorithm.Aes256Gcm): number {
  return HkdfGuardNative.encrypt(service, path, algorithm, OPEN_AAD, new Uint8Array(0), new Uint8Array(41))[0];
}

describe('the installed native library', () => {
  it('loads once, with every 0.9.4 function group, and answers calls', async (t) => {
    const library = installedLibrary(t);
    if (library === undefined) return;
    assert.equal(hostLibrary(), library);
    const required = NativeCapabilities.aead | NativeCapabilities.hardening | NativeCapabilities.wrapped;
    assert.equal(HkdfGuardNative.capabilities & required, required, `capabilities ${HkdfGuardNative.capabilities}`);
    // Protected secrets are Linux only.
    assert.equal((HkdfGuardNative.capabilities & NativeCapabilities.secrets) !== 0, process.platform === 'linux');
    assert.equal(HkdfGuardNative.libraryPath, library.path);
    if (process.platform === 'darwin') {
      assert.ok(HkdfGuardNative.libraryVersion !== undefined);
      const [major, minor, patch] = HkdfGuardNative.libraryVersion.split('.').map(Number) as [number, number, number];
      assert.ok((major << 16 | minor << 8 | patch) >= MAC_MINIMUM_LIBRARY_VERSION, `${HkdfGuardNative.libraryVersion} < ${macFormatVersion(MAC_MINIMUM_LIBRARY_VERSION)}`);
    }
    // No KEK is provisioned under this name, so the library answers with an error status - which
    // proves it loaded and ran.
    const [status] = await HkdfGuardNative.generateAndWrapDek(UNPROVISIONED_SERVICE_NAME, new Uint8Array(WRAPPED_MAX_LENGTH));
    assert.ok(status < 0, `generate under an unprovisioned service returned ${status}`);
  });

  it("is this platform's binding", (t) => {
    // One binding class serves every platform; what makes it this platform's is the status table it
    // was bound with, which names this platform's provisioning tool, key file roots and remedies.
    const library = installedLibrary(t);
    if (library === undefined) return;
    assert.ok(library instanceof BoundNativeLibrary);
    const table = ({ win32: windowsStatusDescriptions, linux: linuxStatusDescriptions, darwin: macStatusDescriptions } as Record<string, ReadonlyMap<number, string>>)[process.platform]!;
    for (const [status, description] of table) assert.equal(library.describeStatus(status), description, `status ${status}`);
  });

  it('reports the protected-secret calls as not supported off Linux, without calling native code', (t) => {
    if (process.platform === 'linux') { t.skip('Linux has protected secrets'); return; }
    if (installedLibrary(t) === undefined) return;
    const wrapped = new Uint8Array(HkdfGuardNative.SECRET_WRAPPED_MAX_LENGTH).fill(1);
    assert.deepEqual(HkdfGuardNative.openSecretFile('/no/such/file.secret', wrapped), [Status.notSupported, 0]);
    assert.ok(isZero(wrapped));
    assert.deepEqual(HkdfGuardNative.unwrapSecret('svc', 'name', new Uint8Array(10), new Uint8Array(256)), [Status.notSupported, 0]);
  });

  it('round-trips through a key file, under each algorithm, into the value form', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    const path = await newKeyFile(k.directory, k.service);
    for (const algorithm of ALGORITHMS) {
      for (const length of [0, 1, 31, 32, 33, 1000]) {
        const plaintext = randomBytes(length);
        const aad = text(`HkdfGuard.Cache:test-${length}`);
        const value = encryptFile(k.service, path, algorithm, plaintext, aad);
        assert.match(Buffer.from(value).toString('latin1'), /^[A-Za-z0-9+/]+={0,2}$/, 'canonical base64');
        const result = new Uint8Array(length + 2).fill(0xaa);
        const [status, written] = HkdfGuardNative.decrypt(k.service, path, algorithm, aad, value, result);
        assertStatus(Status.ok, status, `decrypt ${algorithm} ${length}`);
        assert.deepEqual(result.subarray(0, written), new Uint8Array(plaintext));
      }
    }
  });

  it('opens a session off the event loop with the empty-plaintext probe', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    const path = await newKeyFile(k.directory, k.service);
    for (const algorithm of ALGORITHMS) {
      const value = new Uint8Array(41);
      assert.deepEqual(await HkdfGuardNative.encryptAsync(k.service, path, algorithm, OPEN_AAD, new Uint8Array(0), value), [Status.ok, 40]);
      const empty = new Uint8Array(0);
      assert.deepEqual(HkdfGuardNative.decrypt(k.service, path, algorithm, OPEN_AAD, value.subarray(0, 40), empty), [Status.ok, 0]);
    }
  });

  it('refuses a value under another AAD, algorithm, or with any change, zeroing the result', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    const path = await newKeyFile(k.directory, k.service);
    const plaintext = randomBytes(48);
    const value = encryptFile(k.service, path, AeadAlgorithm.Aes256Gcm, plaintext, text('aad'));
    const decrypt = (v: Uint8Array, aad: Uint8Array, algorithm: number = AeadAlgorithm.Aes256Gcm) => {
      const result = new Uint8Array(64).fill(0xaa);
      const [status] = HkdfGuardNative.decrypt(k.service, path, algorithm, aad, v, result);
      assert.ok(isZero(result), 'the result was not zeroed');
      return status;
    };
    assertStatus(Status.ciphertextAuthFailed, decrypt(value, text('other')), 'another AAD');
    assertStatus(Status.ciphertextAuthFailed, decrypt(value, text('aad'), AeadAlgorithm.ChaCha20Poly1305), 'the other algorithm');
    // Never the character before '==': its low 4 bits must be zero, so changing them makes the value
    // malformed (-116) rather than altered.
    assert.equal(Buffer.from(value).toString('latin1').slice(-2), '==');
    for (const at of [0, value.length >> 1, value.length - 4]) {
      const changed = Uint8Array.from(value);
      changed[at] = changed[at] === 0x41 ? 0x42 : 0x41;
      assertStatus(Status.ciphertextAuthFailed, decrypt(changed, text('aad')), `character ${at}`);
    }
    assertStatus(Status.ciphertextMalformed, decrypt(value.subarray(0, value.length - 1), text('aad')), 'truncated');
    assertStatus(Status.ciphertextMalformed, decrypt(text(` ${Buffer.from(value).toString('latin1')}`), text('aad')), 'whitespace');
    assertStatus(Status.ciphertextMalformed, decrypt(text('AAAA'), text('aad')), 'shorter than a nonce and tag');
  });

  it('refuses a value too large for its buffer, and asks for room for the NUL', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    const path = await newKeyFile(k.directory, k.service);
    const exact = new Uint8Array(aeadValueLength(10));
    assertStatus(Status.bufferTooSmall, HkdfGuardNative.encrypt(k.service, path, 1, undefined, new Uint8Array(10), exact)[0], 'no room for the NUL');
    const value = encryptFile(k.service, path, 1, new Uint8Array(10));
    assertStatus(Status.bufferTooSmall, HkdfGuardNative.decrypt(k.service, path, 1, undefined, value, new Uint8Array(9))[0], 'plaintext buffer');
  });

  it('refuses a key file under another service', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    const path = await newKeyFile(k.directory, k.service);
    // Another provisioned KEK: a fingerprint mismatch (or, on macOS, an authentication failure); none at all: KEK not found.
    const refusals: number[] = [Status.kekFingerprintMismatch, Status.payloadAuthFailed, Status.kekNotFound];
    const status = probe(await accessibleOtherServiceName(), path);
    assert.ok(refusals.includes(status), `status ${status} (${HkdfGuardNative.describe(status)})`);
  });

  it('round-trips through a wrapped key, under each algorithm, and releases its session', async (t) => {
    const service = await provisionedService(t);
    if (service === undefined) return;
    const payload = await newPayload(service);
    assert.ok(payload.length > 32 && payload.length <= WRAPPED_MAX_LENGTH, `${payload.length} bytes`);
    try {
      for (const algorithm of ALGORITHMS) {
        assert.deepEqual(await HkdfGuardNative.encryptWrappedAsync(service, payload, algorithm, OPEN_AAD, new Uint8Array(0), new Uint8Array(41)), [Status.ok, 40]);
        const plaintext = randomBytes(100);
        const value = new Uint8Array(aeadValueLength(100) + 1);
        const [status, written] = HkdfGuardNative.encryptWrapped(service, payload, algorithm, text('aad'), Uint8Array.from(plaintext), value);
        assertStatus(Status.ok, status, 'encrypt');
        const result = new Uint8Array(102);
        const [decrypted, length] = HkdfGuardNative.decryptWrapped(service, Uint8Array.from(payload), algorithm, text('aad'), value.subarray(0, written), result);
        assertStatus(Status.ok, decrypted, 'decrypt with a copy of the payload');
        assert.deepEqual(result.subarray(0, length), new Uint8Array(plaintext));
      }
    } finally {
      assertStatus(Status.ok, await HkdfGuardNative.releaseWrappedKey(service, payload), 'release');
    }
    assertStatus(Status.ok, await HkdfGuardNative.releaseWrappedKey(service, payload), 'release again: there was no session');
  });

  it('gives each generated key its own DEK', async (t) => {
    const service = await provisionedService(t);
    if (service === undefined) return;
    const [a, b] = [await newPayload(service), await newPayload(service)];
    assert.notDeepEqual(a, b);
    try {
      const value = new Uint8Array(41);
      HkdfGuardNative.encryptWrapped(service, a, 1, undefined, new Uint8Array(0), value);
      assertStatus(Status.ciphertextAuthFailed, HkdfGuardNative.decryptWrapped(service, b, 1, undefined, value.subarray(0, 40), new Uint8Array(0))[0]);
    } finally {
      await HkdfGuardNative.releaseWrappedKey(service, a);
      await HkdfGuardNative.releaseWrappedKey(service, b);
    }
  });

  it('refuses a changed, truncated or extended payload, revealing nothing', async (t) => {
    const service = await provisionedService(t);
    if (service === undefined) return;
    const payload = await newPayload(service);
    const tampered: number[] = [Status.payloadMalformed, Status.payloadAuthFailed, Status.payloadUnsupported, Status.kekFingerprintMismatch];
    const attempt = (p: Uint8Array) => {
      const value = new Uint8Array(41).fill(0xaa);
      const [status] = HkdfGuardNative.encryptWrapped(service, p, 1, undefined, new Uint8Array(0), value);
      assert.ok(isZero(value), 'the value buffer was not zeroed');
      return status;
    };
    for (const at of [0, payload.length >> 1, payload.length - 1]) {
      const changed = Uint8Array.from(payload);
      changed[at]! ^= 0xff;
      const status = attempt(changed);
      assert.ok(tampered.includes(status), `byte ${at}: status ${status} (${HkdfGuardNative.describe(status)})`);
    }
    assertStatus(Status.payloadMalformed, attempt(payload.subarray(0, payload.length - 1)), 'truncated');
    const extended = new Uint8Array(payload.length + 1);
    extended.set(payload);
    assert.ok(tampered.includes(attempt(extended)), 'extended');
    assertStatus(Status.payloadMalformed, attempt(new Uint8Array(WRAPPED_MAX_LENGTH + 1)), 'over the maximum');
  });
});

describe('key files refused by the installed native library', () => {
  it('refuses a missing file, and a file in a missing folder', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    assertStatus(Status.fileNotFound, probe(k.service, join(k.directory, 'missing.key')));
    assertStatus(Status.fileNotFound, probe(k.service, join(k.directory, 'no-such-folder', 'v1.key')));
  });

  it('refuses a file of the wrong size', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    for (const [size, status] of [[0, Status.fileTooShort], [100, Status.fileTooShort], [4096, Status.fileTooLong]] as const) {
      const contents = new Uint8Array(size);
      if (size > 0) contents[0] = 0x7f; // never mistaken for text
      assertStatus(status, probe(k.service, await newKeyFile(k.directory, k.service, contents)), `${size} bytes`);
    }
    // A real payload a byte short or long of its own length. Junk of a length a payload can have is
    // malformed instead: a payload's header declares its length (Linux), so only a payload is "short".
    const payload = await newPayload(k.service);
    const extended = new Uint8Array(payload.length + 1);
    extended.set(payload);
    for (const [name, contents, status] of [['truncated', payload.subarray(0, payload.length - 1), Status.fileTooShort],
      ['extended', extended, Status.fileTooLong]] as const) {
      assertStatus(status, probe(k.service, await newKeyFile(k.directory, k.service, contents)), name);
    }
  });

  it('refuses what looks like an unwrapped key as a key exposure', async (t) => {
    const k = await provisionedKeyFiles(t);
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
      assertStatus(Status.filePlaintextKey, probe(k.service, await newKeyFile(k.directory, k.service, contents)), form);
    }
    assert.ok(HkdfGuardNative.describe(Status.filePlaintextKey)!.includes('key exposure'));
  });

  it('refuses a key file written before 0.9.4, saying to wrap it again', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    const path = await newKeyFile(k.directory, k.service, pre094Payload(await newPayload(k.service)));
    assertStatus(Status.fileTooShort, probe(k.service, path));
    assert.ok(HkdfGuardNative.describe(Status.fileTooShort)!.includes('must be wrapped again'));
  });

  it('refuses a folder', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    const status = probe(k.service, k.directory);
    assert.ok(status === Status.fileIo || status === Status.fileAccessDenied, `status ${status}`);
  });

  it('refuses a key file outside every key file root', async (t) => {
    // Linux and macOS: only when the installed library is known to enforce roots - its answer alone
    // can't tell a build without roots from a broken one. Windows: every library the loader accepts does.
    if (process.platform !== 'win32' && process.env[KEY_FILE_ROOTS_VARIABLE] !== '1') {
      t.skip(`Set ${KEY_FILE_ROOTS_VARIABLE}=1 where the installed library enforces key file roots.`);
      return;
    }
    const service = await provisionedService(t);
    if (service === undefined) return;
    const outside = directoryOutsideKeyRoots(t);
    if (outside === undefined) return;
    const path = join(outside, 'v1.key');
    writeNativeKeyFile(path, await newPayload(service));
    assertStatus(Status.fileOutsideRoots, probe(service, path));
  });
});

describe('the macOS loader against the real system', { skip: process.platform !== 'darwin' }, () => {
  it('passes every check for the installed library', (t) => {
    let chosen;
    try {
      chosen = macChoosePath((p) => (existsSync(p) ? 0 : 2), homedir(), true); // a test host is a developer machine
    } catch {
      t.skip('the native library is not installed');
      return;
    }
    const { path, isSystem } = chosen;
    assert.doesNotThrow(() => macVerifyLocation(path, lstatStatus, isSystem ? [0] : [0, process.geteuid!()]));
    assert.doesNotThrow(() => macVerifySignature(path, nativeAddon().checkCodeSignature!));
    // The real revocation pass: 0 online; offline a network or incomplete-check status, which is let through.
    const status = nativeAddon().checkCodeSignature!(path, MAC_CODE_REQUIREMENT, true);
    assert.ok(!macRevocationRefuses(status), `OSStatus ${status}`);
    assert.doesNotThrow(() => macVerifyNotRevoked(path, (file, requirement) => nativeAddon().checkCodeSignature!(file, requirement, true)));
  });

  it('refuses the provisioning tool - signed by the team, but not the library', (t) => {
    const tool = join(MAC_SYSTEM_DIRECTORY, 'hkdfguard');
    if (!existsSync(tool)) { t.skip(`${tool} is not installed`); return; }
    assert.throws(() => macVerifySignature(tool, nativeAddon().checkCodeSignature!), (e: unknown) => e instanceof UntrustedError && e.message.includes(MAC_TEAM_ID));
  });

  it('reads the ACL entries that let someone else change a path, and the policy refuses them', () => {
    const folder = realpathSync(mkdtempSync(join(tmpdir(), 'hkdfguard-acl-')));
    const path = join(folder, MAC_FILE_NAME);
    writeFileSync(path, new Uint8Array([0]));
    const nobody = Number(execFileSync('id', ['-u', 'nobody'], { encoding: 'utf8' }).trim());
    const owners = [0, process.geteuid!()];
    const refusal = (target: string) => {
      try {
        // Above the test folder, a clean root-owned directory: only what's planted below is under test.
        macVerifyLocation(path, (p) => (p.startsWith(folder) ? lstatStatus(p) : { uid: 0, gid: 0, perm: 0o755, type: FileType.Directory }), owners);
        return undefined;
      } catch (error) {
        assert.ok(error instanceof UntrustedError);
        return error.message.includes(`'${target}' has an access control list entry`) ? error.message : assert.fail(error.message);
      }
    };
    try {
      assert.deepEqual(lstatStatus(path).aclWriteGrants, []);
      assert.equal(refusal(path), undefined);
      for (const target of [path, folder]) {
        execFileSync('chmod', ['+a', 'user:nobody allow write', target]);
        assert.deepEqual(lstatStatus(target).aclWriteGrants, [{ kind: 'user', id: nobody }]);
        assert.ok(refusal(target)?.includes(`uid ${nobody}`));
        execFileSync('chmod', ['-N', target]);
      }
      // A deny entry, a read-only grant and an inherit-only entry change nothing about the path itself.
      execFileSync('chmod', ['+a', 'user:nobody deny write', path]);
      execFileSync('chmod', ['+a', 'user:nobody allow read', path]);
      execFileSync('chmod', ['+a', 'user:nobody allow add_file,file_inherit,only_inherit', folder]);
      assert.deepEqual(lstatStatus(path).aclWriteGrants, []);
      assert.deepEqual(lstatStatus(folder).aclWriteGrants, []);
      assert.equal(refusal(path), undefined);
    } finally {
      for (const target of [path, folder]) execFileSync('chmod', ['-N', target]);
      rmSync(folder, { recursive: true, force: true });
    }
  });

  it('sees an entry granting only a generic right, which libc has no name for', (t) => {
    const setRawAcl = rawMacAclSetter();
    if (setRawAcl === null) {
      t.skip('needs /usr/bin/cc to set a raw ACL');
      return;
    }
    const folder = realpathSync(mkdtempSync(join(tmpdir(), 'hkdfguard-acl-')));
    const path = join(folder, MAC_FILE_NAME);
    writeFileSync(path, new Uint8Array([0]));
    try {
      for (const rights of [MAC_ACE_GENERIC_WRITE, MAC_ACE_GENERIC_ALL, 1 << 30]) { // the last a right this check doesn't know
        setRawAcl(path, rights);
        assert.deepEqual(lstatStatus(path).aclWriteGrants, [{ kind: 'group', id: 12 }], `rights 0x${rights.toString(16)}`);
        execFileSync('chmod', ['-N', path]);
      }
      setRawAcl(path, MAC_ACE_GENERIC_READ);
      assert.deepEqual(lstatStatus(path).aclWriteGrants, []);
    } finally {
      execFileSync('chmod', ['-N', path]);
      rmSync(folder, { recursive: true, force: true });
    }
  });

  it('refuses an unsigned file', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'hkdfguard-')), 'libhkdfguard.dylib');
    writeFileSync(path, new Uint8Array([0xcf, 0xfa, 0xed, 0xfe]));
    assert.throws(() => macVerifySignature(realpathSync(path), nativeAddon().checkCodeSignature!), UntrustedError);
  });

  it('reports an unprovisioned service as absent through the provisioning tool', (t) => {
    const tool = macProvisioningTool();
    if (tool === undefined) { t.skip('the provisioning tool is not installed'); return; }
    assert.ok(execFileSync(tool, ['status', '--service-name', UNPROVISIONED_SERVICE_NAME], { encoding: 'utf8', timeout: NATIVE_ACCESS_TIMEOUT_MS }).includes('kek: absent'));
  });

  it('fails the location check for a correctly named file in a user-writable temporary directory', () => {
    // The planting scenario: the temp directory is this user's, never root's, so a system-owner
    // check refuses it.
    const directory = mkdtempSync(join(tmpdir(), 'hkdfguard-'));
    try {
      const path = join(realpathSync(directory), MAC_FILE_NAME); // /var -> /private/var
      writeFileSync(path, new Uint8Array(0));
      assert.throws(() => macVerifyLocation(path, (p) => { const s = lstatSync(p); return statusFromMode(s.uid, s.gid, s.mode); }, [0]),
        (e: unknown) => e instanceof UntrustedError && e.message.includes('owned by uid'));
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('probes tell a missing path from a present one', () => {
    assert.equal(unixProbe('/'), 0);
    assert.equal(unixProbe('/definitely/not/here'), ENOENT);
  });

  it('finds the default test service only when it is provisioned', async (t) => {
    const tool = macProvisioningTool();
    if (tool === undefined) { t.skip('the provisioning tool is not installed'); return; }
    const library = installedLibrary(t);
    if (library === undefined) return;
    const service = DEFAULT_TEST_SERVICE;
    const provisioned = execFileSync(tool, ['status', '--service-name', service], { encoding: 'utf8', timeout: NATIVE_ACCESS_TIMEOUT_MS }).includes('kek: present');

    const answer = await defaultServiceProvisioned(service);

    assert.equal(answer?.provisioned, provisioned, `the tests' answer ${JSON.stringify(answer)}, the tool's provisioned = ${provisioned}`);
  });
});


/*
 * Windows only: the Windows library's own refusals of a key file's location - 8.3 names and
 * junctions anywhere in its path - beneath the key file root.
 */
describe('key files refused by the Windows native library', { skip: process.platform !== 'win32' }, () => {
  it('refuses a file reached through a junction as untrusted', async (t) => {
    const k = await provisionedKeyFiles(t);
    if (k === undefined) return;
    const target = join(k.directory, 'real');
    mkdirSync(target);
    const key = await newKeyFile(target, k.service);
    const junction = join(k.directory, 'junction');
    symlinkSync(target, junction, 'junction'); // a junction needs no elevation, unlike a symbolic link
    try {
      assertStatus(Status.fileUntrusted, probe(k.service, join(junction, key.slice(target.length + 1))));
    } finally {
      rmSync(junction); // the junction itself, not what it points at
    }
    assert.ok(existsSync(key));
  });
});
