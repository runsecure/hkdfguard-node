import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { rmSync } from 'node:fs';
import { join } from 'node:path';
import { after, type TestContext } from 'node:test';
import { AeadAlgorithm, type CryptoProvider } from '@runsecure/hkdfguard-abstractions';
import {
  allowMacUserInstall, HkdfGuardNative, NativeCapabilities, NotInstalledError, Status, UnsupportedPlatformError, WRAPPED_MAX_LENGTH,
} from '@runsecure/hkdfguard-native-interop';
import {
  awaitNativeAccess, hkdfguardTool, NATIVE_ACCESS_TIMEOUT_MS, nativeKeyFileDirectory, nativeKeyFileRoot, writeNativeKeyFile,
} from '@runsecure/hkdfguard-test-support';

/*
 * The installed native library and the provisioned test service, for the end-to-end tests - the
 * Node counterpart of the .NET NativeHost. How a test is gated:
 *
 * - Without the library installed, it is skipped.
 * - It runs against HKDFGUARD_TEST_SERVICE when set, otherwise DEFAULT_TEST_SERVICE, which every
 *   platform's provisioning script (packages/native-interop/scripts) creates - found by the tests
 *   themselves on macOS (the hkdfguard tool) and Windows (by generating a wrapped DEK under it); on
 *   Linux the variable must be set (the script prints it). Without a service it is skipped.
 * - A test that needs key files is skipped without a folder beneath the key file roots (see
 *   nativeKeyFileDirectory in the test-support package).
 * - A library that is installed but fails verification fails the run, never skips it.
 */

export const TEST_SERVICE_VARIABLE = 'HKDFGUARD_TEST_SERVICE';
export const TEST_OTHER_SERVICE_VARIABLE = 'HKDFGUARD_TEST_SERVICE_OTHER';
/** The KEK every provisioning script creates: one name shared by every HkdfGuard port. */
export const DEFAULT_TEST_SERVICE = 'com.hkdfguard.integration.test.221';
export const UNPROVISIONED_SERVICE_NAME = 'hkdfguard.integrationtest.unprovisioned';

/** The module awaitNativeAccess's child process loads: native-interop's entry. */
const PACKAGE_ENTRY = require.resolve('@runsecure/hkdfguard-native-interop');

/** A second provisioned service, or one no KEK exists for. */
export const otherServiceName = (): string => process.env[TEST_OTHER_SERVICE_VARIABLE] || UNPROVISIONED_SERVICE_NAME;

async function defaultServiceProvisioned(service: string): Promise<{ provisioned: boolean; reason?: string } | undefined> {
  if (process.platform === 'darwin') {
    // The tool created the KEK, so it is on the keychain item's access list and never prompts.
    const tool = hkdfguardTool();
    if (tool === undefined) return undefined;
    try {
      const status = execFileSync(tool, ['status', '--service-name', service], { encoding: 'utf8', timeout: NATIVE_ACCESS_TIMEOUT_MS });
      if (status.includes('kek: present')) return { provisioned: true };
      if (status.includes('kek: absent')) {
        return { provisioned: false, reason: `The test KEK '${service}' is not provisioned. Run packages/native-interop/scripts/provision-macos-test-key.sh, or set ${TEST_SERVICE_VARIABLE}.` };
      }
    } catch {
      return undefined;
    }
    return undefined;
  }
  if (process.platform === 'win32') {
    const [status] = await HkdfGuardNative.generateAndWrapDek(service, new Uint8Array(WRAPPED_MAX_LENGTH));
    if (status === Status.ok) return { provisioned: true };
    if (status === Status.kekNotFound) {
      return { provisioned: false, reason: `The test KEK '${service}' is not provisioned. Run packages/native-interop/scripts/provision-windows-test-key.ps1 elevated, or set ${TEST_SERVICE_VARIABLE}.` };
    }
    return undefined;
  }
  return { provisioned: false, reason: `Set ${TEST_SERVICE_VARIABLE} (packages/native-interop/scripts/provision-linux-test-key.sh prints the command) to run the native end-to-end tests.` };
}

let resolved: Promise<{ service?: string; skipReason?: string }> | undefined;

function resolveService(): Promise<{ service?: string; skipReason?: string }> {
  resolved ??= (async () => {
    try {
      // A test host is a developer machine: on macOS its library may be the per-user install.
      allowMacUserInstall();
      const canEncrypt = (HkdfGuardNative.capabilities & NativeCapabilities.aead) === NativeCapabilities.aead;
      if (!canEncrypt) {
        throw new Error(`The installed native library (${HkdfGuardNative.libraryVersion ?? 'unknown version'}) can't encrypt: install 0.9.4 or later.`);
      }
    } catch (error) {
      if (error instanceof NotInstalledError || error instanceof UnsupportedPlatformError) {
        return { skipReason: `the native library is not installed: ${error.message}` };
      }
      throw error;
    }
    const named = process.env[TEST_SERVICE_VARIABLE];
    if (named) return { service: named };
    const answer = await defaultServiceProvisioned(DEFAULT_TEST_SERVICE);
    // Can't tell: run the tests, so a real failure is reported rather than hidden.
    return answer === undefined || answer.provisioned ? { service: DEFAULT_TEST_SERVICE } : { skipReason: answer.reason };
  })();
  return resolved;
}

/**
 * The test service, once its first call has returned within the deadline (a keychain dialog nobody
 * answers fails the test, saying what to do, rather than hanging the run); undefined, with the test
 * skipped, without the library or a service.
 */
export async function testService(t: TestContext): Promise<string | undefined> {
  const { service, skipReason } = await resolveService();
  if (service === undefined) {
    t.skip(skipReason);
    return undefined;
  }
  await awaitNativeAccess(service, PACKAGE_ENTRY);
  return service;
}

/** {@link otherServiceName}, once its first call has returned within the deadline: it may be provisioned too. */
export async function accessibleOtherServiceName(): Promise<string> {
  const service = otherServiceName();
  await awaitNativeAccess(service, PACKAGE_ENTRY);
  return service;
}

/** A fresh DEK the library generates, wrapped under `service`'s KEK: exactly the payload's bytes. */
export async function newPayload(service: string): Promise<Uint8Array> {
  const buffer = new Uint8Array(WRAPPED_MAX_LENGTH);
  const [status, written] = await HkdfGuardNative.generateAndWrapDek(service, buffer);
  assert.equal(status, Status.ok, `generate_and_wrap_dek: ${status} (${HkdfGuardNative.describe(status)})`);
  return buffer.slice(0, written);
}

/** A key file holding a fresh DEK (or `contents`), written as hkdfguard wrap writes one, in `directory`. */
export async function newKeyFile(directory: string, service: string, contents?: Uint8Array): Promise<string> {
  const path = join(directory, `${randomUUID().replaceAll('-', '')}.key`);
  writeNativeKeyFile(path, contents ?? await newPayload(service));
  return path;
}

/** The test service and a fresh folder beneath the key file roots, removed when the test ends; undefined, with the test skipped, without either. */
export async function serviceWithKeyFiles(t: TestContext, prefix = 'hkdfguard-e2e-'): Promise<{ service: string; directory: string } | undefined> {
  const service = await testService(t);
  if (service === undefined) return undefined;
  const directory = nativeKeyFileDirectory(t, prefix);
  return directory === undefined ? undefined : { service, directory };
}

/**
 * Key files shared by every test in one file (one process), made on first use and removed when the
 * file's tests end. The library keeps a key file's session until its idle timeout, and a process may
 * hold only the policy's max_sessions (by default 8) at once, so a file opens few key files
 * successfully: these, and nothing else.
 */
export class SharedKeyFiles {
  readonly #files = new Map<string, Promise<string>>();
  #directory: string | undefined;

  /** Construct at the top of a test file: the folder is removed when the file's tests end. */
  constructor(private readonly prefix: string) {
    after(() => {
      if (this.#directory !== undefined) rmSync(this.#directory, { recursive: true, force: true });
    });
  }

  /** The shared folder, beneath the key file roots; undefined, with the test skipped, when this host has none. */
  directory(t: TestContext): string | undefined {
    if (this.#directory !== undefined) return this.#directory;
    if (nativeKeyFileRoot().root === undefined) return nativeKeyFileDirectory(t, this.prefix); // skips, saying why
    // Removed by the constructor's hook, when the file's tests end, rather than with the test that made it.
    const suite = { skip: () => undefined, after: () => undefined } as unknown as TestContext;
    this.#directory = nativeKeyFileDirectory(suite, this.prefix);
    return this.#directory;
  }

  /** The key file `name`, made by `create` on first use. */
  get(name: string, create: () => Promise<string>): Promise<string> {
    let file = this.#files.get(name);
    if (file === undefined) {
      file = create();
      this.#files.set(name, file);
    }
    return file;
  }

  /** A key file holding a fresh DEK, for use under `algorithm` only. */
  fresh(directory: string, service: string, algorithm: AeadAlgorithm): Promise<string> {
    return this.get(`fresh-${algorithm}`, () => newKeyFile(directory, service));
  }
}

export const ALGORITHMS = [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305] as const;

/** Encrypts `plaintext` (a copy: the provider zeroes what it encrypts) and returns exactly the value. */
export function encryptWith(provider: CryptoProvider, plaintext: Uint8Array, aad?: Uint8Array): Uint8Array {
  const value = new Uint8Array(provider.valueBufferLength(plaintext.length));
  return value.slice(0, provider.encrypt(plaintext.slice(), value, aad));
}

/** Decrypts `value` and returns exactly the plaintext. */
export function decryptWith(provider: CryptoProvider, value: Uint8Array, aad?: Uint8Array): Uint8Array {
  const result = new Uint8Array(provider.maxPlaintextLength(value.length));
  return result.slice(0, provider.decrypt(value, result, aad));
}

export const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
