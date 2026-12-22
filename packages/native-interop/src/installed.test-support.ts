import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import type { TestContext } from 'node:test';
import { strict as assert } from 'node:assert';
import { awaitNativeAccess, NATIVE_ACCESS_TIMEOUT_MS, nativeKeyFileDirectory, writeNativeKeyFile } from '@runsecure/hkdfguard-test-support';
import { NotInstalledError, UnsupportedPlatformError } from './errors.js';
import { HkdfGuardNative } from './hkdfguardnative.js';
import { allowMacUserInstall, hostLibrary } from './host.js';
import { WRAPPED_MAX_LENGTH, type NativeLibrary } from './library.js';
import { linuxCandidatePaths } from './linuxpolicy.js';
import { macChoosePath } from './macpolicy.js';
import { Status } from './status.js';
import { DEFAULT_TEST_SERVICE, TEST_OTHER_SERVICE_VARIABLE, TEST_SERVICE_VARIABLE, UNPROVISIONED_SERVICE_NAME } from './testservices.test-support.js';

/*
 * How the tests against this platform's installed native KMS library are gated - shared by
 * native.test.ts, linux.test.ts and windows.test.ts. Not part of the package.
 *
 * - Without the library installed, a test needing it is skipped.
 * - The round trips run against a provisioned service: HKDFGUARD_TEST_SERVICE when set, otherwise
 *   DEFAULT_TEST_SERVICE, which every platform's script under scripts/ provisions - found by the
 *   tests themselves on Windows (by generating a wrapped DEK under it) and macOS (the provisioning
 *   tool), and named by the variables the Linux script prints. Without one they are skipped.
 * - A library that is installed but fails verification fails the run, never skips it.
 *
 * macOS: in the library's legacy keychain mode the KEK's access list names the binary that created
 * it, so the first call from another binary - node - is answered with a keychain dialog in a
 * logged-in session (click "Always Allow"), or KEK access denied (-18) without one. The first call
 * under each service is made with a deadline (awaitNativeAccess, in a child process), so a dialog
 * nobody answers fails the run, saying so, rather than hanging it.
 */

/** The module awaitNativeAccess's child process loads: it exports HkdfGuardNative and allowMacUserInstall. */
const PACKAGE_ENTRY = join(__dirname, 'index.js');

/** The installed library, verified and loaded; skips the test (returning undefined) when there is none here. */
export function installedLibrary(t: TestContext): NativeLibrary | undefined {
  try {
    // A test host is a developer machine: its library may be the per-user install.
    allowMacUserInstall();
    return hostLibrary();
  } catch (error) {
    if (error instanceof NotInstalledError || error instanceof UnsupportedPlatformError) {
      t.skip(`the native library is not installed: ${error.message}`);
      return undefined;
    }
    throw error;
  }
}

/** Where the libhkdfguard1 package installed the Linux library, or undefined when it isn't installed (or not on Linux). */
export function installedLinuxLibraryPath(): string | undefined {
  if (process.platform !== 'linux') return undefined;
  try {
    return linuxCandidatePaths(process.arch).find((path) => existsSync(path));
  } catch {
    return undefined; // no package for this architecture
  }
}

/** The hkdfguard tool installed beside the library the macOS loader would choose. */
export function macProvisioningTool(): string | undefined {
  try {
    const { path } = macChoosePath((p) => (existsSync(p) ? 0 : 2), homedir(), true);
    const tool = join(dirname(path), 'hkdfguard');
    return existsSync(tool) ? tool : undefined;
  } catch {
    return undefined;
  }
}

/** Whether the default test service is provisioned, without prompting; undefined when it can't tell. */
export async function defaultServiceProvisioned(service: string): Promise<{ provisioned: boolean; reason?: string } | undefined> {
  if (process.platform === 'darwin') {
    // The tool created the KEK, so it is on the keychain item's access list and never prompts.
    const tool = macProvisioningTool();
    if (tool === undefined) return undefined;
    try {
      const status = execFileSync(tool, ['status', '--service-name', service], { encoding: 'utf8', timeout: NATIVE_ACCESS_TIMEOUT_MS });
      if (status.includes('kek: present')) return { provisioned: true };
      if (status.includes('kek: absent')) return { provisioned: false, reason: `The test KEK '${service}' is not provisioned. Run scripts/provision-macos-test-key.sh, or set ${TEST_SERVICE_VARIABLE} to a provisioned service.` };
    } catch {
      return undefined;
    }
    return undefined;
  }
  if (process.platform === 'win32') {
    // Generating a wrapped DEK reaches the KEK and creates nothing that lasts.
    const [status] = await HkdfGuardNative.generateAndWrapDek(service, new Uint8Array(WRAPPED_MAX_LENGTH));
    if (status === Status.ok) return { provisioned: true };
    if (status === Status.kekNotFound) return { provisioned: false, reason: `The test KEK '${service}' is not provisioned. Run scripts/provision-windows-test-key.ps1 from an elevated PowerShell, or set ${TEST_SERVICE_VARIABLE} to a provisioned service.` };
    if (status === Status.kekAccessDenied) return { provisioned: false, reason: `The test KEK '${service}' exists, but this account may not use it. Add it to the HkdfGuardUsers group (then sign out and in), or run the tests elevated.` };
    return undefined;
  }
  return { provisioned: false, reason: `Set ${TEST_SERVICE_VARIABLE} (scripts/provision-linux-test-key.sh prints the command) to run the native round trips.` };
}

let resolved: Promise<{ service?: string; skipReason?: string }> | undefined;

/** The test service, chosen once per process (see defaultServiceProvisioned), or undefined with the reason why not. */
export function testService(): Promise<{ service?: string; skipReason?: string }> {
  resolved ??= (async () => {
    const named = process.env[TEST_SERVICE_VARIABLE];
    if (named) return { service: named };
    const service = DEFAULT_TEST_SERVICE;
    const answer = await defaultServiceProvisioned(service);
    // Can't tell: run the tests, so a real failure is reported rather than hidden.
    return answer === undefined || answer.provisioned ? { service } : { skipReason: answer.reason };
  })();
  return resolved;
}

/** The test service, once its first call has returned; skips the test (returning undefined) when there is no library or no service. */
export async function provisionedService(t: TestContext): Promise<string | undefined> {
  const library = installedLibrary(t);
  if (library === undefined) return undefined;
  const { service, skipReason } = await testService();
  if (service === undefined) {
    t.skip(skipReason);
    return undefined;
  }
  // The first call under the service, with a deadline: a keychain dialog nobody answers fails the
  // test with a message saying what to do rather than hanging the run (macOS only).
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

/** A key file holding a fresh DEK, written as hkdfguard wrap writes one, in `directory`. */
export async function newKeyFile(directory: string, service: string, contents?: Uint8Array): Promise<string> {
  const path = join(directory, `${randomUUID().replaceAll('-', '')}.key`);
  writeNativeKeyFile(path, contents ?? await newPayload(service));
  return path;
}

/** The provisioned test service and a fresh folder beneath the key file roots; skips the test, saying why, without either. */
export async function provisionedKeyFiles(t: TestContext, prefix = 'hkdfguard-'): Promise<{ service: string; directory: string } | undefined> {
  const service = await provisionedService(t);
  if (service === undefined) return undefined;
  const directory = nativeKeyFileDirectory(t, prefix);
  if (directory === undefined) return undefined;
  return { service, directory };
}

/** A second provisioned service, or one no KEK exists for. */
export const otherServiceName = (): string => process.env[TEST_OTHER_SERVICE_VARIABLE] || UNPROVISIONED_SERVICE_NAME;

/** otherServiceName, once its first call has returned within the deadline (see awaitNativeAccess): it may be provisioned too. */
export async function accessibleOtherServiceName(): Promise<string> {
  const service = otherServiceName();
  await awaitNativeAccess(service, PACKAGE_ENTRY);
  return service;
}
