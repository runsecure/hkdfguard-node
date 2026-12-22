import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { NativeBinding } from './binding.js';
import { StatusError } from './errors.js';
import { hostBinding } from './hkdfguardnative.js';
import { allowMacUserInstall as allowUserInstall } from './host.js';
import { HARDEN_REQUIRE_PROTECTED_SIGNATURE, type NativeLibrary } from './library.js';

/** How strict {@link hardenProcess} is. */
export interface ProcessHardeningOptions {
  /**
   * Fail unless no other process of the same user can attach a debugger to, or inject code into,
   * this process - what the native command-line tools themselves require. On Windows it also closes
   * everything the process creates afterwards (threads, child processes, named pipes and other
   * named objects) to its own user, so use it in a service that shares no objects with other
   * processes by name. On macOS it fails unless the host executable is signed with the Hardened
   * Runtime and without the get-task-allow or DYLD_* entitlements, so unsigned hosts (node itself)
   * can't use it. On Linux it adds nothing: the plain call already guarantees it. Default false:
   * harden as far as this process allows; on macOS a weak code signature is only logged.
   */
  readonly requireProtectedSignature?: boolean;
}

const HARDENING_OPTIONS: ReadonlySet<string> = new Set(['requireProtectedSignature']);

/**
 * Opt-in hardening of the whole process, through the native library's
 * hkdfguard_harden_process_with_flags, loading the library if needed. The native library keeps
 * every key in protected memory of its own, but plaintexts, values and AAD pass through this
 * process's memory, so a crash dump, or another process of the same user attaching a debugger or
 * reading its memory, could recover them. The native library never does this on its own: it
 * changes process-wide state the application owns. What it does:
 *
 * - Windows: crash reports leave out the heap (WerSetFlags NOHEAP), and the process's and its
 *   existing threads' access lists are replaced so that only SYSTEM may read or write its memory,
 *   inject threads or duplicate its handles - the account it runs as keeps only query, synchronize
 *   and terminate. Threads started later keep the default access unless `requireProtectedSignature`
 *   is set; call it early, before starting worker threads (libuv starts its thread pool at the
 *   first asynchronous fs, crypto, dns or zlib call, or when a key is first opened).
 * - Linux: the core dump limit is set to zero (hard limit included) and the process's dumpable flag
 *   is cleared, which also stops ptrace and /proc/<pid>/mem access by other processes of the same
 *   user.
 * - macOS: core dumps are disabled and debugger attachment is denied; the host executable's code
 *   signature decides whether code injection is possible, which the library can check but not
 *   change.
 *
 * It is opt-in because it is process-wide: debuggers, inspectors and crash dumps stop working for
 * the application. Call it once, early, and after any privilege drop (on Linux the kernel resets
 * the dumpable flag when a process's credentials change). It is a same-user barrier: it does not
 * stop administrators, root, SYSTEM, a process with CAP_SYS_PTRACE or SeDebugPrivilege, or the
 * kernel, and it does not keep memory out of swap, the page file or hibernation files; those are
 * host settings.
 *
 * On Linux, a cleared dumpable flag (this call, or the kernel at a privilege drop) makes the
 * process's /proc/self files root's, so its own account can't read /proc/self/environ, which the
 * library's load-time policy reads: a Worker thread that first uses the library afterwards fails
 * with UntrustedError. Use the library from the main thread, or open each Worker's keys first.
 *
 * @throws InvalidArgumentError if `options` is not an object, has an option this library doesn't
 *   define, or a value that isn't a boolean - before the native library is loaded or called.
 * @throws StatusError if the hardening failed, or the process can't meet
 *   `requireProtectedSignature` - treat that as a reason not to start.
 */
/**
 * Lets this process load the HkdfGuard native library from the per-user install on macOS,
 * ~/.hkdfguard/v1, when there is no system-wide one at /Library/Application Support/HkdfGuard/v1.
 * Without it, a per-user install is refused with UntrustedError.
 *
 * For developer machines. The library is verified by its path and then loaded by it, so in a
 * folder the user can write, another process of the same user could swap in a library of its own
 * between the two - one that would be handed every DEK. The checks still catch a misplaced,
 * unsigned or outdated library; they can't stop that process. Production hosts install
 * system-wide, where only root can write.
 *
 * Call it before the library is first used: before the first key is opened, or hardenProcess. It does nothing on Windows
 * and Linux, which have no per-user install, and nothing if the system-wide install is there.
 * @throws HkdfGuardError (ERR_HKDFGUARD_INVALID_STATE) the library is already loaded, and this would have changed where from
 */
export function allowMacUserInstall(): void {
  allowUserInstall();
}

export function hardenProcess(options: ProcessHardeningOptions = {}): void {
  hardenProcessWith(options, hostBinding);
}

/**
 * Tests only: {@link hardenProcess} through a given library binding - the tests' fakes. Exported
 * from this module for the package's own tests, never from the package index - the exports map
 * keeps it out of reach.
 */
export function hardenProcessForTests(options: ProcessHardeningOptions | undefined, library: NativeLibrary): void {
  hardenProcessWith(options === undefined ? {} : options, () => new NativeBinding(library));
}

// The library is fetched only after the options are checked, so a bad option never loads it.
function hardenProcessWith(options: ProcessHardeningOptions, binding: () => NativeBinding): void {
  // Checked here so an unknown option never reaches native code, which would refuse it anyway.
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw new InvalidArgumentError('Process hardening options must be an object.');
  }
  for (const [name, value] of Object.entries(options)) {
    if (!HARDENING_OPTIONS.has(name)) throw new InvalidArgumentError(`Unknown process hardening option '${name}'.`);
    if (value !== undefined && typeof value !== 'boolean') {
      throw new InvalidArgumentError(`Process hardening option '${name}' must be a boolean.`);
    }
  }
  const flags = options.requireProtectedSignature === true ? HARDEN_REQUIRE_PROTECTED_SIGNATURE : 0;

  const native = binding();
  const status = native.hardenProcess(flags);
  if (status !== 0) {
    throw new StatusError('process hardening', undefined, status, native.describe(status));
  }
}
