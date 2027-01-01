import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { WorkingSetError } from './errors.js';
import { nativeAddon, type NativeAddon } from './native.js';

// SetProcessWorkingSetSizeEx's flags: each limit hard (ENABLE) or soft (DISABLE).
const QUOTA_LIMITS_HARDWS_MIN_ENABLE = 0x1;
const QUOTA_LIMITS_HARDWS_MIN_DISABLE = 0x2;
const QUOTA_LIMITS_HARDWS_MAX_ENABLE = 0x4;
const QUOTA_LIMITS_HARDWS_MAX_DISABLE = 0x8;

/**
 * Reserves what the Windows native library locks for its sessions, so opening a key doesn't fail
 * with Status.memoryProtectionFailed (-118).
 *
 * The Windows library locks each session's keys into RAM with VirtualLock: 28 KiB a session (each
 * key file, and each native ephemeral key), and 4 KiB more once per process. Windows bounds what a
 * process may lock by its minimum working set, which starts at 200 KiB - about six sessions in a
 * process that locks nothing else, fewer than the default SessionMaxSessions of 8. The library
 * never raises it itself, and under the default SessionRequireLockedMemory of 1 the session past
 * what fits is refused:
 *
 * ```ts
 * import { NativeSessionMemory } from '@runsecure/hkdfguard-native-interop';
 *
 * NativeSessionMemory.reserve(8 + 2);   // SessionMaxSessions, plus the native ephemeral keys held at once
 * ```
 *
 * Call it once, early in startup, before the first key ring is built. A process that holds no more
 * than two or three keys at once doesn't need it. Count every session the process holds at once:
 * each key file once per identity that uses it (up to SessionMaxSessions, 8 by default, at most
 * 64), plus each native ephemeral key it holds (ephemeralKeyStorage 'Native'; up to
 * SessionMaxWrappedSessions, 16 by default, at most 256). Add room for anything else the process
 * locks.
 *
 * On Linux and macOS it does nothing. There the library locks with mlock, bounded by the process's
 * RLIMIT_MEMLOCK, which the service's configuration sets (LimitMEMLOCK= in a systemd unit), not the
 * process.
 */
export class NativeSessionMemory {
  private constructor() {}

  /** What the Windows library locks for one session. */
  static readonly SESSION_BYTES = 28 * 1024;

  /** What the Windows library locks once per process, for its own keys. */
  static readonly PROCESS_BYTES = 4 * 1024;

  /** The most sessions a process can hold: the policy ceilings of SessionMaxSessions and SessionMaxWrappedSessions. */
  static readonly MAX_SESSIONS = 64 + 256;

  /**
   * What the Windows library locks for `sessions` sessions held at once: 4 KiB plus 28 KiB each.
   *
   * @throws InvalidArgumentError if `sessions` isn't a whole number from 1 to {@link MAX_SESSIONS}
   */
  static bytesFor(sessions: number): number {
    if (typeof sessions !== 'number' || !Number.isInteger(sessions)) {
      throw new InvalidArgumentError('sessions must be a whole number.');
    }
    if (sessions < 1 || sessions > NativeSessionMemory.MAX_SESSIONS) {
      throw new InvalidArgumentError(`sessions must be 1 to ${NativeSessionMemory.MAX_SESSIONS}, not ${sessions}.`);
    }
    return NativeSessionMemory.PROCESS_BYTES + NativeSessionMemory.SESSION_BYTES * sessions;
  }

  /**
   * On Windows, raises this process's maximum and then minimum working set by
   * {@link bytesFor}(sessions) (SetProcessWorkingSetSizeEx). Each limit stays the kind it was:
   * soft, as by default - Windows doesn't hold the process to it, and only locked pages are
   * guaranteed to stay in RAM - or hard, if the process or its job set one, which is raised but
   * never cleared. Each call adds to what earlier calls reserved. If Windows refuses, nothing is
   * changed. Elsewhere it does nothing.
   *
   * Raising the working set needs the "Increase a process working set" right
   * (SeIncreaseWorkingSetPrivilege), which Windows grants to Users by default.
   *
   * @param sessions the sessions the process holds at once: key files per identity, plus native
   *   ephemeral keys
   * @throws InvalidArgumentError if `sessions` isn't a whole number from 1 to {@link MAX_SESSIONS}
   * @throws WorkingSetError if Windows refused to read or raise the working set
   * @throws UnsupportedPlatformError on Windows, if this package's native add-on isn't built
   */
  static reserve(sessions: number): void {
    reserveWorkingSet(sessions, process.platform, nativeAddon);
  }
}

/**
 * NativeSessionMemory.reserve with the platform and add-on given - exported for this package's
 * tests (sessionmemory.test.ts), not by the package's index.
 */
export function reserveWorkingSet(sessions: number, platform: NodeJS.Platform, addon: () => NativeAddon): void {
  const more = BigInt(NativeSessionMemory.bytesFor(sessions));
  if (platform !== 'win32') return;
  const native = addon();
  const current = native.workingSetSize!();
  if (typeof current === 'number') throw new WorkingSetError('GetProcessWorkingSetSizeEx', current);
  const [minimum, maximum, flags] = current;
  const limits = sameLimits(flags);
  // The maximum first: a minimum above the maximum is refused.
  let error = native.setWorkingSetSize!(minimum, maximum + more, limits);
  if (error !== 0) throw new WorkingSetError('SetProcessWorkingSetSizeEx', error);
  error = native.setWorkingSetSize!(minimum + more, maximum + more, limits);
  if (error !== 0) {
    // Put the maximum back, so a refused call changes nothing.
    native.setWorkingSetSize!(minimum, maximum, flags);
    throw new WorkingSetError('SetProcessWorkingSetSizeEx', error);
  }
}

/**
 * The flags that keep each limit the kind GetProcessWorkingSetSizeEx reported - hard or soft - and
 * soft where it reported neither (or both), as Windows' default is.
 */
export function sameLimits(flags: number): number {
  let minimum = flags & (QUOTA_LIMITS_HARDWS_MIN_ENABLE | QUOTA_LIMITS_HARDWS_MIN_DISABLE);
  let maximum = flags & (QUOTA_LIMITS_HARDWS_MAX_ENABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE);
  if (minimum !== QUOTA_LIMITS_HARDWS_MIN_ENABLE && minimum !== QUOTA_LIMITS_HARDWS_MIN_DISABLE) {
    minimum = QUOTA_LIMITS_HARDWS_MIN_DISABLE;
  }
  if (maximum !== QUOTA_LIMITS_HARDWS_MAX_ENABLE && maximum !== QUOTA_LIMITS_HARDWS_MAX_DISABLE) {
    maximum = QUOTA_LIMITS_HARDWS_MAX_DISABLE;
  }
  return minimum | maximum;
}
