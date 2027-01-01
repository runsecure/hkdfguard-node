import { HkdfGuardError } from '@runsecure/hkdfguard-abstractions';
import { classify, UnsupportedPlatformError } from './errors.js';
import type { NativeLibrary } from './library.js';

function loadPlatformLibrary(): NativeLibrary {
  // Each loader is required only on its own platform.
  /* eslint-disable @typescript-eslint/no-require-imports */
  switch (process.platform) {
    case 'darwin': return (require('./darwin.js') as typeof import('./darwin.js')).loadDarwinLibrary(userInstallAllowed);
    case 'linux': return (require('./linux.js') as typeof import('./linux.js')).loadLinuxLibrary();
    case 'win32': return (require('./windows.js') as typeof import('./windows.js')).loadWindowsLibrary();
    default: throw new UnsupportedPlatformError(`There is no HkdfGuard native library for ${process.platform}/${process.arch}.`);
  }
  /* eslint-enable @typescript-eslint/no-require-imports */
}

let loaded: NativeLibrary | undefined;
let loader: () => NativeLibrary = loadPlatformLibrary;
let userInstallAllowed = false;

/**
 * Lets the macOS loader use the per-user install, ~/.hkdfguard/v1, when there is no system-wide
 * one - see the package's allowMacUserInstall. Once the library is loaded, which install it came
 * from is settled: a call then that would have changed nothing does nothing, and one that would
 * have is refused, rather than looking as if it took effect. Off macOS there is no per-user install,
 * so a call never changes anything and is never refused.
 * @throws HkdfGuardError (ERR_HKDFGUARD_INVALID_STATE) on macOS, the library is already loaded, and the per-user install wasn't allowed
 */
export function allowMacUserInstall(): void {
  if (userInstallAllowed) return;
  if (loaded !== undefined) {
    if (process.platform !== 'darwin') return;
    throw new HkdfGuardError('ERR_HKDFGUARD_INVALID_STATE', 'The HkdfGuard native library is already loaded: call allowMacUserInstall() '
      + 'before the library is first used (the first key opened, or hardenProcess).');
  }
  userInstallAllowed = true;
}

/**
 * Verifies and loads the current OS's native library once per process, returning the same
 * binding every later call. A failure isn't cached, so a fixed installation is picked up next time.
 */
export function hostLibrary(): NativeLibrary {
  if (loaded === undefined) {
    try {
      loaded = loader();
    } catch (error) {
      throw classify(error);
    }
  }
  return loaded;
}

/** @internal Replaces the platform loader, starting from nothing loaded; returns a function restoring it. */
export function swapLoaderForTesting(replacement: () => NativeLibrary): () => void {
  const previous = { loaded, loader, userInstallAllowed };
  loaded = undefined;
  loader = replacement;
  userInstallAllowed = false;
  return () => {
    loaded = previous.loaded;
    loader = previous.loader;
    userInstallAllowed = previous.userInstallAllowed;
  };
}

/** @internal Whether the per-user install is allowed, for the tests. */
export function isMacUserInstallAllowedForTesting(): boolean {
  return userInstallAllowed;
}
