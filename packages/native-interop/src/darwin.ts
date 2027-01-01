import { closeSync, lstatSync, openSync, readSync } from 'node:fs';
import { constants } from 'node:os';
import { UntrustedError } from './errors.js';
import { BoundNativeLibrary } from './library.js';
import {
  MAC_VERSION_READ_LIMIT, macChoosePath, macFormatVersion, macHomeFromAccount, macRefuseShadowing, macRequireMinimumVersion, macRequireSupportedPlatform,
  macRequireTrustedDependencies, macVerifyLoadedImage, macVerifyLocation, macVerifyMappedImage, macVerifyNotRevoked, macVerifySignature, PROBE_EXPORT,
} from './macpolicy.js';
import { nativeAddon } from './native.js';
import { macStatusDescriptions } from './status.js';
import { statusFromMode, type FileStatus } from './unixpath.js';

/** lstat's errno for a path whose existence is only being probed; 0 if it exists. */
export function unixProbe(path: string): number {
  try {
    lstatSync(path);
    return 0;
  } catch (error) {
    return errnoOf(error);
  }
}

/** The positive errno a failed fs call reported, or -1 when it carries none. */
export function errnoOf(error: unknown): number {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return (code !== undefined ? (constants.errno as Record<string, number>)[code] : undefined) ?? -1;
}

/** lstat, plus who the path's extended ACL lets change it. */
export function lstatStatus(path: string): FileStatus {
  let status: FileStatus;
  try {
    const stat = lstatSync(path);
    status = statusFromMode(stat.uid, stat.gid, stat.mode);
  } catch (error) {
    throw new UntrustedError(`lstat('${path}') failed with errno ${errnoOf(error)}.`, { cause: error });
  }
  const grants = nativeAddon().aclWriteGrants!(path);
  if (typeof grants === 'number') {
    throw new UntrustedError(`Could not read the access control list of '${path}' (errno ${grants}); refusing to load the HkdfGuard native library from a location whose writers can't be told.`);
  }
  return { ...status, aclWriteGrants: grants };
}

/**
 * Verifies and loads the macOS native library (see macpolicy.ts): the system install, or - only
 * when `allowUserInstall` (allowMacUserInstall) - the per-user one.
 */
export function loadDarwinLibrary(allowUserInstall: boolean): BoundNativeLibrary {
  // First, before this package's add-on is loaded.
  macRefuseShadowing(process.env);
  const native = nativeAddon();
  macRequireSupportedPlatform(process.arch, native.productVersion!());

  // The home folder from the account database, never $HOME: whoever sets the environment must not
  // choose where the library is loaded from.
  const { path, isSystem } = macChoosePath(unixProbe, macHomeFromAccount(native.accountHome!()), allowUserInstall);
  macVerifyLocation(path, lstatStatus, isSystem ? [0] : [0, process.geteuid!()]);
  macVerifySignature(path, native.checkCodeSignature!);
  macVerifyNotRevoked(path, (file, requirement) => native.checkCodeSignature!(file, requirement, true));
  const start = readStart(path);
  const image = macRequireMinimumVersion(path, start);
  const version = macFormatVersion(image.version);
  macRequireTrustedDependencies(path, image.dependencies, native.inSharedCache!);

  // dyld may still map a different file, or slice, than was verified, so the loaded image is checked
  // and, if it isn't the verified one, unloaded.
  let handle;
  try {
    handle = native.load(path);
  } catch (error) {
    throw new UntrustedError(`'${path}' passed verification but could not be loaded: ${(error as Error).message}`, { cause: error });
  }
  try {
    macVerifyLoadedImage(path, native.symbolImagePath!(handle, PROBE_EXPORT));
    macVerifyMappedImage(path, image, native.mappedLoadCommands!(handle, PROBE_EXPORT, MAC_VERSION_READ_LIMIT), native.loadedImageNames!());
    return BoundNativeLibrary.bind(native, handle, path, version, macStatusDescriptions);
  } catch (error) {
    native.unload(handle);
    throw error;
  }
}

/** Up to MAC_VERSION_READ_LIMIT bytes from the start of the verified file, for its version. */
function readStart(path: string): Uint8Array {
  let fd: number;
  try {
    fd = openSync(path, 'r');
  } catch (error) {
    throw new UntrustedError(`could not open '${path}' to read its version (errno ${errnoOf(error)}).`, { cause: error });
  }
  try {
    const buffer = new Uint8Array(MAC_VERSION_READ_LIMIT);
    let total = 0;
    for (;;) {
      const read = readSync(fd, buffer, total, buffer.length - total, null);
      if (read === 0) break;
      total += read;
      if (total === buffer.length) break;
    }
    return buffer.subarray(0, total);
  } finally {
    closeSync(fd);
  }
}

