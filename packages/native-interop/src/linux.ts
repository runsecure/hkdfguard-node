import { spawnSync } from 'node:child_process';
import { lstatSync, readFileSync, readlinkSync } from 'node:fs';
import { errnoOf, unixProbe } from './darwin.js';
import { elfReadInterpreterFile, elfReadNeededFile, elfReadSearchPathsFile, elfReadVersionNoteFile, type ElfSearchPaths } from './elf.js';
import { UntrustedError } from './errors.js';
import { BoundNativeLibrary } from './library.js';
import {
  linuxCandidatePaths, linuxChoosePath, linuxListingEnvironment, linuxParseListing, linuxReadEnvironment, linuxResolveTrusted,
  linuxVerifyDependencies, linuxVerifyPreloaded, linuxVerifyEnvironment, linuxVerifyExecutableSearchPath, linuxVerifyListing, linuxVerifyLoadedImage,
  linuxStartupEnvironment, LINUX_STARTUP_ENVIRONMENT, linuxPackagePaths, linuxPackageVersion, linuxRequireMinimumVersion,
  linuxRequireStatedVersion,
} from './linuxpolicy.js';
import { PROBE_EXPORT } from './macpolicy.js';
import { nativeAddon } from './native.js';
import { linuxStatusDescriptions } from './status.js';
import { ENOENT, ENOTDIR, FileType, statusFromMode, type FileStatus } from './unixpath.js';

/** lstat without following links; undefined when nothing is there, an error for anything else (EACCES). */
export function linuxStatus(path: string): FileStatus | undefined {
  try {
    const stat = lstatSync(path);
    return statusFromMode(stat.uid, stat.gid, stat.mode);
  } catch (error) {
    const errno = errnoOf(error);
    if (errno === ENOENT || errno === ENOTDIR) return undefined;
    throw new UntrustedError(`lstat('${path}') failed with errno ${errno}.`, { cause: error });
  }
}

export function linuxReadLink(path: string): string | undefined {
  try {
    return readlinkSync(path);
  } catch {
    return undefined;
  }
}

/** Resolves `path` to a regular file, failing unless it passes the path checks. */
export function linuxTrustedFile(path: string): string {
  return linuxResolveTrusted(path, FileType.Regular, linuxStatus, linuxReadLink)!;
}

/** Bounds a package manager's answer, in milliseconds: it reads its own database. */
const LINUX_PACKAGE_QUERY_TIMEOUT_MS = 30_000;

/**
 * Runs a package manager - never through a shell, with an environment of its own, and only from a
 * path that passes the path checks - and returns what it printed; undefined when it isn't installed,
 * fails, or doesn't answer in time. A package manager somewhere untrusted refuses the load.
 */
export function linuxQueryPackages(program: string, args: readonly string[]): string | undefined {
  if (linuxStatus(program) === undefined) return undefined;
  const result = spawnSync(linuxTrustedFile(program), [...args], {
    // Never this process's environment: no PATH, no options from it. HOME names nothing, and the
    // working directory is /, so no file of this account's - rpm's ~/.rpmmacros and ~/.rpmrc, or
    // ~/.config/rpm/macros - can change the database it reads (security review L32).
    env: { LC_ALL: 'C', HOME: '/nonexistent' },
    cwd: '/',
    shell: false,
    stdio: ['ignore', 'pipe', 'ignore'],
    encoding: 'utf8',
    timeout: LINUX_PACKAGE_QUERY_TIMEOUT_MS,
    killSignal: 'SIGKILL',
    maxBuffer: LINUX_LISTING_MAX_BYTES,
    windowsHide: true,
  });
  return result.error === undefined && result.status === 0 ? result.stdout : undefined;
}

/** Bounds the dynamic linker's list run, in milliseconds: it only maps files and reads headers. */
const LINUX_LISTING_TIMEOUT_MS = 30_000;
/** Bounds what the list run may print; a real listing is a few kilobytes. */
const LINUX_LISTING_MAX_BYTES = 1 << 20;

/**
 * Runs `interpreter --list library` - never through a shell - with exactly `environment`, and
 * returns what it printed. A run that fails, is killed or times out refuses the load.
 */
export function linuxListDependencies(interpreter: string, library: string, environment: Readonly<Record<string, string>>): string {
  const result = spawnSync(interpreter, ['--list', library], {
    env: { ...environment }, // never undefined, which would mean "inherit this process's environment"
    cwd: '/',
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
    timeout: LINUX_LISTING_TIMEOUT_MS,
    killSignal: 'SIGKILL',
    maxBuffer: LINUX_LISTING_MAX_BYTES,
    windowsHide: true,
  });
  if ((result.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT') {
    throw new UntrustedError(`The dynamic linker did not say within ${LINUX_LISTING_TIMEOUT_MS / 1000} s what '${library}' would load; refusing to load it.`, { cause: result.error });
  }
  if (result.error !== undefined || result.status !== 0) {
    const how = result.error !== undefined ? result.error.message : result.signal !== null ? `killed by ${result.signal}` : `exit status ${result.status}`;
    throw new UntrustedError(`The dynamic linker could not say what '${library}' would load (${how}: ${(result.stderr ?? '').trim()}); refusing to load it.`, { cause: result.error });
  }
  return result.stdout;
}

/**
 * Asks this process's own dynamic linker, in list mode, where it would find everything `library`
 * pulls in, and requires each of those files to pass the path checks - before dlopen, so nothing
 * that would fail them ever runs here (see linuxpolicy.ts, check 4). `initialEnvironment` is
 * /proc/self/environ's block.
 */
export function linuxVerifyBeforeLoading(library: string, initialEnvironment: Uint8Array): void {
  let interpreter: string | undefined;
  try {
    interpreter = elfReadInterpreterFile('/proc/self/exe');
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new UntrustedError(`Could not read which dynamic linker this process runs under: ${reason}`, { cause: error });
  }
  if (interpreter === undefined) {
    throw new UntrustedError(`This process has no dynamic linker (a statically linked executable), so it can't be asked what '${library}' would load; refusing to load it.`);
  }
  let trustedInterpreter: string;
  try {
    trustedInterpreter = linuxTrustedFile(interpreter);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new UntrustedError(`This process's dynamic linker '${interpreter}' is not trusted, so it can't be asked what '${library}' would load: ${reason}`, { cause: error });
  }

  const output = linuxListDependencies(trustedInterpreter, library, linuxListingEnvironment(initialEnvironment));
  linuxVerifyListing(library, linuxParseListing(library, output), linuxTrustedFile);
}

/** This process's executable - its real path - and the library search paths it carries. One that can't be read refuses the load. */
export function linuxExecutableSearchPaths(): { executable: string; searchPaths: ElfSearchPaths } {
  try {
    return { executable: readlinkSync('/proc/self/exe'), searchPaths: elfReadSearchPathsFile('/proc/self/exe') };
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new UntrustedError(`Could not read this process's executable's library search path: ${reason}`, { cause: error });
  }
}

/**
 * The version of the library at `path` (found at `found`), major.minor.patch: the one it states
 * itself, or, for a release too old to, its package's. One that is too old or can't be told is refused.
 */
export function linuxVerifyVersion(path: string, found: string): string {
  let stated: string | undefined;
  try {
    stated = elfReadVersionNoteFile(path);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new UntrustedError(`Could not read the version '${path}' states: ${reason}`, { cause: error });
  }
  if (stated !== undefined) return linuxRequireStatedVersion(path, stated);

  const queried = linuxPackagePaths(path, found, (folder) => {
    try {
      return linuxResolveTrusted(folder, FileType.Directory, linuxStatus, linuxReadLink, true);
    } catch {
      return undefined; // not a trusted folder: no alias
    }
  });
  return linuxRequireMinimumVersion(path, linuxPackageVersion(queried, linuxQueryPackages));
}

/** Verifies and loads the Linux native library (see linuxpolicy.ts). */
export function loadLinuxLibrary(): BoundNativeLibrary {
  const native = nativeAddon();
  const found = linuxChoosePath(linuxCandidatePaths(process.arch), unixProbe);
  const path = linuxTrustedFile(found);
  const version = linuxVerifyVersion(path, found);

  const initial = linuxStartupEnvironment(() => readFileSync(LINUX_STARTUP_ENVIRONMENT));
  const environment = linuxReadEnvironment(process.env, initial);
  const trustedOrMissing = (p: string, expected: FileType): void => {
    linuxResolveTrusted(p, expected, linuxStatus, linuxReadLink, true);
  };
  linuxVerifyEnvironment(environment, trustedOrMissing);
  const { executable, searchPaths } = linuxExecutableSearchPaths();
  linuxVerifyExecutableSearchPath(executable, searchPaths, trustedOrMissing);
  linuxVerifyBeforeLoading(path, initial);

  let handle;
  try {
    handle = native.load(path);
  } catch (error) {
    throw new UntrustedError(`'${path}' passed verification but could not be loaded: ${(error as Error).message}`, { cause: error });
  }
  try {
    const loaded = native.symbolImagePath!(handle, PROBE_EXPORT);
    linuxVerifyLoadedImage(path, loaded === null ? null : linuxTrustedFile(loaded));
    linuxVerifyDependencies(path, elfReadNeededFile, (soname) => native.loadedPath!(soname), linuxTrustedFile);
    linuxVerifyPreloaded(environment, (soname) => native.loadedPath!(soname), linuxTrustedFile);
    return BoundNativeLibrary.bind(native, handle, path, version, linuxStatusDescriptions);
  } catch (error) {
    native.unload(handle);
    throw error;
  }
}
