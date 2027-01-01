import type { ElfSearchPaths } from './elf.js';
import { NotInstalledError, UnsupportedPlatformError, UntrustedError } from './errors.js';
import { PROBE_EXPORT } from './macpolicy.js';
import { ENOENT, ENOTDIR, FileType, PERM_GROUP_WRITE, PERM_OTHER_WRITE, type FileStatus } from './unixpath.js';

/*
 * The Linux loader's decisions, kept free of system calls (they are passed in) so they can be
 * checked against simulated filesystems on any platform. The library receives every plaintext DEK,
 * and the tpm2-tss library it loads every ECDH shared secret, so loading an impostor of either
 * would hand over every key:
 *
 *  1. Location. The file the libhkdfguard1 package installs: the Debian multiarch directory if it is
 *     there, otherwise /usr/lib64. Only "nothing is there" moves on; a path that can't be examined
 *     is refused.
 *  2. Path integrity. Every directory walked through, every symbolic link followed, and the file
 *     itself must be owned by root, and no directory or file may be writable by group or others.
 *  3. Environment. Every location LD_LIBRARY_PATH, LD_PRELOAD or LD_AUDIT names must pass the same
 *     path checks (an LD_AUDIT entry must be a full path; a bare name is refused), in both the environment the process started with and the current one; and
 *     LD_PROFILE and LD_DYNAMIC_WEAK, which change how the linker binds the library's symbols and
 *     have no use in production, must be unset. The environment the process started with is
 *     /proc/self/environ; if that can't be read, the load is refused, since the current environment
 *     may no longer show what the linker read at startup. The executable's own DT_RPATH, which the
 *     linker searches first for everything loaded into the process, must pass the same checks; the
 *     list run in check 4 can't see it, since it runs without the executable.
 *  4. What would be loaded. Before dlopen, the process's own dynamic linker is asked, in list mode
 *     (ld.so --list, the mechanism ldd uses), where it would find every object the library pulls
 *     in, under the LD_LIBRARY_PATH, LD_PRELOAD and GLIBC_TUNABLES the process started with (the
 *     tunables can choose which hardware-capability subdirectories are searched). List mode resolves
 *     exactly as dlopen would - RUNPATH, ld.so.cache and all - but runs none of the libraries'
 *     code, so every path it reports must pass the path checks before any of it can run here. A
 *     name it can't find refuses the load.
 *  5. What was loaded. After dlopen, dladdr must place the export in the verified file, and every
 *     object in its dependency closure must be bound to a file that passes the path checks. This
 *     catches what list mode can't see: a dependency name the process had already bound to some
 *     other object before the library was loaded.
 *
 *  6. Version. The library must be at least LINUX_MINIMUM_LIBRARY_VERSION, so an older genuine
 *     release - one with a problem since fixed - isn't loaded. From 0.9.5 on it states its version in
 *     an ELF note, read from the verified file before loading it, however it was installed: by a
 *     package, from the container overlay image, or from the tarball. That is the file's word about
 *     itself, not proof; the path checks are what stop anyone but root from replacing the file. For an
 *     older library, which has no note, the package manager that owns the file is asked (dpkg-query,
 *     else rpm, each run from a path that passes the path checks, with an environment of its own). A
 *     library with neither, or whose version can't be read, is refused. So is one without a note whose
 *     package is recorded at 0.9.5 or later: that release's file has one, so this isn't it.
 *
 * The library is not content-pinned: path integrity is what the loader enforces. A release's
 * authenticity is the installer's to verify - its build-provenance attestation before installing,
 * dpkg --verify or rpm -V after - which the README and getting-started guide make a required
 * production step.
 */

export const LINUX_FILE_NAME = 'libhkdfguard.so.1';
export const LINUX_LIB64_DIRECTORY = '/usr/lib64';
export const LINUX_MAX_SYMBOLIC_LINKS = 40;

/** The dynamic-linker variables that decide where, or what, it loads. */
export const ENV_LIBRARY_PATH = 'LD_LIBRARY_PATH';
export const ENV_PRELOAD = 'LD_PRELOAD';
export const ENV_AUDIT = 'LD_AUDIT';
/** Settings the linker reads at startup that decide which subdirectories it searches; passed to its list mode as they are. */
export const ENV_TUNABLES = 'GLIBC_TUNABLES';
/** Where the kernel shows the environment the process started with. */
export const LINUX_STARTUP_ENVIRONMENT = '/proc/self/environ';
/** Variables that change how the linker binds symbols, refused whatever their value: nothing in production sets them. */
export const LINUX_REFUSED_VARIABLES: readonly string[] = ['LD_PROFILE', 'LD_DYNAMIC_WEAK'];

/**
 * The oldest Linux native library package this loader accepts ([major, minor, patch]): 0.9.4, as on
 * Windows and macOS. Raise it when a release fixes a security issue. A development build that
 * reports 0.9.4 but lacks the wrapped-key functions is told apart by its exports (NativeCapabilities).
 */
export const LINUX_MINIMUM_LIBRARY_VERSION: readonly [number, number, number] = [0, 9, 4];
/** The first release whose library states its own version. */
export const LINUX_FIRST_VERSION_WITH_NOTE: readonly [number, number, number] = [0, 9, 5];
/** The package managers asked which package owns the library, at the only paths they are run from. */
export const LINUX_DPKG_QUERY = '/usr/bin/dpkg-query';
export const LINUX_RPM = '/usr/bin/rpm';

/** Runs a package manager, resolving to what it printed, or undefined if it isn't installed or failed. */
export type PackageQuery = (program: string, args: readonly string[]) => string | undefined;

/** A Debian package name, with an optional architecture qualifier - all dpkg-query may be given back. */
const DEB_PACKAGE = /^[a-z0-9][a-z0-9+.-]{1,127}(?::[a-z0-9-]{1,32})?$/;

/**
 * The upstream version of a package version, as [major, minor, patch]: [0, 9, 2] for "0.9.2",
 * "0.9.2-1", "1:0.9.2-1ubuntu1" (a Debian epoch and revision) and "0.9.2~rc1"; undefined when it
 * doesn't start with three numbers.
 */
export function linuxParsePackageVersion(text: string): [number, number, number] | undefined {
  const match = /^(?:[0-9]{1,9}:)?([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(?![0-9.])/.exec(text.trim());
  return match === null ? undefined : [Number(match[1]), Number(match[2]), Number(match[3])];
}

/** Whether a package version is a pre-release of its three numbers: "0.9.5~rc1", which sorts before "0.9.5". */
function isPackagePrerelease(text: string): boolean {
  return /^(?:[0-9]+:)?[0-9]+\.[0-9]+\.[0-9]+~/.test(text.trim());
}

/** Whether `version` sorts before `other`: a pre-release sorts before the release it names. */
function isOlder(version: readonly number[], prerelease: boolean, other: readonly number[]): boolean {
  const order = version.findIndex((part, i) => part !== other[i]);
  return order === -1 ? prerelease : version[order]! < other[order]!;
}

/**
 * The version in the library's note, as Cargo writes it: major.minor.patch and optionally "-" and a
 * pre-release. Unlike a package's version, it has no epoch or revision, and "-" starts a
 * pre-release. Undefined for anything else.
 */
export function linuxParseStatedVersion(text: string): { version: [number, number, number]; prerelease: boolean } | undefined {
  const match = /^([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$/.exec(text);
  if (match === null) return undefined;
  const version: [number, number, number] = [Number(match[1]), Number(match[2]), Number(match[3])];
  return version.some((part) => part > 0xffff) ? undefined : { version, prerelease: match[4] !== undefined };
}

/**
 * Refuses the library at `path` unless `text`, the version its own note states, is
 * LINUX_MINIMUM_LIBRARY_VERSION or later. Returns it as major.minor.patch.
 */
export function linuxRequireStatedVersion(path: string, text: string): string {
  const minimum = LINUX_MINIMUM_LIBRARY_VERSION.join('.');
  const stated = linuxParseStatedVersion(text);
  if (stated === undefined) {
    throw new UntrustedError(`'${path}' states a version this package can't read, ${JSON.stringify(text.slice(0, 64))} (expected major.minor.patch), `
      + `so it can't be shown to be version ${minimum} or later.`);
  }
  if (isOlder(stated.version, stated.prerelease, LINUX_MINIMUM_LIBRARY_VERSION)) {
    throw new UntrustedError(`'${path}' is HkdfGuard native library version ${text}, older than the minimum this package accepts `
      + `(${minimum}); install a current release.`);
  }
  return stated.version.join('.');
}

/**
 * The paths a package manager may have recorded the library under, in the order asked: its resolved
 * path; the path it was found at, when that is a link; and, where /usr is merged, the same file
 * under /lib or /lib64 - dpkg records a file by the path its package shipped it at, which for an
 * older package is /lib/... though the file is in /usr/lib. That alias is added only when
 * `resolveDirectory` (a folder's resolved, trusted path, or undefined) shows its folder to be the
 * very folder the library is in, so it can never name a different file.
 */
export function linuxPackagePaths(resolved: string, found: string, resolveDirectory: (path: string) => string | undefined): string[] {
  const paths = resolved === found ? [resolved] : [resolved, found];
  const folder = linuxParentOf(resolved);
  if (folder.startsWith('/usr/lib')) {
    const alias = folder.slice('/usr'.length);
    if (resolveDirectory(alias) === folder) paths.push(`${alias}${resolved.slice(folder.length)}`);
  }
  return paths;
}

/**
 * The version of the installed package that owns one of `paths` - the library's resolved path, and
 * the path it was found at when that is a link - as the package manager prints it; undefined when
 * no package manager owns any of them. dpkg-query is asked first, then rpm; `query` runs one.
 */
export function linuxPackageVersion(paths: readonly string[], query: PackageQuery): string | undefined {
  for (const path of paths) {
    // "libhkdfguard1:amd64: /usr/lib/x86_64-linux-gnu/libhkdfguard.so.1"; a diversion's line doesn't end that way.
    const owners = query(LINUX_DPKG_QUERY, ['--search', path]);
    const line = owners?.split('\n').find((l) => l.endsWith(`: ${path}`));
    const owner = line?.slice(0, -`: ${path}`.length);
    if (owner !== undefined && DEB_PACKAGE.test(owner)) {
      // "ii  0.9.2-1": wanted and fully installed, then its version.
      const shown = query(LINUX_DPKG_QUERY, ['--show', '--showformat=${db:Status-Abbrev} ${Version}', owner])?.trim();
      if (shown?.startsWith('ii ')) return shown.slice(3).trim();
    }
  }
  for (const path of paths) {
    const shown = query(LINUX_RPM, ['--query', '--file', '--queryformat', '%{VERSION}\\n', path])?.trim();
    if (shown !== undefined && shown !== '' && !shown.includes('\n')) return shown;
  }
  return undefined;
}

/**
 * Refuses a library that has no version note and whose package version - as {@link linuxPackageVersion}
 * found it, or undefined - is unknown, unreadable, below LINUX_MINIMUM_LIBRARY_VERSION, or
 * LINUX_FIRST_VERSION_WITH_NOTE or later. Returns the version as major.minor.patch.
 */
export function linuxRequireMinimumVersion(path: string, packageVersion: string | undefined): string {
  const minimum = LINUX_MINIMUM_LIBRARY_VERSION.join('.');
  const firstWithNote = LINUX_FIRST_VERSION_WITH_NOTE.join('.');
  if (packageVersion === undefined) {
    throw new UntrustedError(`Could not tell which version of the HkdfGuard native library '${path}' is: it doesn't state its version, as the library `
      + `does from ${firstWithNote} on, and no installed package (dpkg or rpm) owns it. This package loads version ${minimum} or later only; install a `
      + `current libhkdfguard1 package (hkdfguard-libs on RPM distributions), or the library from a current release's overlay image or tarball.`);
  }
  const version = linuxParsePackageVersion(packageVersion);
  if (version === undefined) {
    throw new UntrustedError(`The package that installed the HkdfGuard native library '${path}' has version '${packageVersion.slice(0, 64)}', which `
      + `this loader can't read; it loads version ${minimum} or later only.`);
  }
  const prerelease = isPackagePrerelease(packageVersion);
  if (isOlder(version, prerelease, LINUX_MINIMUM_LIBRARY_VERSION)) {
    throw new UntrustedError(`'${path}' is HkdfGuard native library version ${packageVersion.slice(0, 64)}, older than the minimum this package accepts `
      + `(${minimum}); install a current release.`);
  }
  if (!isOlder(version, prerelease, LINUX_FIRST_VERSION_WITH_NOTE)) {
    throw new UntrustedError(`The package that owns the HkdfGuard native library '${path}' is version ${packageVersion.slice(0, 64)}, but the file doesn't `
      + `state its version, as the library does from ${firstWithNote} on: the file is not that package's, and may be older. Reinstall the package.`);
  }
  return version.join('.');
}

/** Where the package may have installed the library for a process of `arch`, in the order tried. */
export function linuxCandidatePaths(arch: string): string[] {
  const triplet = arch === 'x64' ? 'x86_64-linux-gnu' : arch === 'arm64' ? 'aarch64-linux-gnu' : undefined;
  if (triplet === undefined) {
    throw new UnsupportedPlatformError(`The HkdfGuard native library is built for x64 and arm64 Linux only; this process is ${arch}.`);
  }
  return [`/usr/lib/${triplet}/${LINUX_FILE_NAME}`, `${LINUX_LIB64_DIRECTORY}/${LINUX_FILE_NAME}`];
}

/** The first candidate that exists; `probe` is statx's errno (0 if present). */
export function linuxChoosePath(candidates: readonly string[], probe: (path: string) => number): string {
  for (const candidate of candidates) {
    const errno = probe(candidate);
    if (errno === 0) return candidate;
    if (errno !== ENOENT && errno !== ENOTDIR) {
      throw new UntrustedError(`Could not tell whether the HkdfGuard native library '${candidate}' exists (statx failed with errno ${errno}); refusing to guess or to fall back to another location.`);
    }
  }
  throw new NotInstalledError(`The HkdfGuard native library is not installed. Install the libhkdfguard1 package (hkdfguard-libs on RPM distributions); it is loaded only from ${candidates.map((c) => `'${c}'`).join(' or ')}.`);
}

/** lstat-style status of a path, or undefined when nothing is there; throws for any other failure. */
export type StatusFunction = (path: string) => FileStatus | undefined;
/** A symbolic link's stored target, or undefined if it can't be read. */
export type ReadLinkFunction = (path: string) => string | undefined;

function requireRootControlled(path: string, status: FileStatus): void {
  if (status.uid !== 0) {
    throw new UntrustedError(`'${path}' is owned by uid ${status.uid}; the HkdfGuard native library and its dependencies are only trusted in locations owned by root.`);
  }
  if ((status.perm & (PERM_GROUP_WRITE | PERM_OTHER_WRITE)) !== 0) {
    throw new UntrustedError(`'${path}' is writable by its group or by every user; the HkdfGuard native library and its dependencies are only trusted in locations only root can modify.`);
  }
}

export function linuxParentOf(path: string): string {
  const slash = path.lastIndexOf('/');
  return slash <= 0 ? '/' : path.slice(0, slash);
}

/**
 * Resolves `path` the way the kernel would, checking everything it passes through: every directory
 * and the final object must be root-owned and writable by neither group nor others, and every
 * symbolic link root-owned (its target is then resolved and checked in turn). Returns the resolved
 * path, free of symbolic links - or undefined, when `allowMissing` and a component is missing
 * (everything up to it was checked, so only root could create what is missing).
 */
export function linuxResolveTrusted(path: string, expected: FileType, getStatus: StatusFunction, readLink: ReadLinkFunction, allowMissing = false): string | undefined {
  if (!path.startsWith('/')) {
    throw new UntrustedError(`'${path}' is not an absolute path; the HkdfGuard native library and its dependencies are only trusted at absolute paths.`);
  }
  const root = getStatus('/');
  if (root === undefined) {
    throw new UntrustedError("'/' could not be examined.");
  }
  requireRootControlled('/', root);

  const pending = path.split('/').reverse(); // a stack: the next component is last
  let resolved = '/';
  let resolvedType = FileType.Directory;
  let linksFollowed = 0;

  while (pending.length > 0) {
    const name = pending.pop()!;
    if (name === '' || name === '.') continue;
    if (resolvedType !== FileType.Directory) {
      throw new UntrustedError(`'${path}' runs through '${resolved}', which is not a directory.`);
    }
    if (name === '..') {
      resolved = linuxParentOf(resolved); // resolved has no symbolic links, so its parent is lexical
      continue;
    }

    const candidate = resolved === '/' ? `/${name}` : `${resolved}/${name}`;
    const status = getStatus(candidate);
    if (status === undefined) {
      if (allowMissing) return undefined;
      throw new UntrustedError(`'${candidate}' does not exist (resolving '${path}').`);
    }

    if (status.type === FileType.Symlink) {
      if (status.uid !== 0) {
        throw new UntrustedError(`'${candidate}' is a symbolic link owned by uid ${status.uid}; only links owned by root are followed (resolving '${path}').`);
      }
      if (++linksFollowed > LINUX_MAX_SYMBOLIC_LINKS) {
        throw new UntrustedError(`'${path}' follows more than ${LINUX_MAX_SYMBOLIC_LINKS} symbolic links.`);
      }
      const target = readLink(candidate);
      if (target === undefined) {
        throw new UntrustedError(`'${candidate}' could not be read as a symbolic link.`);
      }
      if (target.startsWith('/')) resolved = '/';
      pending.push(...target.split('/').reverse());
      continue;
    }

    requireRootControlled(candidate, status);
    resolved = candidate;
    resolvedType = status.type;
  }

  if (resolvedType !== expected) {
    throw new UntrustedError(`'${path}' resolves to '${resolved}', which is a ${resolvedType}, not a ${expected}.`);
  }
  return resolved;
}

/**
 * The environment the process started with: /proc/self/environ's NUL-separated block (`read`
 * reads it), which is where the dynamic linker took its variables from. If it can't be read the
 * load is refused. The current environment can't stand in for it: anything that has run in this
 * process may have changed or removed an LD_LIBRARY_PATH or LD_PRELOAD the linker is still acting
 * on, and those locations would then go unchecked.
 */
export function linuxStartupEnvironment(read: () => Uint8Array): Uint8Array {
  try {
    return read();
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new UntrustedError(`Could not read the environment this process started with (${LINUX_STARTUP_ENVIRONMENT}: ${reason}), so where its `
      + "dynamic linker loads from can't be checked; refusing to load the HkdfGuard native library. /proc must be mounted and this process "
      + 'able to read its own entries there, which a process that has made itself non-dumpable may not be.', { cause: error });
  }
}

/**
 * The values `names` have in an environment block (/proc/self/environ's NUL-separated bytes), in
 * order, each decoded as strict UTF-8. Only those variables are decoded: a value the dynamic linker
 * reads as bytes, decoded lossily, would be checked as a different path - one that usually doesn't
 * exist, and so passes - so one that isn't valid UTF-8 refuses, naming the variable but never
 * quoting it. Every other variable is skipped without being decoded.
 */
function environmentValues(initialEnvironment: Uint8Array, names: readonly string[]): [string, string][] {
  const strict = new TextDecoder('utf-8', { fatal: true });
  const found: [string, string][] = [];
  let start = 0;
  while (start < initialEnvironment.length) {
    let end = initialEnvironment.indexOf(0, start);
    if (end < 0) end = initialEnvironment.length;
    const entry = initialEnvironment.subarray(start, end);
    start = end + 1;
    const equals = entry.indexOf(0x3d); // '='
    if (equals <= 0) continue;
    // Every name wanted is ASCII, so a byte-for-byte comparison is exact.
    const name = names.find((n) => n.length === equals && n.split('').every((c, i) => c.charCodeAt(0) === entry[i]));
    if (name === undefined) continue;
    try {
      found.push([name, strict.decode(entry.subarray(equals + 1))]);
    } catch (error) {
      throw new UntrustedError(`${name}, as this process started with it, is not valid UTF-8, so where it makes the dynamic linker look `
        + `can't be checked; refusing to load the HkdfGuard native library. Unset ${name}, or give it a UTF-8 value.`, { cause: error });
    }
  }
  return found;
}

/**
 * Every value each dynamic-linker variable has had: in the environment the process started with
 * (`initialEnvironment`, /proc/self/environ's NUL-separated block) and in the current one.
 */
export function linuxReadEnvironment(current: Readonly<Record<string, string | undefined>>, initialEnvironment: Uint8Array): Map<string, string[]> {
  const names = [ENV_LIBRARY_PATH, ENV_PRELOAD, ENV_AUDIT, ...LINUX_REFUSED_VARIABLES];
  const values = new Map(names.map((n) => [n, [] as string[]]));
  for (const [name, value] of environmentValues(initialEnvironment, names)) values.get(name)!.push(value);
  for (const name of names) {
    const value = current[name];
    if (value !== undefined && !values.get(name)!.includes(value)) values.get(name)!.push(value);
  }
  return values;
}

function untrustedVariable(variable: string, value: string, what: string): UntrustedError {
  return new UntrustedError(`${variable} ('${value}') contains ${what}; the dynamic linker could load the HkdfGuard native library's dependencies from there. Refusing to load it.`);
}

function verifyVariableLocation(variable: string, value: string, entry: string, expected: FileType, resolveTrusted: (path: string, expected: FileType) => void): void {
  if (entry.includes('$')) {
    throw untrustedVariable(variable, value, `'${entry}', which uses a dynamic string token ($ORIGIN, $LIB or $PLATFORM) that can't be checked in advance`);
  }
  if (!entry.startsWith('/')) {
    throw untrustedVariable(variable, value, `'${entry}', which is relative to the working directory`);
  }
  try {
    resolveTrusted(entry, expected);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new UntrustedError(`${variable} ('${value}') names '${entry}', which the dynamic linker could load the HkdfGuard native library's dependencies from: ${reason} Remove it from ${variable}, or make it a location only root can modify.`, { cause: error });
  }
}

/** Requires every location the dynamic-linker variables could make it load from to pass the path checks. */
export function linuxVerifyEnvironment(environment: ReadonlyMap<string, readonly string[]>, resolveTrusted: (path: string, expected: FileType) => void): void {
  for (const variable of LINUX_REFUSED_VARIABLES) {
    const value = (environment.get(variable) ?? []).find((v) => v !== '');
    if (value !== undefined) {
      throw new UntrustedError(`${variable} is set ('${value}'), which changes how the dynamic linker binds the HkdfGuard native library's `
        + `symbols; refusing to load it. Unset ${variable}.`);
    }
  }
  // An empty LD_LIBRARY_PATH is ignored; an empty entry within one is the working directory.
  for (const value of environment.get(ENV_LIBRARY_PATH) ?? []) {
    if (value === '') continue;
    for (const entry of value.split(/[:;]/)) {
      if (entry === '') throw untrustedVariable(ENV_LIBRARY_PATH, value, 'an empty entry, which means the working directory');
      verifyVariableLocation(ENV_LIBRARY_PATH, value, entry, FileType.Directory, resolveTrusted);
    }
  }
  // Objects to preload or audit: separated by spaces or colons (LD_PRELOAD), or colons (LD_AUDIT). A
  // bare name can't be checked here - the linker searched for it at startup, in places (the
  // executable's own RUNPATH among them) this can't reproduce. Where each preloaded one was found
  // is checked once the library is loaded (linuxVerifyPreloaded); an audit module lives in a
  // namespace of its own, which that check can't see, so a bare-name one is refused here.
  for (const [variable, separators] of [[ENV_PRELOAD, /[ :]/], [ENV_AUDIT, /:/]] as const) {
    for (const value of environment.get(variable) ?? []) {
      for (const entry of value.split(separators)) {
        if (entry === '') continue;
        if (entry.includes('/') || entry.includes('$')) {
          verifyVariableLocation(variable, value, entry, FileType.Regular, resolveTrusted);
        } else if (variable === ENV_AUDIT) {
          throw untrustedVariable(variable, value, `'${entry}', a bare name whose location can't be checked; name the audit module by its full path`);
        }
      }
    }
  }
}

/**
 * Requires every folder on the executable's DT_RPATH to pass the path checks: the dynamic linker
 * searches it, before LD_LIBRARY_PATH, for the dependencies of every library loaded into the process,
 * and list mode, which runs without the executable, doesn't. A DT_RUNPATH is only for the
 * executable's own dependencies, and makes the linker ignore its DT_RPATH. A folder that doesn't
 * exist is allowed where only root could create it. `executable` is its real path, whose folder
 * $ORIGIN stands for.
 */
export function linuxVerifyExecutableSearchPath(executable: string, { rpath, runpath }: ElfSearchPaths,
  resolveTrusted: (path: string, expected: FileType) => void): void {
  if (runpath !== undefined || rpath === undefined || rpath === '') return;
  const what = `The executable '${executable}' has a library search path (DT_RPATH '${rpath}')`;
  const origin = linuxParentOf(executable);
  for (const raw of rpath.split(':')) {
    // Replaced through a function: a folder's name may hold what a replacement string gives a meaning.
    const entry = raw.replaceAll('${ORIGIN}', () => origin).replaceAll('$ORIGIN', () => origin);
    const problem = entry === '' ? 'an empty entry, which means the working directory'
      : entry.includes('$') ? `'${raw}', which uses a dynamic string token ($LIB or $PLATFORM) that can't be checked in advance`
        : !entry.startsWith('/') ? `'${raw}', which is relative to the working directory`
          : undefined;
    if (problem !== undefined) {
      throw new UntrustedError(`${what} with ${problem}; the dynamic linker could load the HkdfGuard native library's dependencies from there. Refusing to load it.`);
    }
    try {
      resolveTrusted(entry, FileType.Directory);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new UntrustedError(`${what} naming '${entry}', which the dynamic linker could load the HkdfGuard native library's dependencies from: ${reason} Make it a location only root can modify.`, { cause: error });
    }
  }
}

/**
 * The whole environment the dynamic linker's list mode runs with: the LD_LIBRARY_PATH, LD_PRELOAD
 * and GLIBC_TUNABLES the process started with (`initialEnvironment`, /proc/self/environ's block) -
 * what dlopen itself uses, since the linker reads them once at startup - and nothing else: never
 * the current environment's values, which the linker isn't using. LD_AUDIT is left out: an audit
 * module is code the list run would execute, and its locations were already checked before this
 * runs.
 */
export function linuxListingEnvironment(initialEnvironment: Uint8Array): Record<string, string> {
  const environment: Record<string, string> = {};
  const names = [ENV_LIBRARY_PATH, ENV_PRELOAD, ENV_TUNABLES];
  for (const [name, value] of environmentValues(initialEnvironment, names)) environment[name] = value;
  return environment;
}

/**
 * Whether `line` (trimmed) is exactly "(0x<hex digits>)": the first entry glibc's aarch64 list mode
 * prints with no name - the listed object itself, which is the library being checked, not something
 * more to load. Anything else in that shape ("(0x)", a non-hex digit, text after it) is not.
 */
function isNamelessEntry(line: string): boolean {
  return /^\(0x[0-9A-Fa-f]+\)$/.test(line);
}

/**
 * Every file path in the output of the dynamic linker's list mode, in order. Its lines are
 * "\tname => /path (0xaddress)", "\t/path (0xaddress)" (the linker itself and preloaded objects),
 * "\tname (0xaddress)" (the vDSO, which has no file) and, on arm64, a first "\t (0xaddress)" with no
 * name at all (the listed object itself, skipped). A name it couldn't find ("=> not found"), or any
 * line in another form, refuses: what can't be read can't be checked.
 */
export function linuxParseListing(library: string, output: string): string[] {
  const paths: string[] = [];
  for (const raw of output.split('\n')) {
    const line = raw.trim();
    if (line === '' || isNamelessEntry(line)) continue;
    if (line.endsWith(' => not found')) {
      throw new UntrustedError(`The dynamic linker can't find '${line.slice(0, -' => not found'.length)}', which '${library}' needs; refusing to load it.`);
    }
    const open = line.lastIndexOf(' (0x');
    if (open < 0 || !line.endsWith(')')) {
      throw new UntrustedError(`The dynamic linker's list of what '${library}' would load has a line this loader doesn't understand ('${line}'); refusing to load it.`);
    }
    let entry = line.slice(0, open);
    const arrow = entry.indexOf(' => ');
    if (arrow >= 0) entry = entry.slice(arrow + ' => '.length);
    if (!entry.startsWith('/')) {
      if (entry.includes('/') || entry.includes(' ')) {
        throw new UntrustedError(`The dynamic linker would load '${entry}' for '${library}', which is not an absolute path; refusing to load it.`);
      }
      continue; // the vDSO: in the kernel, not a file
    }
    paths.push(entry);
  }
  return paths;
}

/** Requires every path the dynamic linker's list mode reported to pass the path checks (`resolveTrusted`, as linuxTrustedFile). */
export function linuxVerifyListing(library: string, paths: readonly string[], resolveTrusted: (path: string) => string): void {
  for (const path of paths) {
    try {
      resolveTrusted(path);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new UntrustedError(`Loading '${library}' would also load '${path}', which is not trusted; nothing was loaded: ${reason}`, { cause: error });
    }
  }
}

/** Requires that the (resolved) file the dynamic linker reports having loaded is the verified one. */
export function linuxVerifyLoadedImage(expectedPath: string, loadedPath: string | null): void {
  if (loadedPath === null) {
    throw new UntrustedError(`The library loaded for '${expectedPath}' has no '${PROBE_EXPORT}' export, or the dynamic linker cannot say where it came from; it is not the HkdfGuard native library and has been unloaded.`);
  }
  if (loadedPath !== expectedPath) {
    throw new UntrustedError(`The dynamic linker bound '${expectedPath}' to '${loadedPath}', a different file; it has been unloaded and the HkdfGuard native library was not loaded.`);
  }
}

/**
 * Requires each object LD_PRELOAD names without a path (`environment`'s values) and the process
 * has loaded to be a trusted file - where the linker actually found it at startup, which no
 * check before loading can see. A name that isn't loaded (the linker couldn't find it, and only
 * warned) is passed over; a name with a path was checked before loading.
 */
export function linuxVerifyPreloaded(environment: ReadonlyMap<string, readonly string[]>, loadedPathOf: (soname: string) => string | null,
  resolveTrusted: (path: string) => string): void {
  for (const value of environment.get(ENV_PRELOAD) ?? []) {
    for (const name of value.split(/[ :]/)) {
      if (name === '' || name.includes('/') || name.includes('$')) continue;
      const loaded = loadedPathOf(name);
      if (loaded === null) continue;
      try {
        resolveTrusted(loaded);
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        throw new UntrustedError(`${ENV_PRELOAD} names '${name}', which this process loaded from '${loaded}' - not trusted: ${reason} Its code `
          + `shares this process with the HkdfGuard native library, so the library has been unloaded. Preload it from a location only root can modify.`, { cause: error });
      }
    }
  }
}

/**
 * Walks the library's dependency closure - each file's DT_NEEDED names, then theirs - requiring
 * every one to be bound to a trusted file.
 */
export function linuxVerifyDependencies(libraryPath: string, readNeeded: (file: string) => string[],
  loadedPathOf: (soname: string) => string | null, resolveTrusted: (path: string) => string): void {
  const visited = new Set([libraryPath]);
  const queue = [libraryPath];
  while (queue.length > 0) {
    const file = queue.shift()!;
    for (const name of readNeeded(file)) {
      const loaded = loadedPathOf(name);
      if (loaded === null) {
        throw new UntrustedError(`'${file}' depends on '${name}', but no loaded object answers to that name; cannot tell where it came from.`);
      }
      let resolved: string;
      try {
        resolved = resolveTrusted(loaded);
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        throw new UntrustedError(`The HkdfGuard native library's dependency '${name}' (needed by '${file}') was loaded from '${loaded}', which is not trusted: ${reason}`, { cause: error });
      }
      if (!visited.has(resolved)) {
        visited.add(resolved);
        queue.push(resolved);
      }
    }
  }
}
