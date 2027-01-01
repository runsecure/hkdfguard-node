import { lstatSync, readFileSync, readlinkSync, statfsSync, statSync } from 'node:fs';
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { KeyFileError } from './errors.js';
import { unixAddon, type MacAclEntry, type MountedFilesystem, type UnixAddon } from './native.js';
import type { KeyFileTrust } from './trust.js';

/*
 * The Linux and macOS location rules for key files and every other trusted file, and the system
 * calls they need: lstat (fs.lstatSync) describes the path itself, never what a symbolic link points
 * to - its owner, group, permission bits and type - and readlink (fs.readlinkSync) returns a link's
 * stored target; and the add-on reads its access control list, which Node can't and the permission
 * bits don't show (aclEntries). The rules take those calls as arguments, so the tests run them
 * against simulated filesystems on every platform.
 */

export type UnixFileType = 'other' | 'regular file' | 'directory' | 'symbolic link';

/** What lstat reports about one path: who owns it, its permissions, and its type. */
export interface UnixFileStatus {
  readonly ownerId: number;
  readonly groupId: number;
  /** The permission bits of st_mode (the low twelve: set-id, sticky, and read, write and execute for owner, group and others). */
  readonly mode: number;
  /** What kind of file it is - a symbolic link is reported as such, never followed. */
  readonly type: UnixFileType;
}

/** S_IWGRP: writable by the file's group. */
export const GROUP_WRITE = 0o020;
/** S_IWOTH: writable by every other user. */
export const OTHER_WRITE = 0o002;

/** One principal an ACL lets change a path: a user or group id, or one that couldn't be resolved. */
export interface AclWriter {
  readonly kind: 'user' | 'group' | 'unknown';
  readonly id: number;
  /** What it may do, for messages: "write" (Linux), or the macOS rights by name. */
  readonly rights: string;
}

/**
 * The macOS extended-ACL rights the add-on reports, in the order of its bits; every one lets a
 * principal change a path. The generic rights, which the kernel expands (GENERIC_WRITE to write,
 * GENERIC_ALL to everything), are read from the entry's whole rights word, since libc can't test
 * them; so is any right the add-on doesn't know, which counts as one that lets a principal write.
 */
export const MAC_WRITE_RIGHTS: readonly string[] = [
  'write data (add file)', 'append data (add subdirectory)', 'delete', 'delete child', 'write attributes', 'write extended attributes',
  'write security', 'change owner', 'generic all', 'generic write', 'a right this check does not know',
];

// POSIX ACL entry tags (acl_ea.h), and the one permission bit that matters here.
const ACL_USER = 0x02;
const ACL_GROUP = 0x08;
const ACL_MASK = 0x10;
const ACL_WRITE = 0x02;
const POSIX_ACL_XATTR_VERSION = 2;

/**
 * The named users and groups a Linux POSIX ACL - system.posix_acl_access's raw bytes - lets write:
 * each USER and GROUP entry whose write permission the ACL's mask leaves in effect, as the kernel
 * decides. The owner's, owning group's and others' entries aren't listed: the permission bits
 * already show them (a group's bits, when an ACL has a mask, are the mask's).
 * @throws Error the bytes aren't a POSIX ACL this understands
 */
export function posixAclWriters(bytes: Uint8Array): AclWriter[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes.length < 4 || (bytes.length - 4) % 8 !== 0 || view.getUint32(0, true) !== POSIX_ACL_XATTR_VERSION) {
    throw new Error('its POSIX ACL is in a form this does not read');
  }
  const entries: { tag: number; perm: number; id: number }[] = [];
  for (let at = 4; at < bytes.length; at += 8) {
    entries.push({ tag: view.getUint16(at, true), perm: view.getUint16(at + 2, true), id: view.getUint32(at + 4, true) });
  }
  const mask = entries.find((e) => e.tag === ACL_MASK);
  return entries
    .filter((e) => (e.tag === ACL_USER || e.tag === ACL_GROUP) && (e.perm & ACL_WRITE) !== 0 && (mask === undefined || (mask.perm & ACL_WRITE) !== 0))
    .map((e) => ({ kind: e.tag === ACL_USER ? 'user' : 'group', id: e.id, rights: 'write' }));
}

/**
 * The principals a macOS extended ACL lets change a path: each allow entry naming a write right
 * that applies to the path itself (not only to what is created inside it). A deny entry takes
 * nothing away here: it narrows what another entry allowed, and every allow is judged on its own.
 */
export function macAclWriters(entries: readonly MacAclEntry[]): AclWriter[] {
  return entries
    .filter((e) => e.allow && !e.inheritOnly && e.rights !== 0)
    .map((e) => ({
      kind: e.kind, id: e.id,
      rights: MAC_WRITE_RIGHTS.filter((_, bit) => (e.rights & (1 << bit)) !== 0).join(', ') || `rights 0x${e.rights.toString(16)}`,
    }));
}

/**
 * Whom the access control list of the folder at `path` lets change it - and, with `contents`, what
 * is created in it: on macOS an entry can apply only to that, giving an account rights to every new
 * file. On Linux a folder's default ACL can't: the mode a file is created with masks it.
 * @throws KeyFileError 'EACCES' when the ACL can't be read or understood
 * @throws UnsupportedPlatformError the add-on isn't built
 */
export function unixAclWriters(path: string, contents: boolean, addon: UnixAddon = unixAddon(), platform: string = process.platform): readonly AclWriter[] {
  if (platform !== 'darwin' || !contents) return aclWriters(path, addon, platform);
  const entries = addon.extendedAcl!(path);
  if (typeof entries === 'number') throw untrusted(path, `the access control list of '${path}' could not be read (errno ${entries})`);
  return entries === null ? [] : macAclWriters(entries.map((entry) => ({ ...entry, inheritOnly: false })));
}

/** The kernel's own limit on symbolic links followed in one lookup. */
export const MAX_SYMBOLIC_LINKS = 40;

/**
 * Decides whether a file's path on Linux or macOS can be trusted (a key file's, or any file
 * readTrustedFile reads): resolves it the way the kernel would, from `/`, checking everything it
 * passes through, and returns the resolved path, which contains no symbolic links. Every directory
 * and the file itself must be owned by root or a {@link KeyFileTrust.unixUserIds} user, must not be
 * writable by others, and may be writable by its group only if that is a
 * {@link KeyFileTrust.unixGroupIds} group; and an access control list on any of them may let write
 * only the same users and groups (`getAclWriters`). A symbolic link is followed only
 * if a trusted user owns it, and its target is then checked in turn - so macOS's root-owned /etc to
 * private/etc works, and a link anyone else made doesn't. Nothing under /tmp, /var/tmp or another
 * world-writable directory passes, sticky or not.
 *
 * The path is checked before it is opened, not through the opened descriptor. That is enough:
 * nobody untrusted can write to any directory on the resolved path, or to the file, so nobody
 * untrusted can change what it resolves to between the check and the open.
 *
 * @param path An absolute path.
 * @param getStatus lstat-style status of a path, or undefined if nothing is there.
 * @param readLink A symbolic link's stored target, or undefined if it can't be read as one.
 * @param getAclWriters Whom a path's ACL lets change it; none by default (the simulated filesystems).
 * @param accepted Called with each path it accepted - '/', every directory it passed through (those
 *   before a symbolic link too) and the file - each holding no symbolic link, so that the filesystem
 *   checks can cover the folders a link led away from as well as the resolved file's own.
 * @throws KeyFileError 'ENOENT' when nothing is at the path or a directory on it is missing; 'EACCES'
 *   when a component is not trusted or the path isn't a regular file.
 * @throws InvalidArgumentError the path is not absolute.
 */
export function resolveTrusted(path: string, trust: KeyFileTrust, getStatus: (path: string) => UnixFileStatus | undefined,
  readLink: (path: string) => string | undefined, getAclWriters: (path: string) => readonly AclWriter[] = () => [],
  accepted: (path: string) => void = () => undefined): string {
  if (!path.startsWith('/')) throw new InvalidArgumentError(`'${path}' is not an absolute path.`);

  const root = getStatus('/');
  if (root === undefined) throw new KeyFileError('EACCES', path, "'/' could not be examined.");
  requireTrusted('/', root, trust, path, getAclWriters);
  accepted('/');

  const pending: string[] = [];
  pushComponents(pending, path);
  let resolved = '/';
  let resolvedType: UnixFileType = 'directory';
  let linksFollowed = 0;

  for (let name = pending.pop(); name !== undefined; name = pending.pop()) {
    if (name === '' || name === '.') continue;

    if (resolvedType !== 'directory') {
      throw new KeyFileError('ENOENT', path, `'${path}' runs through '${resolved}', which is not a directory.`);
    }

    if (name === '..') {
      // resolved never contains a symbolic link, so its parent is its lexical parent.
      resolved = parentOf(resolved);
      continue;
    }

    const candidate = resolved === '/' ? `/${name}` : `${resolved}/${name}`;
    const status = getStatus(candidate);
    if (status === undefined) {
      throw new KeyFileError('ENOENT', path, `'${path}' was not found ('${candidate}' does not exist).`);
    }

    if (status.type === 'symbolic link') {
      if (!isTrustedUser(status.ownerId, trust)) {
        throw untrusted(path, `'${candidate}' is a symbolic link owned by uid ${status.ownerId}, and only links owned by root or a trusted user are followed`);
      }
      if (++linksFollowed > MAX_SYMBOLIC_LINKS) throw untrusted(path, `it follows more than ${MAX_SYMBOLIC_LINKS} symbolic links`);

      const target = readLink(candidate);
      if (target === undefined) throw untrusted(path, `'${candidate}' could not be read as a symbolic link`);
      if (target.startsWith('/')) resolved = '/';
      pushComponents(pending, target);
      continue;
    }

    requireTrusted(candidate, status, trust, path, getAclWriters);
    accepted(candidate);
    resolved = candidate;
    resolvedType = status.type;
  }

  if (resolvedType !== 'regular file') throw untrusted(path, `it resolves to '${resolved}', which is not a regular file`);
  return resolved;
}

function requireTrusted(candidate: string, status: UnixFileStatus, trust: KeyFileTrust, path: string,
  getAclWriters: (path: string) => readonly AclWriter[]): void {
  if (!isTrustedUser(status.ownerId, trust)) {
    throw untrusted(path, `'${candidate}' is owned by uid ${status.ownerId}, not root or a trusted user`);
  }
  if ((status.mode & OTHER_WRITE) !== 0) throw untrusted(path, `'${candidate}' is writable by every user`);
  if ((status.mode & GROUP_WRITE) !== 0 && !trust.unixGroupIds.includes(status.groupId)) {
    throw untrusted(path, `'${candidate}' is writable by group ${status.groupId}, which is not a trusted group`);
  }
  for (const writer of getAclWriters(candidate)) {
    const trusted = writer.kind === 'user' ? isTrustedUser(writer.id, trust) : writer.kind === 'group' && trust.unixGroupIds.includes(writer.id);
    if (!trusted) {
      const who = writer.kind === 'unknown' ? 'a principal that resolves to no user or group' : `${writer.kind === 'user' ? 'uid' : 'gid'} ${writer.id}`;
      throw untrusted(path, `'${candidate}' has an access control list letting ${who}, which is not trusted, ${writer.rights}`);
    }
  }
}

function isTrustedUser(uid: number, trust: KeyFileTrust): boolean {
  return uid === 0 || trust.unixUserIds.includes(uid);
}

/** The refusal of a file whose location isn't trusted (a key file, or any trusted file): `code` 'EACCES', as Node reports a path it may not use. */
export function untrusted(path: string, why: string): KeyFileError {
  return new KeyFileError('EACCES', path,
    `'${path}' is not trusted: ${why}. Keep it where only root (or a trusted deployer, see KeyFileTrust) can write, all the way up from /.`);
}

// Empty components (from "//" or a trailing "/") are kept, as .NET's Split keeps them, and skipped like ".".
function pushComponents(pending: string[], path: string): void {
  pending.push(...path.split('/').reverse());
}

/** The lexical parent of an absolute path with no symbolic links; "/" is its own parent. */
export function parentOf(path: string): string {
  const slash = path.lastIndexOf('/');
  return slash <= 0 ? '/' : path.slice(0, slash);
}

/**
 * lstat: describes the path itself, never what a symbolic link points to; undefined when nothing is
 * there (ENOENT or ENOTDIR).
 *
 * @throws KeyFileError 'EACCES' when this account may not look; the system's code for any other failure.
 */
export function statusOrUndefined(path: string): UnixFileStatus | undefined {
  let status;
  try {
    status = lstatSync(path);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return undefined;
    if (code === 'EACCES') throw new KeyFileError('EACCES', path, `This account may not look up '${path}' (EACCES).`, { cause: error });
    throw new KeyFileError(code ?? 'EIO', path, `Could not look up '${path}' (${code ?? 'unknown error'}).`, { cause: error });
  }
  const type: UnixFileType = status.isFile() ? 'regular file'
    : status.isDirectory() ? 'directory'
      : status.isSymbolicLink() ? 'symbolic link' : 'other';
  return { ownerId: status.uid, groupId: status.gid, mode: status.mode & 0o7777, type };
}

/**
 * Whom the access control list of `path` itself lets change it, read through the add-on: on Linux,
 * its POSIX ACL's named users and groups with write in effect; on macOS, its extended ACL's allow
 * entries naming a write right. None where a filesystem keeps no ACL.
 *
 * @throws KeyFileError 'EACCES' when the ACL can't be read or understood - what can't be checked isn't trusted.
 * @throws UnsupportedPlatformError the add-on isn't built.
 */
export function aclWriters(path: string, addon: UnixAddon = unixAddon(), platform: string = process.platform): readonly AclWriter[] {
  const result = platform === 'darwin' ? addon.extendedAcl!(path) : addon.posixAcl!(path);
  if (typeof result === 'number') throw untrusted(path, `the access control list of '${path}' could not be read (errno ${result})`);
  if (result === null) return [];
  if (Array.isArray(result)) return macAclWriters(result);
  try {
    return posixAclWriters(result as Uint8Array);
  } catch (error) {
    throw untrusted(path, `'${path}': ${(error as Error).message}`);
  }
}

/**
 * readlink: a symbolic link's target, exactly as stored (possibly relative); undefined if the path
 * isn't a symbolic link or isn't there.
 *
 * @throws KeyFileError 'EACCES' when this account may not read it; the system's code for any other failure.
 */
export function readLink(path: string): string | undefined {
  try {
    return readlinkSync(path);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'EINVAL' || code === 'ENOENT' || code === 'ENOTDIR') return undefined;
    if (code === 'EACCES') throw new KeyFileError('EACCES', path, `This account may not read the symbolic link '${path}' (EACCES).`, { cause: error });
    throw new KeyFileError(code ?? 'EIO', path, `readlink('${path}') failed (${code ?? 'unknown error'}).`, { cause: error });
  }
}

/**
 * The Linux filesystems a trusted file is never read from, by statfs's f_type (linux/magic.h, and
 * the out-of-tree drivers' own): those whose files another machine holds or can write, so that an
 * account the checks never see could change one. They are network filesystems, whose own access
 * control - an NFSv4 ACL, a share's permissions on its server - isn't what lstat and the POSIX ACL
 * show; cluster filesystems, and disks several machines share (OCFS2, GFS2), which may keep POSIX
 * permissions, but where root on any of those machines can write; and the folders a virtual machine
 * shares with its host (9p, as WSL2's /mnt/c, vboxsf, vmhgfs, prl_fs). (Windows refuses every drive
 * but a local fixed one for the same reason.) Any type not listed counts as local. FUSE, which a
 * rootless container's own root can be, isn't among them, but is only accepted when root mounted it
 * (see {@link FUSE}). The other language bindings refuse the same types.
 *
 * Docker Desktop's bind mounts (type "fakeowner", 0x6a656a63, on macOS hosts) are accepted, by
 * decision D22: inside the container a host folder's files read as root's, whoever owns them on the
 * host, so the host account decides what passes. That is how a developer bind-mounts key files; in
 * production, keep trusted files on the container's or host's own filesystem.
 */
export const NETWORK_FILESYSTEMS: ReadonlyMap<number, string> = new Map([
  [0x6969, 'NFS'], [0xff534d42, 'CIFS (SMB)'], [0xfe534d42, 'SMB2'], [0x517b, 'SMB'], [0x564c, 'NCP'], [0x5346414f, 'AFS'],
  [0x6b414653, 'AFS (kAFS)'], [0x73757245, 'Coda'], [0x01021997, '9P'], [0x786f4256, 'VirtualBox shared folder (vboxsf)'],
  [0xbacbacbc, 'VMware shared folder (vmhgfs)'], [0x7c7c6673, 'Parallels shared folder (prl_fs)'],
  [0x00c36400, 'CephFS'], [0x0bd00bd0, 'Lustre'], [0x47504653, 'GPFS'], [0x19830326, 'BeeGFS'], [0x7461636f, 'OCFS2'],
  [0x01161970, 'GFS2'], [0x20030528, 'OrangeFS'], [0xaad7aaea, 'PanFS'], [0xbeefdead, 'StorNext (SNFS)'], [0x61636673, 'ACFS'],
  [0x013111a8, 'Ibrix'],
]);

/**
 * statfs's f_type for FUSE. A FUSE filesystem's daemon answers every lstat, ACL read and open, so it
 * decides what the checks see: a daemon an ordinary user runs can report its files as root's, mode
 * 0644. FUSE is accepted only where root mounted it - the mount's user_id, in /proc/self/mountinfo,
 * is 0 - as a rootless container's own filesystems are.
 */
export const FUSE = 0x65735546;

/** One line of /proc/self/mountinfo: the parts {@link fuseMountOf} needs. */
export interface MountEntry {
  /** st_dev of the mount's files, as "major:minor". */
  readonly device: string;
  /** Where it is mounted, with the kernel's octal escapes undone. */
  readonly mountPoint: string;
  /** The filesystem type, such as "fuse.sshfs". */
  readonly fstype: string;
  /** The superblock's options, such as "rw,user_id=1000,group_id=1000". */
  readonly superOptions: string;
}

/**
 * Parses /proc/self/mountinfo: "id parent major:minor root mount-point options [optional...] -
 * fstype source super-options" per line (proc(5)). A line not of that form is skipped.
 */
export function parseMountinfo(text: string): MountEntry[] {
  const mounts: MountEntry[] = [];
  for (const line of text.split('\n')) {
    const fields = line.split(' ');
    const separator = fields.indexOf('-', 6);
    if (fields.length < 7 || separator < 0 || fields.length < separator + 4) continue;
    mounts.push({
      device: fields[2]!,
      mountPoint: fields[4]!.replace(/\\([0-7]{3})/g, (_, octal: string) => String.fromCharCode(Number.parseInt(octal, 8))),
      fstype: fields[separator + 1]!,
      superOptions: fields[separator + 3]!,
    });
  }
  return mounts;
}

/**
 * The mount `path` (with every link resolved) is on: of the mounts whose files have the device
 * `device` ("major:minor", from st_dev), the one with the longest mount point holding `path`, and
 * of those the last mounted, which hides the others. Undefined when none matches.
 */
export function fuseMountOf(mounts: readonly MountEntry[], path: string, device: string): MountEntry | undefined {
  let found: MountEntry | undefined;
  for (const mount of mounts) {
    if (mount.device !== device) continue;
    const point = mount.mountPoint;
    const holds = point === '/' || path === point || path.startsWith(`${point}/`);
    if (holds && (found === undefined || point.length >= found.mountPoint.length)) found = mount;
  }
  return found;
}

/** The user id a FUSE mount's user_id= option names, or undefined when it has none or it isn't a number. */
export function fuseMountOwner(mount: MountEntry): number | undefined {
  const option = mount.superOptions.split(',').find((each) => each.startsWith('user_id='));
  const value = option?.slice('user_id='.length);
  return value !== undefined && /^\d+$/.test(value) ? Number(value) : undefined;
}

/**
 * Refuses `item`, which statfs reports as FUSE, unless root mounted it.
 *
 * @param path The path as given, for messages.
 * @param mountOf The mount `item` is on, or undefined when it can't be found.
 * @throws KeyFileError 'EPERM'
 */
export function verifyFuseMount(path: string, item: string, mountOf: (item: string) => MountEntry | undefined): void {
  let mount: MountEntry | undefined;
  try {
    mount = mountOf(item);
  } catch (error) {
    throw new KeyFileError('EPERM', path, `'${path}' is not trusted: '${item}' is on FUSE, and its mount couldn't be read from /proc/self/mountinfo (${(error as NodeJS.ErrnoException).code ?? 'EIO'}).`, { cause: error });
  }
  // virtiofs reports FUSE's magic number: a folder a virtual machine's host shares (Docker Desktop's
  // bind mounts, a VM's shared folder), whose owners and modes the host decides (security review R3).
  if (mount?.fstype === 'virtiofs') {
    throw new KeyFileError('EPERM', path, `'${path}' is not trusted: '${item}' is in a host-shared virtiofs folder, whose owners and modes `
      + 'the host decides, not this system. Trusted files are only read from a local filesystem: copy the file into the container or VM.');
  }
  if (mount === undefined || !mount.fstype.startsWith('fuse')) {
    throw new KeyFileError('EPERM', path, `'${path}' is not trusted: '${item}' is on FUSE, and its mount wasn't found in /proc/self/mountinfo.`);
  }
  const owner = fuseMountOwner(mount);
  if (owner !== 0) {
    throw new KeyFileError('EPERM', path, `'${path}' is not trusted: '${item}' is on a FUSE filesystem (${mount.fstype}) that `
      + `${owner === undefined ? 'an unknown account' : `user id ${owner}`} mounted, whose daemon decides what every check reads. `
      + 'Trusted files are only read from FUSE that root mounted.');
  }
}

/**
 * Refuses `resolved` - a file's path with every link resolved, as {@link resolveTrusted} returns it -
 * if it or any folder above it, up to /, or any of `accepted`, is on one of the
 * {@link NETWORK_FILESYSTEMS}, or on {@link FUSE} that root didn't mount. A path whose filesystem
 * can't be read is refused too. Linux only: on macOS, where a filesystem's type number isn't fixed,
 * {@link verifyLocalMount} asks the kernel instead.
 *
 * @param path The path as given, for messages.
 * @param accepted Every path {@link resolveTrusted} accepted, those before a symbolic link included.
 * @param typeOf statfs's f_type for a path; throws when it can't be read.
 * @param mountOf The mount a FUSE path is on (by default from /proc/self/mountinfo and st_dev).
 * @throws KeyFileError 'EACCES', or 'EPERM' for FUSE that root didn't mount
 */
export function verifyLocalFilesystem(path: string, resolved: string, typeOf: (path: string) => number = filesystemType,
  mountOf: (item: string) => MountEntry | undefined = mountFromProc, accepted: Iterable<string> = []): void {
  for (const item of itemsToCheck(resolved, accepted)) {
    let type: number;
    try {
      type = typeOf(item);
    } catch (error) {
      throw untrusted(path, `the filesystem '${item}' is on couldn't be read (${(error as NodeJS.ErrnoException).code ?? 'EIO'})`);
    }
    // f_type is a signed word where long is 32 bits: compared as the unsigned value the kernel defines.
    const network = NETWORK_FILESYSTEMS.get(type >>> 0);
    if (network !== undefined) {
      throw untrusted(path, `'${item}' is on ${network}, a filesystem other machines can write, by access control the checks can't see; `
        + 'trusted files are only read from a local filesystem');
    }
    if (type >>> 0 === FUSE) verifyFuseMount(path, item, mountOf);
  }
}

/**
 * macOS's {@link verifyLocalFilesystem}: refuses `resolved` if it or any folder above it, up to /,
 * or any of `accepted`, is on a filesystem the kernel doesn't count as local - NFS, SMB, AFP, WebDAV
 * - for the same reason: who may write there is decided on a server, where these checks can't see.
 * A volume an ordinary user mounted - a disk image attached with owners honoured, a FUSE volume - is
 * refused too: its owners and modes are whatever that user's image or daemon says. So is a path
 * whose filesystem can't be read.
 *
 * @param path The path as given, for messages.
 * @param filesystemOf The filesystem a path is on (the add-on's statfs), or the errno.
 * @param accepted Every path {@link resolveTrusted} accepted, those before a symbolic link included.
 * @throws KeyFileError 'EACCES', or 'EPERM' for a volume root didn't mount
 */
export function verifyLocalMount(path: string, resolved: string, filesystemOf: (path: string) => MountedFilesystem | number,
  accepted: Iterable<string> = []): void {
  for (const item of itemsToCheck(resolved, accepted)) {
    const mounted = filesystemOf(item);
    if (typeof mounted === 'number') throw untrusted(path, `the filesystem '${item}' is on couldn't be read (errno ${mounted})`);
    if (!mounted.local) {
      throw untrusted(path, `'${item}' is on ${mounted.type === '' ? 'a filesystem that isn\'t local' : mounted.type}, a network filesystem whose `
        + "own access control the checks can't see; trusted files are only read from a local filesystem");
    }
    // Ownership ignored, every file and folder reads as the caller's own, whoever wrote it: the
    // ownership checks would pass for anything on it.
    if (mounted.ownershipIgnored === true) {
      throw untrusted(path, `'${item}' is on a volume mounted with ownership ignored, where every file reads as this account's own; `
        + "trusted files are only read from a volume that keeps owners (turn off 'Ignore ownership on this volume' in its Get Info)");
    }
    if (mounted.owner !== 0) {
      throw new KeyFileError('EPERM', path, `'${path}' is not trusted: '${item}' is on a volume (${mounted.type}) that `
        + `${mounted.owner === undefined ? 'an unknown account (the add-on is out of date: run "npm rebuild @runsecure/hkdfguard-securefile")' : `user id ${mounted.owner}`} `
        + 'mounted, such as a disk image or a FUSE volume, whose owners and modes that account chose. Trusted files are only read from volumes root mounted.');
    }
  }
}

// `resolved` and every folder above it, up to /, then each of `accepted` not among them: every
// directory the path passed through, also those a symbolic link led away from (security review LM7).
function itemsToCheck(resolved: string, accepted: Iterable<string>): string[] {
  const items: string[] = [];
  for (let item = resolved; ; item = parentOf(item)) {
    items.push(item);
    if (item === '/') break;
  }
  const seen = new Set(items);
  for (const item of accepted) {
    if (!seen.has(item)) {
      seen.add(item);
      items.push(item);
    }
  }
  return items;
}

function filesystemType(path: string): number {
  return statfsSync(path).type;
}

/** The mount `item` is on, from its st_dev and /proc/self/mountinfo. Linux only. */
export function mountFromProc(item: string): MountEntry | undefined {
  const dev = statSync(item, { bigint: true }).dev;
  // glibc's dev_t encoding (gnu_dev_major and gnu_dev_minor).
  const major = ((dev >> 8n) & 0xfffn) | ((dev >> 32n) & ~0xfffn);
  const minor = (dev & 0xffn) | ((dev >> 12n) & ~0xffn);
  return fuseMountOf(parseMountinfo(readFileSync('/proc/self/mountinfo', 'utf8')), item, `${major}:${minor}`);
}
