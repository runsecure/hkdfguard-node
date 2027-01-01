import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { KeyFileError } from './errors.js';
import type { KeyFileTrust } from './trust.js';

/*
 * The Windows location rules for key files and every other trusted file - the native library's
 * (hkdfguard_open_file's) - kept free of system calls: a security descriptor, attributes and paths
 * are passed in as plain data, so the rules are tested on every platform. trustedfile.ts wires them
 * to the add-on's Win32 calls.
 *
 * - The path names a file on a local fixed drive. UNC paths, device paths (\\?\, \\.\) and network
 *   drives are refused before anything is opened, so no server named in a path is ever contacted.
 *   Every folder on the path is then checked from the drive's root down - its attributes, read
 *   without following a link, before its permissions - before the file is opened, and the file is
 *   opened with a link in its last component opened as itself and refused. So no link on the path
 *   is followed to a server, a pipe or a device - unless one is swapped in after its folder was
 *   checked, which the final-path check below then refuses, nothing read.
 * - The opened file's final path - with every symbolic link, junction, mount point and substituted
 *   drive resolved - is the path that was asked for, once the full path has expanded any 8.3 short
 *   name (it expands each one that exists on disk; a path still spelled with a short name doesn't
 *   match the final path and is refused). So nothing on the path redirects it, and the folders
 *   checked are the ones the file is in.
 * - The file, and every folder above it, is owned by a trusted principal, and grants no one else any
 *   right to write, append, delete, rename, change its permissions or take ownership. For a folder
 *   that also covers creating files and folders in it. The drive root is held only to what could
 *   rename or delete what's beneath it, since a default C:\ lets Authenticated Users create folders.
 *   A missing (NULL) DACL, and an entry whose trustee can't be read the plain way (an object ACE),
 *   are refused.
 *
 * Trusted principals are SYSTEM, Administrators, TrustedInstaller and KeyFileTrust.windowsPrincipals.
 */

/** What GetDriveTypeW reports for a drive root, by its DRIVE_* value. */
export const DriveType = {
  unknown: 0,
  noRootDirectory: 1,
  removable: 2,
  fixed: 3,
  network: 4,
  cdRom: 5,
  ram: 6,
} as const;

// Named in messages as .NET's DriveType names them, as every port does.
const DRIVE_TYPE_NAMES = ['Unknown', 'NoRootDirectory', 'Removable', 'Fixed', 'Network', 'CDRom', 'Ram'];

/** A drive type's name as .NET names it; anything GetDriveTypeW doesn't define is "Unknown". */
export function driveTypeName(type: number): string {
  return DRIVE_TYPE_NAMES[type] ?? 'Unknown';
}

export const SYSTEM = 'S-1-5-18';
export const ADMINISTRATORS = 'S-1-5-32-544';
/** NT SERVICE\TrustedInstaller has no well-known SID type; this is its fixed service SID. */
export const TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';
export const ALWAYS_TRUSTED: readonly string[] = [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER];

/**
 * Principals that stand for whole classes of accounts, so trusting one trusts strangers: Everyone,
 * Authenticated Users, Users, Guests and Anonymous; every account signed in a given way (Interactive,
 * Network, Batch, Service, Remote Interactive, Console Logon, Local, Terminal Server User, or by
 * NTLM, SChannel or Digest) or of a given kind (Local account, This Organization, Other
 * Organization, Power Users, Remote Desktop Users); every service (All Services, and the Local
 * Service and Network Service accounts many services share); every app container (All Application Packages, All Restricted
 * Application Packages); and the placeholders for whoever owns or creates an item (Creator Owner,
 * Creator Group, Owner Rights), or whatever vouched for a logon (authentication authority and
 * service asserted identity). A domain's Domain Users, Domain Guests and Domain Computers groups are refused too
 * (see {@link isNeverTrusted}).
 */
export const NEVER_TRUSTED: ReadonlySet<string> = new Set([
  'S-1-1-0', // Everyone
  'S-1-5-11', // Authenticated Users
  'S-1-5-32-545', // Users
  'S-1-5-32-546', // Guests
  'S-1-5-7', // Anonymous Logon
  'S-1-5-4', // Interactive
  'S-1-5-2', // Network
  'S-1-5-3', // Batch
  'S-1-5-6', // Service
  'S-1-5-14', // Remote Interactive Logon
  'S-1-2-0', // Local
  'S-1-2-1', // Console Logon
  'S-1-5-113', // Local account
  'S-1-5-15', // This Organization
  'S-1-15-2-1', // All Application Packages
  'S-1-15-2-2', // All Restricted Application Packages
  'S-1-3-0', // Creator Owner
  'S-1-3-1', // Creator Group: whatever the creator's primary group is
  'S-1-3-4', // Owner Rights
  'S-1-5-13', // Terminal Server User
  'S-1-5-10', // Self: whichever account the object (a user or computer) stands for
  'S-1-5-12', // Restricted: every process running with a restricted token
  'S-1-5-33', // Write Restricted: every process running with a write-restricted token
  'S-1-5-17', // IUSR: the account every anonymous IIS request runs as
  'S-1-5-32-568', // IIS_IUSRS: every IIS application pool
  'S-1-5-32-554', // Pre-Windows 2000 Compatible Access
  'S-1-18-1', // Authentication authority asserted identity: every account a domain controller vouched for
  'S-1-18-2', // Service asserted identity: every service logon
  'S-1-5-1000', // Other Organization
  'S-1-5-64-10', // NTLM Authentication
  'S-1-5-64-14', // SChannel Authentication
  'S-1-5-64-21', // Digest Authentication
  'S-1-5-80-0', // All Services
  'S-1-5-32-547', // Power Users
  'S-1-5-32-555', // Remote Desktop Users
  // Local Service and Network Service: accounts, but every service that runs as one shares it.
  'S-1-5-19', // Local Service
  'S-1-5-20', // Network Service
]);

// A domain's Domain Users (513), Domain Guests (514) and Domain Computers (515).
const DOMAIN_WIDE_GROUP = /^S-1-5-21-\d+-\d+-\d+-51[345]$/;

/** Whether `sid` (canonical) is a principal no KeyFileTrust may name: one of {@link NEVER_TRUSTED}, or a domain-wide group. */
export function isNeverTrusted(sid: string): boolean {
  return NEVER_TRUSTED.has(sid) || DOMAIN_WIDE_GROUP.test(sid);
}

/** File access rights (winnt.h). */
export const Rights = {
  /** FILE_WRITE_DATA; FILE_ADD_FILE on a folder. */
  writeData: 0x0002,
  /** FILE_APPEND_DATA; FILE_ADD_SUBDIRECTORY on a folder. */
  appendData: 0x0004,
  /** FILE_WRITE_EA. */
  writeExtendedAttributes: 0x0010,
  /** FILE_WRITE_ATTRIBUTES: also enough for NTFS to make an empty folder a junction, or to change a file's times. */
  writeAttributes: 0x0100,
  /** FILE_DELETE_CHILD. */
  deleteSubdirectoriesAndFiles: 0x0040,
  delete: 0x0001_0000,
  /** WRITE_DAC. */
  changePermissions: 0x0004_0000,
  /** WRITE_OWNER. */
  takeOwnership: 0x0008_0000,
  genericAll: 0x1000_0000,
  genericWrite: 0x4000_0000,
} as const;

/**
 * Any right that lets a principal change what this path reads: write or append data (on a folder,
 * create files or folders), delete or rename (Delete on the item, DeleteSubdirectoriesAndFiles on its
 * parent), write extended or ordinary attributes (NTFS lets either write right set a reparse point,
 * turning an empty folder into a junction; and a key file's times decide its age), or take over the
 * ACL. Generic bits are listed too, since an ACE can carry them unmapped.
 */
export const GUARDED_RIGHTS = Rights.writeData | Rights.appendData | Rights.writeExtendedAttributes | Rights.writeAttributes
  | Rights.deleteSubdirectoriesAndFiles
  | Rights.delete | Rights.changePermissions | Rights.takeOwnership | Rights.genericAll | Rights.genericWrite;

/** On the drive root, only what lets a principal rename or delete an entry directly beneath it. */
export const GUARDED_ROOT_RIGHTS = Rights.deleteSubdirectoriesAndFiles | Rights.changePermissions | Rights.takeOwnership | Rights.genericAll;

/**
 * On a folder above one being written into, what lets a principal rename or delete that folder or
 * another entry in it: the root's rights, and Delete, which a drive root - never deleted or renamed -
 * may grant.
 */
export const GUARDED_PARENT_RIGHTS = GUARDED_ROOT_RIGHTS | Rights.delete;

/** OWNER RIGHTS: whoever owns the item at the time. */
export const OWNER_RIGHTS = 'S-1-3-4';
/**
 * CREATOR OWNER: in an inherit-only entry, replaced by whoever creates the file. (CREATOR GROUP
 * becomes that user's primary group, which can be every user of a domain, so it isn't trusted.)
 */
export const CREATOR_OWNER = 'S-1-3-0';

/** ACE types (winnt.h). */
export const AceType = {
  allowed: 0x00,
  denied: 0x01,
  allowedObject: 0x05,
  deniedObject: 0x06,
  allowedCallback: 0x09,
  deniedCallback: 0x0a,
  allowedCallbackObject: 0x0b,
  deniedCallbackObject: 0x0c,
} as const;

/** INHERIT_ONLY_ACE: the entry applies only to what is created inside a folder, never the folder itself. */
export const INHERIT_ONLY_ACE = 0x08;

/** INVALID_FILE_ATTRIBUTES, which has every bit set - the reparse-point bit included. */
export const INVALID_FILE_ATTRIBUTES = 0xffff_ffff;
export const FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
export const FILE_ATTRIBUTE_DIRECTORY = 0x10;

/** One DACL entry: its type, flags (inheritance), the access mask it allows or denies, and its trustee's SID - null for a type with no plain SID. */
export interface WinAce {
  readonly type: number;
  readonly flags: number;
  readonly mask: number;
  readonly sid: string | null;
}

/** An item's owner (null if the descriptor has none) and DACL; `daclAbsent` is a missing or NULL DACL, which grants every user full control. */
export interface WinSecurity {
  readonly owner: string | null;
  readonly daclAbsent: boolean;
  readonly aces: readonly WinAce[];
}

/** The account a SID string maps to, or null - for describing principals in messages. */
export type AccountName = (sid: string) => string | null;

/**
 * The principals `trust` trusts, the always-trusted ones included, as canonical SID strings.
 *
 * @param canonicalSid A SID string's canonical form, or null if it isn't one.
 * @throws InvalidArgumentError a listed SID isn't valid, or is one that every account is in.
 */
export function trustedPrincipals(trust: KeyFileTrust, canonicalSid: (sid: string) => string | null, accountName: AccountName): readonly string[] {
  const trusted = [...ALWAYS_TRUSTED];
  for (const value of trust.windowsPrincipals) {
    const sid = value === '' ? null : canonicalSid(value);
    if (sid === null) {
      throw new InvalidArgumentError(`KeyFileTrust.windowsPrincipals holds '${value}', which is not a security identifier (S-1-...).`);
    }
    if (isNeverTrusted(sid)) {
      throw new InvalidArgumentError(`KeyFileTrust.windowsPrincipals holds ${describe(sid, accountName)}, which stands for a whole class of accounts - `
        + 'every account, every signed-in one, every one of a kind, or whoever owns the file; trusting it would trust anyone to replace a trusted file.');
    }
    trusted.push(sid);
  }
  return trusted;
}

/**
 * Refuses a path that isn't on a local fixed drive, before anything is opened.
 *
 * @param fullPath The absolute path.
 * @param driveType The DRIVE_* type of the drive the path's root names.
 * @throws KeyFileError 'EACCES' when it isn't.
 */
export function verifyPathForm(fullPath: string, driveType: number): void {
  if (fullPath.startsWith('\\\\') || fullPath.startsWith('//')) {
    throw untrusted(fullPath, 'it is a UNC or device path; trusted files are only read from a local drive');
  }
  if (driveType !== DriveType.fixed) {
    throw untrusted(fullPath, `it is on a ${driveTypeName(driveType)} drive; trusted files are only read from a local fixed drive`);
  }
}

/**
 * Requires the opened file's final path to be the one that was asked for.
 *
 * @param fullPath The absolute path that was opened.
 * @param finalPath GetFinalPathNameByHandleW's answer for the opened handle (\\?\C:\...).
 * @throws KeyFileError 'EACCES' when they differ.
 */
export function verifyFinalPath(fullPath: string, finalPath: string): void {
  const localPrefix = '\\\\?\\';
  const isLocal = finalPath.startsWith(localPrefix) && !equalsIgnoreCase(finalPath.slice(0, 8), '\\\\?\\UNC\\');
  const opened = isLocal ? finalPath.slice(localPrefix.length) : undefined;
  if (opened === undefined || !equalsIgnoreCase(opened, fullPath)) {
    throw untrusted(fullPath, `it opens '${finalPath}' - its path runs through a symbolic link, junction, mount point or substituted drive. `
      + 'Configure it as the full, real path');
  }
}

/**
 * Refuses a folder that is a symbolic link, junction or other reparse point. INVALID_FILE_ATTRIBUTES
 * has every bit set, so a folder that can't be examined is refused too.
 *
 * @param attributes The folder's GetFileAttributesW value.
 * @throws KeyFileError 'EACCES' when it is one.
 */
export function verifyNotReparsePoint(attributes: number, fullPath: string, folder: string): void {
  if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) !== 0) {
    throw untrusted(fullPath, `'${folder}' is a symbolic link, junction or other reparse point`);
  }
}

/**
 * Requires a trusted owner, and no Allow entry granting any of `guardedRights` ({@link GUARDED_RIGHTS}
 * for the file and folders, {@link GUARDED_ROOT_RIGHTS} for the drive root) to anyone else.
 * Inherit-only entries don't apply to the item itself, and Deny entries can only remove access, so
 * both are ignored. A missing DACL grants everyone everything, and an entry whose trustee can't be
 * read the plain way (an object ACE) can't be evaluated: both are refused.
 *
 * @throws KeyFileError 'EACCES' when the owner is untrusted, or an untrusted principal holds a guarded right.
 */
export function verifyTrustedOnly(security: WinSecurity, fullPath: string, item: string, guardedRights: number, trusted: readonly string[],
  accountName: AccountName): void {
  const why = whyUntrusted(security, item, guardedRights, trusted, 'SYSTEM, Administrators, TrustedInstaller or a trusted deployer', accountName);
  if (why !== undefined) throw untrusted(fullPath, why);
}

/** Why `item` fails {@link verifyTrustedOnly}'s rules, or undefined if it passes; `owners` names who may own it. */
function whyUntrusted(security: WinSecurity, item: string, guardedRights: number, trusted: readonly string[], owners: string,
  accountName: AccountName): string | undefined {
  const owner = security.owner;
  if (owner === null || !trusted.includes(owner)) return `'${item}' is owned by ${describe(owner, accountName)}, not ${owners}`;
  if (security.daclAbsent) return `'${item}' has no DACL, which grants every user full control`;

  for (const ace of security.aces) {
    if ((ace.flags & INHERIT_ONLY_ACE) !== 0) continue;
    switch (ace.type) {
      case AceType.denied:
      case AceType.deniedObject:
      case AceType.deniedCallback:
      case AceType.deniedCallbackObject:
        continue; // can only remove access
      case AceType.allowed:
      case AceType.allowedCallback:
        if ((ace.mask & guardedRights) !== 0 && (ace.sid === null || !trusted.includes(ace.sid))) {
          return `'${item}' grants ${describeRights(ace.mask)} to ${describe(ace.sid, accountName)}`;
        }
        continue;
      default:
        return `'${item}' has an access control entry of type 0x${hex(ace.type, 2)}, which this check can't evaluate`;
    }
  }
  return undefined;
}

/** Where a folder is on the path to the one being written into. */
export type FolderPlace = 'root' | 'above' | 'last';

/**
 * Why `folder` - the one files are to be written into ('last'), one above it, or their drive's root -
 * could be changed by someone other than `user` and the administrators, or undefined if it couldn't.
 *
 * - It is owned by SYSTEM, Administrators, TrustedInstaller or `user`.
 * - The last folder grants no one else any right to create, change or delete what is in it, or to
 *   change the folder itself; nor any of those rights on what is created in it, through an
 *   inherit-only entry, since each file written there would take it. That holds for a drive's root
 *   when it is the last folder, too.
 * - A folder above grants no one else the right to delete or rename what is in it, or to take it over.
 *   Creating new entries there is allowed: it can't affect a folder that already exists. On the
 *   drive root, Delete is ignored: a root can't be deleted, and a data drive's grants it to
 *   Authenticated Users.
 */
export function whyNotPrivateFolder(security: WinSecurity, folder: string, place: FolderPlace, user: string, accountName: AccountName): string | undefined {
  const trusted = [...ALWAYS_TRUSTED, user, OWNER_RIGHTS]; // whoever owns it is one of the trusted
  const owners = 'this user, SYSTEM, Administrators or TrustedInstaller';
  const guarded = place === 'last' ? GUARDED_RIGHTS : place === 'root' ? GUARDED_ROOT_RIGHTS : GUARDED_PARENT_RIGHTS;
  const why = whyUntrusted(security, folder, guarded, trusted, owners, accountName);
  if (why !== undefined || place !== 'last') return why;

  const inherited = security.aces.filter((ace) => (ace.flags & INHERIT_ONLY_ACE) !== 0).map((ace) => ({ ...ace, flags: ace.flags & ~INHERIT_ONLY_ACE }));
  const whyCreated = whyUntrusted({ ...security, aces: inherited }, folder, guarded, [...trusted, CREATOR_OWNER], owners, accountName);
  return whyCreated === undefined ? undefined : `${whyCreated}, on what is created in it`;
}

// How describeRights names an access mask's bits: .NET's FileSystemRights names, then the generic bits.
const RIGHT_NAMES: readonly (string | undefined)[] = [
  'ReadData', 'WriteData', 'AppendData', 'ReadExtendedAttributes', 'WriteExtendedAttributes', 'ExecuteFile',
  'DeleteSubdirectoriesAndFiles', 'ReadAttributes', 'WriteAttributes', undefined, undefined, undefined, undefined, undefined, undefined, undefined,
  'Delete', 'ReadPermissions', 'ChangePermissions', 'TakeOwnership', 'Synchronize', undefined, undefined, undefined,
  'AccessSystemSecurity', 'MaximumAllowed', undefined, undefined, 'GenericAll', 'GenericExecute', 'GenericWrite', 'GenericRead',
];

/** An access mask as hex, then the names of its bits, such as "0x00000116 (WriteData, AppendData, ...)". */
export function describeRights(mask: number): string {
  const value = mask >>> 0;
  const names: string[] = [];
  for (let bit = 0; bit < 32; bit++) {
    const flag = (2 ** bit);
    if (Math.floor(value / flag) % 2 === 1) names.push(RIGHT_NAMES[bit] ?? `0x${hex(flag, 8)}`);
  }
  return `0x${hex(value, 8)}${names.length > 0 ? ` (${names.join(', ')})` : ''}`;
}

/** The refusal of a file whose location isn't trusted (a key file, or any trusted file): `code` 'EACCES', as Node reports a path it may not use. */
export function untrusted(path: string, why: string): KeyFileError {
  return new KeyFileError('EACCES', path, `'${path}' is not trusted: ${why}. Keep it in a folder of its own that only administrators `
    + '(or a trusted deployer, see KeyFileTrust) can modify, with inherited permissions removed.');
}

function describe(sid: string | null, accountName: AccountName): string {
  if (sid === null) return 'an unknown principal';
  const name = accountName(sid);
  return name === null ? sid : `${name} (${sid})`;
}

function hex(value: number, width: number): string {
  return (value >>> 0).toString(16).toUpperCase().padStart(width, '0');
}

/**
 * Ordinal comparison ignoring case, character by character with simple case mapping, as .NET's
 * OrdinalIgnoreCase and NTFS compare names: unlike toUpperCase on the whole string, it never turns
 * one character into several ("ß" is not "SS").
 */
export function equalsIgnoreCase(first: string, second: string): boolean {
  const a = [...first];
  const b = [...second];
  return a.length === b.length && a.every((c, i) => c === b[i] || simpleUpper(c) === simpleUpper(b[i]!));
}

function simpleUpper(character: string): string {
  const upper = character.toUpperCase();
  return [...upper].length === 1 ? upper : character;
}
