import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { MAC_ACE_GENERIC_ALL, MAC_ACE_GENERIC_READ, MAC_ACE_GENERIC_WRITE, rawMacAclSetter } from '@runsecure/hkdfguard-test-support';
import { KeyFileError } from './errors.js';
import { KeyFileTrust } from './trust.js';
import { unixAddon, type MacAclEntry, type UnixAddon } from './native.js';
import {
  aclWriters, FUSE, fuseMountOf, fuseMountOwner, MAC_WRITE_RIGHTS, macAclWriters, MAX_SYMBOLIC_LINKS, mountFromProc, NETWORK_FILESYSTEMS, parentOf, parseMountinfo, posixAclWriters, resolveTrusted, unixAclWriters, verifyLocalFilesystem,
  verifyLocalMount,
  type AclWriter, type UnixFileStatus,
} from './unix.js';

/*
 * The Linux and macOS key-file location rules, checked against simulated filesystems so they run on
 * every platform. trustedfile.test.ts runs them against the real filesystem.
 */

const ROOT = 0;
const DEPLOYER = 1001;
const APP = 1002;
const DEPLOYERS_GROUP = 2001;

const KEY_FILE = '/etc/hkdfguard/keys/v1.key';
const DEPLOYER_TRUST = new KeyFileTrust({ unixUserIds: [DEPLOYER], unixGroupIds: [DEPLOYERS_GROUP] });

/** A simulated filesystem: what lstat sees, and what each symbolic link holds. */
class FileSystem {
  readonly entries = new Map<string, UnixFileStatus>();
  readonly links = new Map<string, string>();

  dir(path: string, { owner = ROOT, mode = 0o755, group = ROOT } = {}): this {
    this.entries.set(path, { ownerId: owner, groupId: group, mode, type: 'directory' });
    return this;
  }

  file(path: string, { owner = ROOT, mode = 0o640, group = ROOT } = {}): this {
    this.entries.set(path, { ownerId: owner, groupId: group, mode, type: 'regular file' });
    return this;
  }

  link(path: string, target: string, owner = ROOT): this {
    this.entries.set(path, { ownerId: owner, groupId: owner, mode: 0o777, type: 'symbolic link' });
    this.links.set(path, target);
    return this;
  }

  other(path: string): this {
    this.entries.set(path, { ownerId: ROOT, groupId: ROOT, mode: 0o640, type: 'other' });
    return this;
  }

  resolve(path: string, trust = KeyFileTrust.administratorsOnly): string {
    return resolveTrusted(path, trust, (p) => this.entries.get(p), (p) => this.links.get(p));
  }
}

const standard = () => new FileSystem().dir('/').dir('/etc').dir('/etc/hkdfguard').dir('/etc/hkdfguard/keys');

/** Asserts `fn` throws a KeyFileError with `code` whose message holds every one of `contains`. */
function refused(fn: () => unknown, code: string, ...contains: string[]): void {
  assert.throws(fn, (e: unknown) => {
    assert.ok(e instanceof KeyFileError, String(e));
    assert.equal(e.code, code, e.message);
    for (const s of contains) assert.ok(e.message.includes(s), `"${e.message}" lacks "${s}"`);
    return true;
  });
}

describe('Unix key-file location rules', () => {
  it('resolve a root-owned path', () => {
    assert.equal(standard().file(KEY_FILE).resolve(KEY_FILE), KEY_FILE);
  });

  it('never refuse a file for being readable by others', () => {
    assert.equal(standard().file(KEY_FILE, { mode: 0o644 }).resolve(KEY_FILE), KEY_FILE);
  });

  it('refuse a file owned by the application', () => {
    refused(() => standard().file(KEY_FILE, { owner: APP, group: APP }).resolve(KEY_FILE), 'EACCES', 'uid 1002', 'not trusted');
  });

  it('resolve a file owned by a trusted deployer', () => {
    assert.equal(standard().file(KEY_FILE, { owner: DEPLOYER, group: DEPLOYER }).resolve(KEY_FILE, DEPLOYER_TRUST), KEY_FILE);
  });

  it('refuse a directory owned by an untrusted user', () => {
    refused(() => standard().dir('/etc/hkdfguard/keys', { owner: APP, group: APP }).file(KEY_FILE).resolve(KEY_FILE), 'EACCES', "'/etc/hkdfguard/keys'");
  });

  it('refuse an untrusted root, and one that cannot be examined', () => {
    refused(() => standard().dir('/', { mode: 0o777 }).file(KEY_FILE).resolve(KEY_FILE), 'EACCES');
    refused(() => new FileSystem().resolve(KEY_FILE), 'EACCES');
  });

  it('refuse a world-writable directory even with the sticky bit', () => {
    const fs = new FileSystem().dir('/').dir('/tmp', { mode: 0o1777 }).dir('/tmp/keys').file('/tmp/keys/v1.key');
    refused(() => fs.resolve('/tmp/keys/v1.key'), 'EACCES', 'writable by every user');
  });

  it('refuse a world-writable file whatever is trusted', () => {
    refused(() => standard().file(KEY_FILE, { mode: 0o777 }).resolve(KEY_FILE, DEPLOYER_TRUST), 'EACCES');
  });

  it('refuse group-writable unless the group is trusted', () => {
    const fs = standard().dir('/etc/hkdfguard/keys', { mode: 0o775, group: DEPLOYERS_GROUP }).file(KEY_FILE, { mode: 0o660, group: DEPLOYERS_GROUP });
    refused(() => fs.resolve(KEY_FILE), 'EACCES', 'group 2001');
    assert.equal(fs.resolve(KEY_FILE, DEPLOYER_TRUST), KEY_FILE);
  });

  it('refuse group-writable by another group even with a trusted group', () => {
    refused(() => standard().file(KEY_FILE, { mode: 0o660, group: APP }).resolve(KEY_FILE, DEPLOYER_TRUST), 'EACCES');
  });

  it("follow a root-owned symbolic link and check its target (macOS's /etc)", () => {
    const fs = new FileSystem().dir('/').link('/etc', 'private/etc').dir('/private').dir('/private/etc').dir('/private/etc/hkdfguard')
      .file('/private/etc/hkdfguard/v1.key');
    assert.equal(fs.resolve('/etc/hkdfguard/v1.key'), '/private/etc/hkdfguard/v1.key');
  });

  it('restart from root for an absolute symbolic link', () => {
    assert.equal(standard().file(KEY_FILE).dir('/srv').link('/srv/current.key', KEY_FILE).resolve('/srv/current.key'), KEY_FILE);
  });

  it('never follow a symbolic link owned by an untrusted user', () => {
    const fs = standard().file(KEY_FILE).dir('/srv').link('/srv/current.key', KEY_FILE, APP);
    refused(() => fs.resolve('/srv/current.key'), 'EACCES', 'symbolic link owned by uid 1002');
  });

  it('follow a symbolic link owned by a trusted deployer', () => {
    const fs = standard().file(KEY_FILE).dir('/srv').link('/srv/current.key', KEY_FILE, DEPLOYER);
    assert.equal(fs.resolve('/srv/current.key', DEPLOYER_TRUST), KEY_FILE);
  });

  it('refuse a symbolic link into an untrusted directory', () => {
    const fs = standard().dir('/home').dir('/home/app', { owner: APP, group: APP }).file('/home/app/v1.key', { owner: APP, group: APP })
      .link(KEY_FILE, '/home/app/v1.key');
    refused(() => fs.resolve(KEY_FILE), 'EACCES');
  });

  it('refuse a symbolic link loop', () => {
    refused(() => new FileSystem().dir('/').link('/a', '/b').link('/b', '/a').resolve('/a'), 'EACCES', `more than ${MAX_SYMBOLIC_LINKS} symbolic links`);
  });

  it('refuse a symbolic link that cannot be read', () => {
    const fs = standard().file(KEY_FILE).dir('/srv').link('/srv/current.key', KEY_FILE);
    fs.links.delete('/srv/current.key');
    refused(() => fs.resolve('/srv/current.key'), 'EACCES', 'could not be read as a symbolic link');
  });

  it('report every path accepted, the folders before a symbolic link included', () => {
    const fs = standard().file(KEY_FILE).dir('/srv').dir('/srv/mnt').link('/srv/mnt/key', KEY_FILE);
    const accepted: string[] = [];
    assert.equal(resolveTrusted('/srv/mnt/key', KeyFileTrust.administratorsOnly, (p) => fs.entries.get(p), (p) => fs.links.get(p), () => [],
      (p) => accepted.push(p)), KEY_FILE);
    assert.deepEqual(accepted, ['/', '/srv', '/srv/mnt', '/etc', '/etc/hkdfguard', '/etc/hkdfguard/keys', KEY_FILE]);
  });

  it('resolve . and .. after links, the way the kernel does', () => {
    const fs = standard().file(KEY_FILE);
    assert.equal(fs.resolve('/etc/./hkdfguard/keys/../keys//v1.key'), KEY_FILE);
    assert.equal(fs.resolve('/../etc/hkdfguard/keys/v1.key'), KEY_FILE);
  });

  it('report a missing file, and a path through a file, as not found', () => {
    refused(() => standard().resolve(KEY_FILE), 'ENOENT', 'was not found');
    refused(() => standard().file(KEY_FILE).resolve(`${KEY_FILE}/more`), 'ENOENT', 'not a directory');
  });

  it('refuse a directory or a device', () => {
    refused(() => standard().resolve('/etc/hkdfguard/keys'), 'EACCES', 'not a regular file');
    refused(() => standard().other(KEY_FILE).resolve(KEY_FILE), 'EACCES', 'not a regular file');
  });

  it('refuse a relative path as an argument error', () => {
    assert.throws(() => standard().resolve('keys/v1.key'), (e: unknown) => e instanceof InvalidArgumentError && e.message.includes('not an absolute path'));
  });

  it('pass on an error examining a component', () => {
    const fs = standard().file(KEY_FILE);
    const failing = (path: string) => {
      if (path === '/etc/hkdfguard') throw new KeyFileError('EACCES', path, 'EACCES from lstat');
      return fs.entries.get(path);
    };
    assert.throws(() => resolveTrusted(KEY_FILE, KeyFileTrust.administratorsOnly, failing, () => undefined), /EACCES from lstat/);
  });

  it('take the lexical parent of a path', () => {
    assert.equal(parentOf('/etc/hkdfguard'), '/etc');
    assert.equal(parentOf('/etc'), '/');
    assert.equal(parentOf('/'), '/');
  });
});

describe('access control lists', () => {
  /** A Linux system.posix_acl_access value: version 2, then each entry's tag, permissions and id. */
  const posixAcl = (...entries: [tag: number, perm: number, id?: number][]) => {
    const bytes = new Uint8Array(4 + entries.length * 8);
    const view = new DataView(bytes.buffer);
    view.setUint32(0, 2, true);
    entries.forEach(([tag, perm, id = 0xffffffff], i) => {
      view.setUint16(4 + i * 8, tag, true);
      view.setUint16(6 + i * 8, perm, true);
      view.setUint32(8 + i * 8, id, true);
    });
    return bytes;
  };
  const [USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20];
  const RWX = 7;
  const RX = 5;

  it('reads the named users and groups a POSIX ACL lets write, as its mask leaves them', () => {
    // root:deploy 2770 key folder, with www-data (33) given rwx by setfacl: the mask shows as the group's bits.
    const acl = posixAcl([USER_OBJ, RWX], [USER, RWX, 33], [GROUP_OBJ, RWX], [GROUP, RX, 4000], [GROUP, RWX, DEPLOYERS_GROUP], [MASK, RWX], [OTHER, 0]);
    assert.deepEqual(posixAclWriters(acl), [{ kind: 'user', id: 33, rights: 'write' }, { kind: 'group', id: DEPLOYERS_GROUP, rights: 'write' }]);
    // A mask without write leaves no named entry able to write, whatever it says.
    assert.deepEqual(posixAclWriters(posixAcl([USER_OBJ, RWX], [USER, RWX, 33], [GROUP_OBJ, RX], [MASK, RX], [OTHER, 0])), []);
    // A minimal ACL - the permission bits alone - names no one.
    assert.deepEqual(posixAclWriters(posixAcl([USER_OBJ, RWX], [GROUP_OBJ, RX], [OTHER, RX])), []);
  });

  it("refuses a POSIX ACL it can't read", () => {
    for (const bytes of [new Uint8Array(0), new Uint8Array([1, 0, 0, 0]), posixAcl([USER, RWX, 33]).subarray(0, 9)]) {
      assert.throws(() => posixAclWriters(bytes), /form this does not read/);
    }
  });

  it('reads the principals a macOS ACL lets change a path: allow entries for the path itself', () => {
    const entries: MacAclEntry[] = [
      { allow: true, inheritOnly: false, kind: 'group', id: 12, rights: 0b1 }, // everyone: write data
      { allow: false, inheritOnly: false, kind: 'user', id: 501, rights: 0b100 }, // deny: takes nothing
      { allow: true, inheritOnly: true, kind: 'user', id: 501, rights: 0b1 }, // only for what is created inside
      { allow: true, inheritOnly: false, kind: 'user', id: 502, rights: 0 }, // read rights only
      { allow: true, inheritOnly: false, kind: 'unknown', id: -1, rights: 0b10000000 },
    ];
    assert.deepEqual(macAclWriters(entries), [
      { kind: 'group', id: 12, rights: MAC_WRITE_RIGHTS[0] },
      { kind: 'unknown', id: -1, rights: 'change owner' },
    ]);
  });

  it('refuses a folder or file whose ACL lets an untrusted principal write, and passes trusted ones', () => {
    const writers = new Map<string, AclWriter[]>();
    const resolve = (trust: KeyFileTrust) => resolveTrusted(KEY_FILE, trust, (p) => fs.entries.get(p), (p) => fs.links.get(p), (p) => writers.get(p) ?? []);
    const fs = standard().file(KEY_FILE);
    assert.equal(resolve(KeyFileTrust.administratorsOnly), KEY_FILE);

    writers.set('/etc/hkdfguard', [{ kind: 'user', id: APP, rights: 'write' }]);
    refused(() => resolve(DEPLOYER_TRUST), 'EACCES', "'/etc/hkdfguard' has an access control list letting uid 1002", 'not trusted');
    writers.set('/etc/hkdfguard', [{ kind: 'user', id: DEPLOYER, rights: 'write' }, { kind: 'group', id: DEPLOYERS_GROUP, rights: 'write' }]);
    assert.equal(resolve(DEPLOYER_TRUST), KEY_FILE);
    refused(() => resolve(KeyFileTrust.administratorsOnly), 'EACCES', 'uid 1001');

    writers.set(KEY_FILE, [{ kind: 'group', id: 12, rights: 'write data (add file)' }]);
    refused(() => resolve(DEPLOYER_TRUST), 'EACCES', `'${KEY_FILE}' has an access control list letting gid 12`, 'write data');
    writers.set(KEY_FILE, [{ kind: 'unknown', id: -1, rights: 'delete' }]);
    refused(() => resolve(DEPLOYER_TRUST), 'EACCES', 'resolves to no user or group');
    writers.set(KEY_FILE, [{ kind: 'user', id: ROOT, rights: 'write' }]);
    assert.equal(resolve(DEPLOYER_TRUST), KEY_FILE);
  });

  it('names the generic rights and an unknown one a macOS entry grants, as rights that let a principal write', () => {
    const entries: MacAclEntry[] = [
      { allow: true, inheritOnly: false, kind: 'group', id: 12, rights: 1 << 8 },
      { allow: true, inheritOnly: false, kind: 'group', id: 12, rights: 1 << 9 },
      { allow: true, inheritOnly: false, kind: 'group', id: 12, rights: 1 << 10 },
    ];
    assert.deepEqual(macAclWriters(entries).map((w) => w.rights), ['generic all', 'generic write', 'a right this check does not know']);
    assert.equal(MAC_WRITE_RIGHTS.length, 11);
  });

  it("reads a macOS entry granting only a generic right, which libc can't name, from the real ACL", (t) => {
    const setRawAcl = rawMacAclSetter();
    if (process.platform !== 'darwin' || setRawAcl === null) {
      t.skip('macOS, with /usr/bin/cc to set a raw ACL');
      return;
    }
    const folder = mkdtempSync(join(tmpdir(), 'hkdfguard-acl-'));
    const path = join(folder, 'v1.key');
    writeFileSync(path, 'x');
    try {
      for (const [rights, named] of [[MAC_ACE_GENERIC_WRITE, 'generic write'], [MAC_ACE_GENERIC_ALL, 'generic all'], [1 << 30, 'a right this check does not know']] as const) {
        setRawAcl(path, rights);
        assert.deepEqual(aclWriters(path, unixAddon(), 'darwin'), [{ kind: 'group', id: 12, rights: named }]);
        execFileSync('chmod', ['-N', path]);
      }
      setRawAcl(path, MAC_ACE_GENERIC_READ);
      assert.deepEqual(aclWriters(path, unixAddon(), 'darwin'), []);
      // Entries read by position from both forms stay paired: a deny, a read-only grant, and a write grant.
      execFileSync('chmod', ['-N', path]);
      execFileSync('chmod', ['+a', 'everyone deny delete', path]);
      execFileSync('chmod', ['+a', 'user:nobody allow read', path]);
      execFileSync('chmod', ['+a', 'group:staff allow append', path]);
      assert.deepEqual(aclWriters(path, unixAddon(), 'darwin'), [{ kind: 'group', id: 20, rights: 'append data (add subdirectory)' }]);
    } finally {
      execFileSync('chmod', ['-N', path]);
      rmSync(folder, { recursive: true, force: true });
    }
  });

  it("reads a path's ACL through the add-on, refusing one it can't read, on Linux and macOS alike", () => {
    const linux: UnixAddon = {
      posixAcl: (path) => (path === '/none' ? null : path === '/broken' ? 5 : posixAcl([USER_OBJ, RWX], [USER, RWX, 33], [GROUP_OBJ, RX], [MASK, RWX], [OTHER, 0])),
    };
    assert.deepEqual(aclWriters('/none', linux, 'linux'), []);
    assert.deepEqual(aclWriters('/x', linux, 'linux'), [{ kind: 'user', id: 33, rights: 'write' }]);
    refused(() => aclWriters('/broken', linux, 'linux'), 'EACCES', 'could not be read (errno 5)');
    refused(() => aclWriters('/x', { posixAcl: () => new Uint8Array([9, 9, 9]) }, 'linux'), 'EACCES', 'form this does not read');

    const mac: UnixAddon = { extendedAcl: (path) => (path === '/broken' ? 13 : [{ allow: true, inheritOnly: false, kind: 'group', id: 12, rights: 1 }]) };
    assert.deepEqual(aclWriters('/x', mac, 'darwin'), [{ kind: 'group', id: 12, rights: MAC_WRITE_RIGHTS[0] }]);
    refused(() => aclWriters('/broken', mac, 'darwin'), 'EACCES', 'errno 13');
  });

  it("counts a macOS entry only new files inherit when a folder's contents matter", () => {
    const mac: UnixAddon = { extendedAcl: () => [{ allow: true, inheritOnly: true, kind: 'user', id: 501, rights: 1 }] };
    assert.deepEqual(unixAclWriters('/x', false, mac, 'darwin'), []);
    assert.deepEqual(unixAclWriters('/x', true, mac, 'darwin'), [{ kind: 'user', id: 501, rights: MAC_WRITE_RIGHTS[0] }]);
  });
});

describe('verifyLocalFilesystem', () => {
  const EXT4 = 0xef53;
  const NFS = 0x6969;
  const typesOf = (types: Record<string, number>) => (path: string) => types[path] ?? EXT4;

  it('accepts a path on local filesystems all the way up', () => {
    const seen: string[] = [];
    verifyLocalFilesystem(KEY_FILE, KEY_FILE, (path) => { seen.push(path); return EXT4; });
    assert.deepEqual(seen, [KEY_FILE, '/etc/hkdfguard/keys', '/etc/hkdfguard', '/etc', '/']);
    // tmpfs, overlayfs and FUSE that root mounted - a container's own filesystems - aren't refused,
    // nor is Docker Desktop's fakeowner bind mount (decision D22).
    const rootFuse = { device: '0:46', mountPoint: '/', fstype: 'fuse.fuse-overlayfs', superOptions: 'rw,user_id=0,group_id=0' };
    for (const type of [0x01021994, 0x794c7630, FUSE, 0x6a656a63]) verifyLocalFilesystem(KEY_FILE, KEY_FILE, () => type, () => rootFuse);
  });

  it('refuses FUSE that root did not mount', () => {
    const fuseAt = (types: Record<string, number>) => (path: string) => types[path] ?? EXT4;
    const mount = (superOptions: string, fstype = 'fuse.sshfs') => () => ({ device: '0:47', mountPoint: '/etc/hkdfguard', fstype, superOptions });
    const onFuse = fuseAt({ [KEY_FILE]: FUSE, '/etc/hkdfguard/keys': FUSE, '/etc/hkdfguard': FUSE });
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, onFuse, mount('rw,user_id=1000,group_id=1000,allow_other')),
      'EPERM', `'${KEY_FILE}' is on a FUSE filesystem (fuse.sshfs) that user id 1000 mounted`, 'root mounted');
    // A folder above the file on user FUSE is refused as well.
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, fuseAt({ '/etc/hkdfguard': FUSE }), mount('rw,user_id=1000')),
      'EPERM', "'/etc/hkdfguard' is on a FUSE filesystem");
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, onFuse, mount('rw,group_id=0')), 'EPERM', 'an unknown account mounted');
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, onFuse, mount('rw,user_id=0', 'ext4')), 'EPERM', "wasn't found");
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, onFuse, () => undefined), 'EPERM', "wasn't found");
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, onFuse, () => { throw Object.assign(new Error('gone'), { code: 'ENOENT' }); }),
      'EPERM', "couldn't be read from /proc/self/mountinfo (ENOENT)");
    // Root's FUSE all the way up passes, and every FUSE folder is checked.
    const asked: string[] = [];
    verifyLocalFilesystem(KEY_FILE, KEY_FILE, onFuse, (item) => { asked.push(item); return mount('rw,user_id=0,group_id=0')(); });
    assert.deepEqual(asked, [KEY_FILE, '/etc/hkdfguard/keys', '/etc/hkdfguard']);
  });

  it('checks the folders a symbolic link led away from too', () => {
    // /srv/fuse is a user's FUSE mount holding a "root-owned" link to the real, trusted file (security review LM7).
    const accepted = ['/', '/srv', '/srv/fuse', '/etc', '/etc/hkdfguard', '/etc/hkdfguard/keys', KEY_FILE];
    const userFuse = () => ({ device: '0:47', mountPoint: '/srv/fuse', fstype: 'fuse.sshfs', superOptions: 'rw,user_id=1000' });
    const rootFuse = () => ({ device: '0:47', mountPoint: '/srv/fuse', fstype: 'fuse.sshfs', superOptions: 'rw,user_id=0' });
    const fuseAt = (path: string) => (item: string) => (item === path ? FUSE : EXT4);
    verifyLocalFilesystem('/srv/fuse/key', KEY_FILE, fuseAt('/srv/fuse'), userFuse); // the resolved file's folders alone: nothing to see
    refused(() => verifyLocalFilesystem('/srv/fuse/key', KEY_FILE, fuseAt('/srv/fuse'), userFuse, accepted), 'EPERM',
      "'/srv/fuse' is on a FUSE filesystem (fuse.sshfs) that user id 1000 mounted");
    refused(() => verifyLocalFilesystem('/srv/fuse/key', KEY_FILE, typesOf({ '/srv': NFS }), userFuse, accepted), 'EACCES', "'/srv' is on NFS");
    verifyLocalFilesystem('/srv/fuse/key', KEY_FILE, fuseAt('/srv/fuse'), rootFuse, accepted);
  });

  it('refuses a host-shared virtiofs folder with its own message', () => {
    const virtiofs = () => ({ device: '0:50', mountPoint: '/etc/hkdfguard', fstype: 'virtiofs', superOptions: 'rw' });
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, (item) => (item === '/etc/hkdfguard' ? FUSE : EXT4), virtiofs), 'EPERM',
      "'/etc/hkdfguard' is in a host-shared virtiofs folder");
  });

  const MOUNTINFO = [
    '22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,errors=remount-ro',
    '40 22 0:45 / /run/user/1000/doc rw,nosuid,nodev,relatime shared:20 - fuse.portal portal rw,user_id=1000,group_id=1000',
    '41 22 0:46 / /srv/root\\040fuse rw,relatime - fuse.sshfs root@host:/ rw,user_id=0,group_id=0,allow_other',
    '42 22 0:47 / /etc/hkdfguard rw shared:30 master:2 - fuse.sshfs me@host:/ rw,user_id=1000,group_id=1000,allow_other',
    '43 42 0:48 / /etc/hkdfguard rw - fuseblk /dev/sdb1 rw,user_id=0,group_id=0',
    'not a mountinfo line',
    '',
  ].join('\n');

  it('parses each line, undoing octal escapes and skipping optional fields', () => {
    const mounts = parseMountinfo(MOUNTINFO);
    assert.equal(mounts.length, 5);
    assert.deepEqual(mounts[0], { device: '8:1', mountPoint: '/', fstype: 'ext4', superOptions: 'rw,errors=remount-ro' });
    assert.equal(mounts[2]!.mountPoint, '/srv/root fuse');
    assert.deepEqual(mounts[3], { device: '0:47', mountPoint: '/etc/hkdfguard', fstype: 'fuse.sshfs', superOptions: 'rw,user_id=1000,group_id=1000,allow_other' });
  });

  it('finds the mount holding a path by device and longest mount point, the last mounted winning', () => {
    const mounts = parseMountinfo(MOUNTINFO);
    assert.equal(fuseMountOf(mounts, '/etc/passwd', '8:1')?.fstype, 'ext4');
    assert.equal(fuseMountOf(mounts, '/run/user/1000/doc/x', '0:45')?.fstype, 'fuse.portal');
    assert.equal(fuseMountOf(mounts, '/srv/root fuse/key', '0:46')?.superOptions, 'rw,user_id=0,group_id=0,allow_other');
    // Mounted over: each device finds its own mount.
    assert.equal(fuseMountOf(mounts, '/etc/hkdfguard/keys/k', '0:48')?.fstype, 'fuseblk');
    assert.equal(fuseMountOf(mounts, '/etc/hkdfguard/keys/k', '0:47')?.fstype, 'fuse.sshfs');
    // A sibling whose name only starts with the mount point isn't on it.
    assert.equal(fuseMountOf(mounts, '/etc/hkdfguardx/k', '0:47'), undefined);
    assert.equal(fuseMountOf(mounts, '/etc/passwd', '9:9'), undefined);
  });

  it("reads the owner from user_id=", () => {
    const owner = (superOptions: string) => fuseMountOwner({ device: '0:1', mountPoint: '/', fstype: 'fuse', superOptions });
    assert.equal(owner('rw,user_id=0,group_id=0'), 0);
    assert.equal(owner('rw,user_id=1000,group_id=1000'), 1000);
    assert.equal(owner('rw,group_id=0'), undefined);
    assert.equal(owner('rw,user_id=,group_id=0'), undefined);
    assert.equal(owner('rw,user_id=0x0'), undefined);
  });

  it('finds the real mounts of / and /proc on Linux', { skip: process.platform !== 'linux' }, () => {
    assert.ok(mountFromProc('/'));
    assert.equal(mountFromProc('/proc/self')?.fstype, 'proc');
  });

  it('refuses a file, or a folder above it, on a network filesystem', () => {
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, typesOf({ [KEY_FILE]: NFS })), 'EACCES', 'is not trusted', `'${KEY_FILE}' is on NFS`);
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, typesOf({ '/etc/hkdfguard': NFS })), 'EACCES', "'/etc/hkdfguard' is on NFS");
    for (const [type, name] of NETWORK_FILESYSTEMS) refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, () => type), 'EACCES', `is on ${name},`);
    // 9P (WSL2's /mnt/c, virtual machine shares), VirtualBox shared folders and the kernel's own AFS.
    for (const [type, name] of [[0x01021997, '9P'], [0x786f4256, 'vboxsf'], [0x6b414653, 'kAFS']] as const) {
      refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, () => type), 'EACCES', name);
    }
    // Security review X-1: every type the other bindings refuse, by its number, so that one dropped
    // from the list, or mistyped there, fails.
    assert.deepEqual([...NETWORK_FILESYSTEMS.keys()].sort((a, b) => a - b), [
      0x517b, 0x564c, 0x6969, 0x00c36400, 0x01021997, 0x01161970, 0x013111a8, 0x0bd00bd0, 0x19830326, 0x20030528, 0x47504653,
      0x5346414f, 0x61636673, 0x6b414653, 0x73757245, 0x7461636f, 0x786f4256, 0x7c7c6673, 0xaad7aaea, 0xbacbacbc, 0xbeefdead,
      0xfe534d42, 0xff534d42,
    ]);
    // As a 32-bit long gives CIFS's magic number: negative.
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, () => 0xff534d42 | 0), 'EACCES', 'is on CIFS (SMB)');
  });

  it("refuses a path whose filesystem can't be read", () => {
    const failing = () => { throw Object.assign(new Error('statfs failed'), { code: 'ENOSYS' }); };
    refused(() => verifyLocalFilesystem(KEY_FILE, KEY_FILE, failing), 'EACCES', "couldn't be read (ENOSYS)");
  });
});

describe('verifyLocalMount (macOS)', () => {
  const APFS = { local: true, type: 'apfs', owner: 0 };
  const mountedAt = (mounts: Record<string, { local: boolean; type: string; ownershipIgnored?: boolean; owner?: number } | number>) => (path: string) => mounts[path] ?? APFS;

  it('accepts a path on local filesystems all the way up', () => {
    const seen: string[] = [];
    verifyLocalMount(KEY_FILE, KEY_FILE, (path) => { seen.push(path); return APFS; });
    assert.deepEqual(seen, [KEY_FILE, '/etc/hkdfguard/keys', '/etc/hkdfguard', '/etc', '/']);
    for (const type of ['hfs', 'devfs', 'exfat', 'msdos']) verifyLocalMount(KEY_FILE, KEY_FILE, () => ({ local: true, type, owner: 0 }));
  });

  it("refuses a file, or a folder above it, on a filesystem the kernel doesn't count as local", () => {
    for (const type of ['nfs', 'smbfs', 'afpfs', 'webdav']) {
      refused(() => verifyLocalMount(KEY_FILE, KEY_FILE, mountedAt({ [KEY_FILE]: { local: false, type } })), 'EACCES', 'is not trusted', `'${KEY_FILE}' is on ${type},`);
      refused(() => verifyLocalMount(KEY_FILE, KEY_FILE, mountedAt({ '/etc/hkdfguard': { local: false, type } })), 'EACCES', `'/etc/hkdfguard' is on ${type},`);
    }
    refused(() => verifyLocalMount(KEY_FILE, KEY_FILE, () => ({ local: false, type: '' })), 'EACCES', "a filesystem that isn't local");
  });

  it("refuses a path whose filesystem can't be read", () => {
    refused(() => verifyLocalMount(KEY_FILE, KEY_FILE, mountedAt({ '/etc': 13 })), 'EACCES', "the filesystem '/etc' is on couldn't be read (errno 13)");
  });

  it('refuses a file, or a folder above it, on a volume mounted with ownership ignored', () => {
    for (const at of [KEY_FILE, '/etc/hkdfguard']) {
      refused(() => verifyLocalMount(KEY_FILE, KEY_FILE, mountedAt({ [at]: { local: true, type: 'apfs', ownershipIgnored: true, owner: 0 } })), 'EACCES',
        `'${at}' is on a volume mounted with ownership ignored`);
    }
    verifyLocalMount(KEY_FILE, KEY_FILE, () => ({ local: true, type: 'apfs', ownershipIgnored: false, owner: 0 }));
  });

  it('refuses a file, or a folder above it, on a volume an ordinary user mounted, whatever its type', () => {
    // A disk image attached with `hdiutil attach -owners on`: local, owners kept, apfs or hfs - and
    // the owners and modes in it are whatever the image says (security review L28).
    for (const type of ['apfs', 'hfs', 'macfuse', 'fskit']) {
      for (const at of [KEY_FILE, '/etc/hkdfguard']) {
        refused(() => verifyLocalMount(KEY_FILE, KEY_FILE, mountedAt({ [at]: { local: true, type, ownershipIgnored: false, owner: 501 } })), 'EPERM',
          `'${at}' is on a volume (${type}) that user id 501 mounted`, 'volumes root mounted');
      }
    }
    refused(() => verifyLocalMount(KEY_FILE, KEY_FILE, mountedAt({ '/etc': { local: true, type: 'apfs' } })), 'EPERM',
      'an unknown account', 'npm rebuild');
  });

  it('checks the folders a symbolic link led away from too', () => {
    // /srv/mnt is a user's volume holding a root-owned link to the real, trusted file (security review LM7).
    const accepted = ['/', '/srv', '/srv/mnt', '/etc', '/etc/hkdfguard', '/etc/hkdfguard/keys', KEY_FILE];
    const userVolume = mountedAt({ '/srv/mnt': { local: true, type: 'apfs', owner: 501 } });
    verifyLocalMount('/srv/mnt/key', KEY_FILE, userVolume); // the resolved file's folders alone: nothing to see
    refused(() => verifyLocalMount('/srv/mnt/key', KEY_FILE, userVolume, accepted), 'EPERM', "'/srv/mnt' is on a volume (apfs) that user id 501");
    refused(() => verifyLocalMount('/srv/mnt/key', KEY_FILE, mountedAt({ '/srv/mnt': { local: false, type: 'nfs' } }), accepted), 'EACCES',
      "'/srv/mnt' is on nfs");
    const seen: string[] = [];
    verifyLocalMount('/srv/mnt/key', KEY_FILE, (path) => { seen.push(path); return APFS; }, accepted);
    assert.deepEqual(seen, [KEY_FILE, '/etc/hkdfguard/keys', '/etc/hkdfguard', '/etc', '/', '/srv', '/srv/mnt']);
  });

  it("reads this Mac's own volumes as keeping owners", { skip: process.platform !== 'darwin' && 'macOS only' }, () => {
    const filesystem = unixAddon().filesystem!;
    for (const path of ['/', '/System/Volumes/Data', '/private/etc']) {
      const mounted = filesystem(path);
      assert.ok(typeof mounted === 'object' && mounted.local && mounted.ownershipIgnored === false && mounted.owner === 0, `${path}: ${JSON.stringify(mounted)}`);
    }
  });
});
