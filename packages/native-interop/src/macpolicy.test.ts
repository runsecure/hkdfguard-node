import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { NotInstalledError, UnsupportedPlatformError, UntrustedError } from './errors.js';
import {
  MAC_ALLOWED_DYLD_PREFIX, MAC_CODE_REQUIREMENT, MAC_SYSTEM_DIRECTORY, MAC_SYSTEM_PATH, MAC_TEAM_ID, macChoosePath, macParentOf, macRefuseShadowing,
  macRequireSupportedPlatform, macRevocationRefuses, macUserPath, macVerifyLoadedImage, macVerifyLocation, macVerifyNotRevoked, macVerifySignature, PROBE_EXPORT,
} from './macpolicy.js';
import { ENOENT, ENOTDIR, FileType, type AclWriteGrant, type FileStatus } from './unixpath.js';

const ROOT = 0, USER = 501, OTHER_USER = 502, WHEEL = 0, ADMIN = 80, STAFF = 20;
const HOME = '/Users/dev';
const SYSTEM_OWNERS = [ROOT];
const USER_OWNERS = [ROOT, USER];

const dir = (uid: number, gid: number, perm: number): FileStatus => ({ uid, gid, perm, type: FileType.Directory });
const file = (uid: number, gid: number, perm: number): FileStatus => ({ uid, gid, perm, type: FileType.Regular });

const systemInstall = () => new Map<string, FileStatus>([
  ['/', dir(ROOT, WHEEL, 0o755)],
  ['/Library', dir(ROOT, WHEEL, 0o755)],
  ['/Library/Application Support', dir(ROOT, ADMIN, 0o755)],
  ['/Library/Application Support/HkdfGuard', dir(ROOT, WHEEL, 0o755)],
  [MAC_SYSTEM_DIRECTORY, dir(ROOT, WHEEL, 0o755)],
  [MAC_SYSTEM_PATH, file(ROOT, WHEEL, 0o644)],
]);

const userInstall = () => new Map<string, FileStatus>([
  ['/', dir(ROOT, WHEEL, 0o755)],
  ['/Users', dir(ROOT, ADMIN, 0o755)],
  [HOME, dir(USER, STAFF, 0o755)],
  [`${HOME}/.hkdfguard`, dir(USER, STAFF, 0o700)],
  [`${HOME}/.hkdfguard/v1`, dir(USER, STAFF, 0o700)],
  [macUserPath(HOME), file(USER, STAFF, 0o644)],
]);

function verify(fs: Map<string, FileStatus>, path: string, owners: number[]): void {
  macVerifyLocation(path, (p) => fs.get(p) ?? assert.fail(`lstat('${p}') failed`), owners);
}

function untrusted(fn: () => unknown, ...contains: string[]): void {
  assert.throws(fn, (e: unknown) => {
    assert.ok(e instanceof UntrustedError, String(e));
    for (const s of contains) assert.ok(e.message.includes(s), `'${e.message}' does not contain '${s}'`);
    return true;
  });
}

describe('macOS platform', () => {
  it('accepts arm64 on macOS 13 or later', () => {
    for (const version of ['13.0', '15.4', '26.6.2']) assert.doesNotThrow(() => macRequireSupportedPlatform('arm64', version), version);
  });

  it('refuses x64, naming Rosetta, and every other architecture', () => {
    assert.throws(() => macRequireSupportedPlatform('x64', '15.0'), (e: unknown) => e instanceof UnsupportedPlatformError && /Apple silicon/.test(e.message) && /Rosetta/.test(e.message));
    for (const arch of ['ia32', 'arm']) {
      assert.throws(() => macRequireSupportedPlatform(arch, '15.0'), (e: unknown) => e instanceof UnsupportedPlatformError && e.message.includes(arch));
    }
  });

  it('refuses macOS older than 13, or an unknown version', () => {
    assert.throws(() => macRequireSupportedPlatform('arm64', '12.7.6'), (e: unknown) => e instanceof UnsupportedPlatformError && /macOS 13/.test(e.message) && /12\.7\.6/.test(e.message));
    assert.throws(() => macRequireSupportedPlatform('arm64', ''), UnsupportedPlatformError);
  });
});

describe('macOS locations', () => {
  it('are the agreed paths', () => {
    assert.equal(MAC_SYSTEM_PATH, '/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib');
    assert.equal(macUserPath('/Users/dev'), '/Users/dev/.hkdfguard/v1/libhkdfguard.dylib');
    assert.equal(macUserPath('/Users/dev/'), '/Users/dev/.hkdfguard/v1/libhkdfguard.dylib');
  });

  it('prefer the system install, even when a user install exists, allowed or not', () => {
    for (const allowUserInstall of [true, false]) {
      assert.deepEqual(macChoosePath(() => 0, HOME, allowUserInstall), { path: MAC_SYSTEM_PATH, isSystem: true });
    }
  });

  it('use the user install only when there is no system install, and the application allowed it', () => {
    for (const errno of [ENOENT, ENOTDIR]) {
      assert.deepEqual(macChoosePath((p) => (p === macUserPath(HOME) ? 0 : errno), HOME, true), { path: macUserPath(HOME), isSystem: false });
    }
  });

  it('refuse a user install the application did not allow, saying how to opt in and where to install instead', () => {
    for (const errno of [ENOENT, ENOTDIR]) {
      assert.throws(() => macChoosePath((p) => (p === macUserPath(HOME) ? 0 : errno), HOME, false),
        (e: unknown) => e instanceof UntrustedError && e.message.includes(macUserPath(HOME)) && e.message.includes('allowMacUserInstall()')
          && e.message.includes(MAC_SYSTEM_PATH));
    }
  });

  it('refuse rather than fall back when the system install cannot be examined', () => {
    for (const errno of [13, 62, 5]) {
      const probed: string[] = [];
      untrusted(() => macChoosePath((p) => { probed.push(p); return errno; }, HOME, true), MAC_SYSTEM_PATH, `errno ${errno}`);
      assert.deepEqual(probed, [MAC_SYSTEM_PATH]);
    }
    untrusted(() => macChoosePath((p) => (p === MAC_SYSTEM_PATH ? ENOENT : 13), HOME, true), macUserPath(HOME));
  });

  it('report neither install usable as not installed, naming both', () => {
    for (const [home, allowUserInstall] of [[HOME, true], [HOME, false], ['', true], ['relative/home', true]] as const) {
      assert.throws(() => macChoosePath((p) => (!p.startsWith('/') && p.endsWith('.dylib') ? 0 : ENOENT), home, allowUserInstall),
        (e: unknown) => e instanceof NotInstalledError && e.message.includes(MAC_SYSTEM_PATH) && e.message.includes('.hkdfguard/v1/libhkdfguard.dylib'));
    }
  });

  it('walk slash-separated parents up to root', () => {
    assert.equal(macParentOf('/a/b/c.dylib'), '/a/b');
    assert.equal(macParentOf('/a/b/'), '/a');
    assert.equal(macParentOf('/a'), '/');
    assert.equal(macParentOf('/'), undefined);
  });

  it('trim any run of trailing slashes, in linear time however long it is', () => {
    assert.equal(macParentOf('/a/b///'), '/a');
    assert.equal(macUserPath('/Users/dev///'), '/Users/dev/.hkdfguard/v1/libhkdfguard.dylib');
    // A regex like /\/+$/ takes quadratic time on a long run of '/' that isn't at the end.
    const slashes = '/'.repeat(200_000);
    const started = Date.now();
    assert.equal(macParentOf(`${slashes}x`), '/'.repeat(199_999));
    assert.equal(macUserPath(`${slashes}x`), `${slashes}x/.hkdfguard/v1/libhkdfguard.dylib`);
    assert.ok(Date.now() - started < 1_000, `took ${Date.now() - started} ms`);
  });
});

describe('macOS path integrity', () => {
  it('passes standard installs', () => {
    verify(systemInstall(), MAC_SYSTEM_PATH, SYSTEM_OWNERS);
    verify(userInstall(), macUserPath(HOME), USER_OWNERS);
  });

  it('refuses the wrong owners', () => {
    const system = systemInstall();
    system.set(MAC_SYSTEM_DIRECTORY, dir(USER, STAFF, 0o755));
    untrusted(() => verify(system, MAC_SYSTEM_PATH, SYSTEM_OWNERS), 'owned by uid 501', 'owned by root.');
    const user = userInstall();
    user.set(macUserPath(HOME), file(OTHER_USER, STAFF, 0o644));
    untrusted(() => verify(user, macUserPath(HOME), USER_OWNERS), 'owned by uid 502', 'root or the current user');
  });

  it('refuses world-writable and user-owned group-writable components', () => {
    const world = userInstall();
    world.set(`${HOME}/.hkdfguard`, dir(USER, STAFF, 0o702));
    untrusted(() => verify(world, macUserPath(HOME), USER_OWNERS), 'writable by every user');
    const group = userInstall();
    group.set(HOME, dir(USER, STAFF, 0o775));
    untrusted(() => verify(group, macUserPath(HOME), USER_OWNERS), 'writable by group 20');
  });

  it('refuses an ACL entry that lets anyone but the owners change a component', () => {
    const withGrant = (fs: Map<string, FileStatus>, path: string, ...grants: AclWriteGrant[]) => {
      fs.set(path, { ...fs.get(path)!, aclWriteGrants: grants });
      return fs;
    };
    for (const path of [MAC_SYSTEM_PATH, MAC_SYSTEM_DIRECTORY, '/Library']) {
      untrusted(() => verify(withGrant(systemInstall(), path, { kind: 'user', id: OTHER_USER }), MAC_SYSTEM_PATH, SYSTEM_OWNERS), `'${path}'`, 'uid 502', 'chmod -a');
      untrusted(() => verify(withGrant(systemInstall(), path, { kind: 'group', id: STAFF }), MAC_SYSTEM_PATH, SYSTEM_OWNERS), 'group 20');
      untrusted(() => verify(withGrant(systemInstall(), path, { kind: 'unknown', id: -1 }), MAC_SYSTEM_PATH, SYSTEM_OWNERS), 'an unresolvable principal');
    }
    // The current user is no owner of a system install.
    untrusted(() => verify(withGrant(systemInstall(), MAC_SYSTEM_PATH, { kind: 'user', id: USER }), MAC_SYSTEM_PATH, SYSTEM_OWNERS), 'uid 501');
    // Nor may an administrative group, even on a sticky system directory: the entry can grant deleting what is in it.
    for (const directory of ['/', '/Library', '/Library/Application Support']) {
      for (const group of [WHEEL, ADMIN]) {
        const fs = systemInstall();
        fs.set(directory, dir(ROOT, ADMIN, 0o1775));
        untrusted(() => verify(withGrant(fs, directory, { kind: 'group', id: group }), MAC_SYSTEM_PATH, SYSTEM_OWNERS), `'${directory}'`, `group ${group}`, 'chmod -a');
      }
    }
    untrusted(() => verify(withGrant(systemInstall(), MAC_SYSTEM_DIRECTORY, { kind: 'group', id: ADMIN }), MAC_SYSTEM_PATH, SYSTEM_OWNERS), 'group 80');
    untrusted(() => verify(withGrant(userInstall(), `${HOME}/.hkdfguard`, { kind: 'user', id: OTHER_USER }), macUserPath(HOME), USER_OWNERS), 'uid 502');
  });

  it('accepts an ACL grant to an owner', () => {
    const fs = systemInstall();
    fs.set(MAC_SYSTEM_PATH, { ...fs.get(MAC_SYSTEM_PATH)!, aclWriteGrants: [{ kind: 'user', id: ROOT }] });
    verify(fs, MAC_SYSTEM_PATH, SYSTEM_OWNERS);
    const users = userInstall();
    users.set(`${HOME}/.hkdfguard/v1`, { ...users.get(`${HOME}/.hkdfguard/v1`)!, aclWriteGrants: [{ kind: 'user', id: USER }] });
    verify(users, macUserPath(HOME), USER_OWNERS);
  });

  it('lets only the system directories above an install be wheel- or admin-writable, and only if sticky', () => {
    const staffWritable = systemInstall();
    staffWritable.set('/Library/Application Support', dir(ROOT, STAFF, 0o1775));
    untrusted(() => verify(staffWritable, MAC_SYSTEM_PATH, SYSTEM_OWNERS));
    for (const directory of ['/', '/Library', '/Library/Application Support']) {
      const fs = systemInstall();
      fs.set(directory, dir(ROOT, ADMIN, 0o1775));
      verify(fs, MAC_SYSTEM_PATH, SYSTEM_OWNERS);
      // Without the sticky bit an administrator could rename the install's folder aside with no password.
      for (const group of [WHEEL, ADMIN]) {
        fs.set(directory, dir(ROOT, group, 0o775));
        untrusted(() => verify(fs, MAC_SYSTEM_PATH, SYSTEM_OWNERS), `'${directory}' is writable by group ${group}`, 'only if sticky', 'chmod g-w');
      }
    }
    const users = userInstall();
    users.set('/Users', dir(ROOT, ADMIN, 0o1775));
    verify(users, macUserPath(HOME), USER_OWNERS);
    users.set('/Users', dir(ROOT, ADMIN, 0o775));
    untrusted(() => verify(users, macUserPath(HOME), USER_OWNERS), "'/Users' is writable by group 80");

    for (const directory of ['/Library/Application Support/HkdfGuard', MAC_SYSTEM_DIRECTORY]) {
      for (const group of [WHEEL, ADMIN]) {
        const fs = systemInstall();
        fs.set(directory, dir(ROOT, group, 0o1775));
        untrusted(() => verify(fs, MAC_SYSTEM_PATH, SYSTEM_OWNERS), `'${directory}' is writable by group ${group}`);
      }
    }
    const library = systemInstall();
    library.set(MAC_SYSTEM_PATH, file(ROOT, ADMIN, 0o664));
    untrusted(() => verify(library, MAC_SYSTEM_PATH, SYSTEM_OWNERS));
    const home = userInstall();
    home.set(HOME, dir(ROOT, ADMIN, 0o1775));
    untrusted(() => verify(home, macUserPath(HOME), USER_OWNERS));
  });

  it('refuses symbolic links and anything but a regular file', () => {
    const linked = userInstall();
    linked.set(`${HOME}/.hkdfguard`, { uid: USER, gid: STAFF, perm: 0o755, type: FileType.Symlink });
    untrusted(() => verify(linked, macUserPath(HOME), USER_OWNERS), 'is not a directory (it is a symbolic link)');
    for (const type of [FileType.Symlink, FileType.Directory, FileType.Other]) {
      const fs = systemInstall();
      fs.set(MAC_SYSTEM_PATH, { uid: ROOT, gid: WHEEL, perm: 0o644, type });
      untrusted(() => verify(fs, MAC_SYSTEM_PATH, SYSTEM_OWNERS), `(it is a ${type})`);
    }
    const fileAsDirectory = systemInstall();
    fileAsDirectory.set('/Library/Application Support/HkdfGuard', file(ROOT, WHEEL, 0o755));
    untrusted(() => verify(fileAsDirectory, MAC_SYSTEM_PATH, SYSTEM_OWNERS), '(it is a regular file)');
  });
});

describe('macOS code signature and dyld', () => {
  it('pins the HkdfGuard team', () => {
    assert.equal(MAC_TEAM_ID, 'MFW3T8R8J3');
    assert.equal(MAC_CODE_REQUIREMENT, 'identifier "libhkdfguard" and anchor apple generic'
      + ' and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
      + ' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
      + ' and certificate leaf[subject.OU] = "MFW3T8R8J3"');
  });

  it('passes the requirement to the check, and refuses any failure', () => {
    let checked = '';
    macVerifySignature('/x.dylib', (_, requirement) => { checked = requirement; return 0; });
    assert.equal(checked, MAC_CODE_REQUIREMENT);
    for (const status of [-67050, -67062]) untrusted(() => macVerifySignature('/x.dylib', () => status), 'MFW3T8R8J3', String(status));
  });

  it('refuses a definite revocation, passing the requirement to the check', () => {
    // errSecCertificateRevoked, errSecCSRevokedNotarization, CSSMERR_TP_CERT_REVOKED
    for (const status of [-67820, -66992, -2147409652]) {
      let checked = '';
      untrusted(() => macVerifyNotRevoked('/x.dylib', (_, requirement) => { checked = requirement; return status; }), 'revoked', String(status));
      assert.equal(checked, MAC_CODE_REQUIREMENT);
      assert.ok(macRevocationRefuses(status));
    }
  });

  it('lets the load continue when revocation cannot be established', () => {
    // success; errSecIncompleteCertRevocationCheck; errSecNetworkFailure; anything else (the first pass decided validity)
    for (const status of [0, -67635, -67636, -67050, -1]) {
      assert.doesNotThrow(() => macVerifyNotRevoked('/x.dylib', () => status));
      assert.ok(!macRevocationRefuses(status));
    }
  });

  it('refuses any dyld search path, fallback ones included, whatever it holds', () => {
    for (const variable of ['DYLD_LIBRARY_PATH', 'DYLD_FALLBACK_LIBRARY_PATH', 'DYLD_FALLBACK_FRAMEWORK_PATH']) {
      for (const value of [undefined, '']) macRefuseShadowing({ [variable]: value });
      untrusted(() => macRefuseShadowing({ [variable]: '/opt/lib:/usr/local/lib' }), variable);
    }
  });

  it("refuses a DYLD_LIBRARY_PATH with no library of its own name in it, as one with a dependency's name would be used too", () => {
    // A directory holding, say, a libtss-like dependency's leaf name and nothing called libhkdfguard.dylib.
    untrusted(() => macRefuseShadowing({ DYLD_LIBRARY_PATH: '/tmp/only-a-dependency' }), 'DYLD_LIBRARY_PATH');
  });

  it('refuses to load while any dyld variable but the DYLD_PRINT_* diagnostics is set', () => {
    for (const variable of [
      'DYLD_INSERT_LIBRARIES', 'DYLD_FRAMEWORK_PATH', 'DYLD_VERSIONED_LIBRARY_PATH', 'DYLD_VERSIONED_FRAMEWORK_PATH', 'DYLD_IMAGE_SUFFIX',
      'DYLD_ROOT_PATH', 'DYLD_SHARED_REGION', 'DYLD_SHARED_CACHE_DIR', 'DYLD_SOME_LATER_ADDITION', 'DYLD_PRINTX',
    ]) {
      untrusted(() => macRefuseShadowing({ PATH: '/usr/bin', [variable]: '/tmp/inject.dylib' }), variable);
      // Set but empty is the same as unset.
      macRefuseShadowing({ [variable]: '' });
    }
    assert.equal(MAC_ALLOWED_DYLD_PREFIX, 'DYLD_PRINT_');
    macRefuseShadowing({ DYLD_PRINT_LIBRARIES: '1', DYLD_PRINT_APIS: '1', PATH: '/usr/bin', LD_LIBRARY_PATH: '/tmp', dyld_library_path: '/tmp' });
  });

  it('names the first offending dyld variable in sorted order', () => {
    untrusted(() => macRefuseShadowing({ DYLD_LIBRARY_PATH: '/b', DYLD_INSERT_LIBRARIES: '/a.dylib' }), 'DYLD_INSERT_LIBRARIES');
  });

  it('accepts only the verified file as what dyld loaded', () => {
    macVerifyLoadedImage(MAC_SYSTEM_PATH, MAC_SYSTEM_PATH);
    untrusted(() => macVerifyLoadedImage(MAC_SYSTEM_PATH, '/tmp/decoy/libhkdfguard.dylib'), '/tmp/decoy/libhkdfguard.dylib', MAC_SYSTEM_PATH, 'unloaded');
    untrusted(() => macVerifyLoadedImage(MAC_SYSTEM_PATH, null), PROBE_EXPORT);
    assert.equal(PROBE_EXPORT, 'hkdfguard_encrypt');
  });
});
