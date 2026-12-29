import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { NotInstalledError, UnsupportedPlatformError, UntrustedError } from './errors.js';
import {
  LINUX_MAX_SYMBOLIC_LINKS, linuxCandidatePaths, linuxChoosePath, linuxListingEnvironment, linuxParentOf, linuxParseListing,
  LINUX_DPKG_QUERY, LINUX_MINIMUM_LIBRARY_VERSION, LINUX_RPM, linuxPackagePaths, linuxPackageVersion, linuxParsePackageVersion, linuxRequireMinimumVersion, linuxRequireStatedVersion,
  linuxReadEnvironment, linuxResolveTrusted, linuxStartupEnvironment, linuxVerifyDependencies, linuxVerifyEnvironment, linuxVerifyExecutableSearchPath, linuxVerifyListing, linuxVerifyPreloaded,
  linuxVerifyLoadedImage,
} from './linuxpolicy.js';
import { PROBE_EXPORT } from './macpolicy.js';
import { ENOENT, ENOTDIR, FileType, type FileStatus } from './unixpath.js';

const ROOT = 0, USER = 1000;
const LIB_DIR = '/usr/lib/x86_64-linux-gnu';
const LIBRARY = `${LIB_DIR}/libhkdfguard.so.1`;
const ESYS = `${LIB_DIR}/libtss2-esys.so.0.0.1`;

/** A simulated filesystem: what lstat sees, and what each symbolic link holds. */
class SimFs {
  entries = new Map<string, FileStatus>();
  links = new Map<string, string>();
  dir(path: string, owner = ROOT, perm = 0o755): this { this.entries.set(path, { uid: owner, gid: owner, perm, type: FileType.Directory }); return this; }
  file(path: string, owner = ROOT, perm = 0o644): this { this.entries.set(path, { uid: owner, gid: owner, perm, type: FileType.Regular }); return this; }
  link(path: string, target: string, owner = ROOT): this {
    this.entries.set(path, { uid: owner, gid: owner, perm: 0o777, type: FileType.Symlink });
    this.links.set(path, target);
    return this;
  }
  resolve(path: string, expected = FileType.Regular, allowMissing = false): string | undefined {
    return linuxResolveTrusted(path, expected, (p) => this.entries.get(p), (p) => this.links.get(p), allowMissing);
  }
}

const standardHost = () => new SimFs()
  .dir('/').dir('/usr').dir('/usr/lib').dir(LIB_DIR).dir('/usr/lib64').dir('/opt')
  .link('/lib', 'usr/lib').link('/lib64', 'usr/lib64')
  .file(LIBRARY).link(`${LIB_DIR}/libtss2-esys.so.0`, 'libtss2-esys.so.0.0.1').file(ESYS).file(`${LIB_DIR}/libc.so.6`)
  .dir('/home').dir('/home/dev', USER).dir('/home/dev/lib', USER).file('/home/dev/lib/libtss2-esys.so.0', USER)
  .dir('/tmp', ROOT, 0o1777);

function untrusted(fn: () => unknown, ...contains: string[]): void {
  assert.throws(fn, (e: unknown) => {
    assert.ok(e instanceof UntrustedError, String(e));
    for (const s of contains) assert.ok(e.message.includes(s), `'${e.message}' does not contain '${s}'`);
    return true;
  });
}

describe('Linux locations', () => {
  it("are the package's install paths for each architecture", () => {
    assert.deepEqual(linuxCandidatePaths('x64'), ['/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1', '/usr/lib64/libhkdfguard.so.1']);
    assert.deepEqual(linuxCandidatePaths('arm64'), ['/usr/lib/aarch64-linux-gnu/libhkdfguard.so.1', '/usr/lib64/libhkdfguard.so.1']);
    for (const arch of ['ia32', 'arm', 'riscv64']) {
      assert.throws(() => linuxCandidatePaths(arch), (e: unknown) => e instanceof UnsupportedPlatformError && e.message.includes(arch));
    }
  });

  it('prefer multiarch, fall back to lib64 only when nothing is there, and refuse what cannot be examined', () => {
    const candidates = linuxCandidatePaths('x64');
    assert.equal(linuxChoosePath(candidates, () => 0), candidates[0]);
    for (const errno of [ENOENT, ENOTDIR]) assert.equal(linuxChoosePath(candidates, (p) => (p === candidates[0] ? errno : 0)), candidates[1]);
    const asked: string[] = [];
    untrusted(() => linuxChoosePath(candidates, (p) => { asked.push(p); return 13; }), 'errno 13');
    assert.deepEqual(asked, [candidates[0]]);
    assert.throws(() => linuxChoosePath(candidates, () => ENOENT),
      (e: unknown) => e instanceof NotInstalledError && ['libhkdfguard1', ...candidates].every((s) => e.message.includes(s)));
  });
});

describe('Linux path integrity', () => {
  it('resolves a standard install, root-owned links, and .. against the real directory', () => {
    const fs = standardHost().link(`${LIB_DIR}/HkdfGuard.Kms.Linux.v1.so`, 'libhkdfguard.so.1').link('/opt/app', '../usr/lib');
    assert.equal(fs.resolve(LIBRARY), LIBRARY);
    assert.equal(fs.resolve('/lib/x86_64-linux-gnu/libtss2-esys.so.0'), ESYS);
    assert.equal(fs.resolve(`${LIB_DIR}/HkdfGuard.Kms.Linux.v1.so`), LIBRARY);
    assert.equal(fs.resolve('/lib/x86_64-linux-gnu/', FileType.Directory), LIB_DIR);
    assert.equal(fs.resolve('/opt/app/x86_64-linux-gnu/libhkdfguard.so.1'), LIBRARY);
    assert.equal(fs.resolve('/opt/app/..', FileType.Directory), '/usr');
    assert.equal(fs.resolve('/..', FileType.Directory), '/');
    assert.equal(fs.resolve('/usr/./lib/x86_64-linux-gnu//libhkdfguard.so.1'), LIBRARY);
  });

  it('refuses relative paths', () => {
    for (const path of ['usr/lib/x86_64-linux-gnu/libhkdfguard.so.1', './libhkdfguard.so.1', '']) untrusted(() => standardHost().resolve(path), 'not an absolute path');
  });

  it('refuses user-owned or group/other-writable components, wherever they are', () => {
    untrusted(() => standardHost().file(LIBRARY, USER).resolve(LIBRARY), 'uid 1000');
    untrusted(() => standardHost().dir('/usr/lib', USER).resolve(LIBRARY), "'/usr/lib'");
    for (const [path, perm] of [['/', 0o775], ['/usr', 0o775], [LIB_DIR, 0o775], [LIB_DIR, 0o777], [LIBRARY, 0o664]] as const) {
      const fs = standardHost();
      fs.entries.set(path, { ...fs.entries.get(path)!, perm });
      untrusted(() => fs.resolve(LIBRARY), `'${path}' is writable`);
    }
    untrusted(() => standardHost().file('/tmp/libtss2-esys.so.0').resolve('/tmp/libtss2-esys.so.0'));
  });

  it('refuses user-owned links, links into user directories, loops and unreadable links', () => {
    untrusted(() => standardHost().link('/opt/lib', '/usr/lib', USER).resolve('/opt/lib/x86_64-linux-gnu/libhkdfguard.so.1'), 'symbolic link owned by uid 1000');
    untrusted(() => standardHost().link('/opt/lib', '/home/dev/lib').resolve('/opt/lib/libtss2-esys.so.0'), "'/home/dev'");
    untrusted(() => standardHost().link('/opt/a', '/opt/b').link('/opt/b', '/opt/a').resolve('/opt/a/x'), `${LINUX_MAX_SYMBOLIC_LINKS} symbolic links`);
    const broken = standardHost();
    broken.entries.set('/opt/broken', { uid: ROOT, gid: ROOT, perm: 0o777, type: FileType.Symlink });
    untrusted(() => broken.resolve('/opt/broken/x'), 'could not be read');
  });

  it('allows a missing path only where only root could create it', () => {
    const fs = standardHost();
    untrusted(() => fs.resolve(`${LIB_DIR}/nothing.so`), 'does not exist');
    assert.equal(fs.resolve(`${LIB_DIR}/nothing.so`, FileType.Regular, true), undefined);
    assert.equal(fs.resolve('/opt/not/yet/created', FileType.Directory, true), undefined);
    untrusted(() => fs.resolve('/home/dev/lib/nothing.so', FileType.Regular, true));
  });

  it('refuses the wrong kind of object, a path through a file, and an unexaminable root', () => {
    const fs = standardHost();
    fs.entries.set('/opt/fifo', { uid: ROOT, gid: ROOT, perm: 0o644, type: FileType.Other });
    untrusted(() => fs.resolve(LIB_DIR), 'is a directory, not a regular file');
    untrusted(() => fs.resolve(LIBRARY, FileType.Directory), 'is a regular file, not a directory');
    untrusted(() => fs.resolve('/opt/fifo'), 'is a special file');
    untrusted(() => fs.resolve(`${LIBRARY}/x`), 'not a directory');
    untrusted(() => linuxResolveTrusted(LIBRARY, FileType.Regular, () => undefined, () => undefined), "'/'");
    assert.deepEqual(['/', '/usr', '/usr/lib'].map(linuxParentOf), ['/', '/', '/usr']);
  });
});

describe('Linux environment', () => {
  const block = (...entries: string[]) => new TextEncoder().encode(`${entries.join('\0')}\0`);
  const verifyEnv = (fs: SimFs, variable: string, ...values: string[]) =>
    linuxVerifyEnvironment(new Map([[variable, values]]), (p, type) => { fs.resolve(p, type, true); });

  it("collects the linker variables' initial and current values", () => {
    const values = linuxReadEnvironment({ LD_LIBRARY_PATH: '/now', LD_PRELOAD: '/same.so' },
      block('PATH=/usr/bin', 'LD_LIBRARY_PATH=/at/exec', 'LD_PRELOAD=/same.so', 'LD_AUDIT=/a.so=b', '=junk', 'NOEQUALS'));
    assert.deepEqual(Object.fromEntries(values),
      { LD_LIBRARY_PATH: ['/at/exec', '/now'], LD_PRELOAD: ['/same.so'], LD_AUDIT: ['/a.so=b'], LD_PROFILE: [], LD_DYNAMIC_WEAK: [] });
    assert.deepEqual(linuxReadEnvironment({ LD_PRELOAD: 'x.so' }, new Uint8Array(0)).get('LD_PRELOAD'), ['x.so']);
  });

  it('refuses a linker variable that is not valid UTF-8, never quoting it, and ignores other variables', () => {
    const bytes = (...parts: (string | number[])[]) => Uint8Array.from(parts.flatMap((p) => typeof p === 'string' ? [...new TextEncoder().encode(p)] : p));
    // /opt/\xff/lib: decoded lossily it is /opt/\ufffd/lib, which doesn't exist, and so used to pass.
    for (const name of ['LD_LIBRARY_PATH', 'LD_PRELOAD', 'LD_AUDIT']) {
      const environ = bytes('PATH=/usr/bin\0', `${name}=/opt/`, [0xff], '/lib\0');
      assert.throws(() => linuxReadEnvironment({}, environ), (e: unknown) =>
        e instanceof UntrustedError && e.message.includes(name) && e.message.includes('not valid UTF-8') && !e.message.includes('/opt/'));
    }
    for (const name of ['LD_LIBRARY_PATH', 'LD_PRELOAD', 'GLIBC_TUNABLES']) {
      untrusted(() => linuxListingEnvironment(bytes(`${name}=`, [0xc3, 0x28], '\0')), name);
    }
    // Another variable that isn't UTF-8, or one whose name only starts like a linker variable, is never decoded.
    const others = bytes('HOME=', [0xff, 0xfe], '\0LD_LIBRARY_PATHX=', [0xff], '\0LD_LIBRARY_PATH=/usr/lib\0');
    assert.deepEqual(linuxReadEnvironment({}, others).get('LD_LIBRARY_PATH'), ['/usr/lib']);
    assert.deepEqual(linuxListingEnvironment(others), { LD_LIBRARY_PATH: '/usr/lib' });
    // A valid non-ASCII path is kept as it is.
    assert.deepEqual(linuxReadEnvironment({}, block('LD_LIBRARY_PATH=/opt/bibliothèque')).get('LD_LIBRARY_PATH'), ['/opt/bibliothèque']);
  });

  it("refuses the load when the startup environment can't be read, rather than using the current one", () => {
    const startup = block('LD_PRELOAD=/opt/pre.so');
    assert.equal(linuxStartupEnvironment(() => startup), startup);
    const failure = new Error("EACCES: permission denied, open '/proc/self/environ'");
    assert.throws(() => linuxStartupEnvironment(() => { throw failure; }), (e: unknown) =>
      e instanceof UntrustedError && e.cause === failure && e.message.includes('/proc/self/environ') && e.message.includes('EACCES'));
  });

  it('passes root-controlled library paths', () => {
    linuxVerifyEnvironment(new Map(), () => assert.fail('nothing to resolve'));
    for (const value of ['', LIB_DIR, '/lib/x86_64-linux-gnu:/usr/lib64', '/usr/lib;/usr/lib64', '/opt/not/installed/yet']) verifyEnv(standardHost(), 'LD_LIBRARY_PATH', value);
  });

  it('refuses library paths others can write, empty entries, and unverifiable entries', () => {
    for (const value of ['/home/dev/lib', '/usr/lib:/home/dev/lib', '/tmp', '/home/dev/lib/not-yet']) untrusted(() => verifyEnv(standardHost(), 'LD_LIBRARY_PATH', value), 'LD_LIBRARY_PATH', 'Remove it');
    for (const value of [':/usr/lib', '/usr/lib:', '/usr/lib::/usr/lib64']) untrusted(() => verifyEnv(standardHost(), 'LD_LIBRARY_PATH', value), 'working directory');
    for (const [value, reason] of [['lib', 'relative'], ['./lib', 'relative'], ['$ORIGIN/lib', 'dynamic string token'], ['/usr/${LIB}', 'dynamic string token']] as const) {
      untrusted(() => verifyEnv(standardHost(), 'LD_LIBRARY_PATH', value), reason);
    }
    untrusted(() => verifyEnv(standardHost(), 'LD_LIBRARY_PATH', '/usr/lib', '/home/dev/lib'));
  });

  it('checks preloaded and audited objects', () => {
    for (const [variable, value] of [['LD_PRELOAD', 'libjemalloc.so.2'], ['LD_PRELOAD', '/usr/lib/x86_64-linux-gnu/libc.so.6'],
      ['LD_PRELOAD', 'libjemalloc.so.2 /lib/x86_64-linux-gnu/libc.so.6'], ['LD_PRELOAD', '   '], ['LD_AUDIT', '/usr/lib/x86_64-linux-gnu/libc.so.6']] as const) {
      verifyEnv(standardHost(), variable, value);
    }
    for (const [variable, value] of [['LD_PRELOAD', '/home/dev/lib/libtss2-esys.so.0'], ['LD_PRELOAD', 'libjemalloc.so.2 /home/dev/lib/libtss2-esys.so.0'],
      ['LD_PRELOAD', 'libjemalloc.so.2:/home/dev/lib/libtss2-esys.so.0'], ['LD_PRELOAD', './evil.so'], ['LD_PRELOAD', '$LIB/evil.so'],
      ['LD_AUDIT', '/home/dev/lib/libtss2-esys.so.0'], ['LD_AUDIT', 'lib/evil.so']] as const) {
      untrusted(() => verifyEnv(standardHost(), variable, value), variable);
    }
    // An audit module isn't among the objects checked after loading, so a bare name is refused.
    for (const value of ['libaudit.so', '/usr/lib/x86_64-linux-gnu/libc.so.6:libaudit.so']) untrusted(() => verifyEnv(standardHost(), 'LD_AUDIT', value), 'bare name');
  });

  it('refuses LD_PROFILE and LD_DYNAMIC_WEAK, set now or at startup, whatever their value', () => {
    for (const variable of ['LD_PROFILE', 'LD_DYNAMIC_WEAK']) {
      untrusted(() => verifyEnv(standardHost(), variable, 'libhkdfguard.so.1'), variable, 'Unset');
      untrusted(() => linuxVerifyEnvironment(linuxReadEnvironment({}, block(`${variable}=1`)), () => undefined), variable);
      untrusted(() => linuxVerifyEnvironment(linuxReadEnvironment({ [variable]: '1' }, new Uint8Array(0)), () => undefined), variable);
      verifyEnv(standardHost(), variable, ''); // set but empty is unset, as the linker treats it
    }
  });

  it("checks where each preloaded bare name was actually loaded from, passing over one that isn't loaded", () => {
    const loaded = new Map([['libjemalloc.so.2', `${LIB_DIR}/libjemalloc.so.2`], ['libevil.so', '/home/dev/lib/libevil.so']]);
    const trusted = (path: string) => {
      if (path.startsWith('/home/')) throw new UntrustedError(`'${path}' is writable by others.`);
      return path;
    };
    const checked: string[] = [];
    const loadedPathOf = (name: string) => { checked.push(name); return loaded.get(name) ?? null; };
    linuxVerifyPreloaded(new Map([['LD_PRELOAD', ['libjemalloc.so.2 libmissing.so:/usr/lib/x86_64-linux-gnu/libc.so.6']]]), loadedPathOf, trusted);
    assert.deepEqual(checked, ['libjemalloc.so.2', 'libmissing.so'], 'a name with a path was checked before loading');
    untrusted(() => linuxVerifyPreloaded(new Map([['LD_PRELOAD', ['libjemalloc.so.2', 'libevil.so']]]), loadedPathOf, trusted),
      'libevil.so', '/home/dev/lib/libevil.so', 'unloaded');
  });

  it('refuses a location that cannot be examined, keeping the cause', () => {
    const cause = new Error("statx('/srv') failed with errno 13");
    assert.throws(() => linuxVerifyEnvironment(new Map([['LD_LIBRARY_PATH', ['/srv/lib']]]), () => { throw cause; }),
      (e: unknown) => e instanceof UntrustedError && e.message.includes('errno 13') && e.cause === cause);
  });
});

describe("Linux executable's DT_RPATH", () => {
  const verify = (rpath: string | undefined, { runpath, executable = '/usr/bin/node' }: { runpath?: string; executable?: string } = {}) =>
    linuxVerifyExecutableSearchPath(executable, { rpath, runpath }, (p, type) => { standardHost().resolve(p, type, true); });

  it('passes none, root-controlled folders, and folders only root could create', () => {
    for (const rpath of [undefined, '', LIB_DIR, `/usr/lib64:${LIB_DIR}`, '/opt/not/installed/yet', '$ORIGIN/../lib', '${ORIGIN}/../lib64', '$ORIGIN']) verify(rpath);
    verify('$ORIGIN/usr/lib', { executable: '/node' });
  });

  it('is ignored beside a DT_RUNPATH, as the linker ignores it', () => {
    verify('/home/dev/lib', { runpath: '/usr/lib' });
    verify('/home/dev/lib', { runpath: '' });
  });

  it('refuses folders others can write, $ORIGIN expanded', () => {
    untrusted(() => verify('/home/dev/lib'), "The executable '/usr/bin/node'", "DT_RPATH '/home/dev/lib'", "naming '/home/dev/lib'", 'Make it a location only root can modify');
    untrusted(() => verify('/usr/lib:/home/dev/lib/not-yet'));
    for (const rpath of ['$ORIGIN/lib', '${ORIGIN}/lib']) untrusted(() => verify(rpath, { executable: '/home/dev/node' }), "naming '/home/dev/lib'");
    // A folder's name is put in as it is, never read as a replacement pattern.
    const resolved: string[] = [];
    linuxVerifyExecutableSearchPath("/opt/$&'/node", { rpath: '/usr/lib', runpath: undefined }, (p) => { resolved.push(p); });
    assert.deepEqual(resolved, ['/usr/lib']);
    untrusted(() => verify('$ORIGIN/lib', { executable: '/opt/$&/node' }), 'dynamic string token');
  });

  it('refuses empty, relative and other-token entries', () => {
    for (const rpath of [':/usr/lib', '/usr/lib:', '/usr/lib::/usr/lib64']) untrusted(() => verify(rpath), 'an empty entry, which means the working directory', 'Refusing to load it');
    for (const rpath of ['lib', './lib']) untrusted(() => verify(rpath), `'${rpath}', which is relative to the working directory`);
    for (const rpath of ['/usr/$LIB', '$ORIGIN/${PLATFORM}']) untrusted(() => verify(rpath), `'${rpath}', which uses a dynamic string token`);
  });
});

describe('Linux loaded image and dependencies', () => {
  it('accepts only the verified file', () => {
    linuxVerifyLoadedImage(LIBRARY, LIBRARY);
    untrusted(() => linuxVerifyLoadedImage(LIBRARY, '/usr/lib64/libhkdfguard.so.1'), '/usr/lib64/libhkdfguard.so.1');
    untrusted(() => linuxVerifyLoadedImage(LIBRARY, null), PROBE_EXPORT);
  });

  const needed: Record<string, string[]> = {
    [LIBRARY]: ['libtss2-esys.so.0', 'libgcc_s.so.1', 'libc.so.6'],
    [ESYS]: ['libtss2-mu.so.0', 'libcrypto.so.3', 'libc.so.6'],
    [`${LIB_DIR}/libtss2-mu.so.0.0.1`]: ['libc.so.6'],
    [`${LIB_DIR}/libcrypto.so.3`]: ['libc.so.6'],
    [`${LIB_DIR}/libgcc_s.so.1`]: ['libc.so.6'],
    [`${LIB_DIR}/libc.so.6`]: ['ld-linux-x86-64.so.2'],
    [`${LIB_DIR}/ld-linux-x86-64.so.2`]: [],
  };
  const loaded = (): Record<string, string> => ({
    'libtss2-esys.so.0': '/lib/x86_64-linux-gnu/libtss2-esys.so.0',
    'libtss2-mu.so.0': '/lib/x86_64-linux-gnu/libtss2-mu.so.0',
    'libcrypto.so.3': '/lib/x86_64-linux-gnu/libcrypto.so.3',
    'libgcc_s.so.1': '/lib/x86_64-linux-gnu/libgcc_s.so.1',
    'libc.so.6': '/lib/x86_64-linux-gnu/libc.so.6',
    'ld-linux-x86-64.so.2': '/lib64/ld-linux-x86-64.so.2',
  });
  const hostWithClosure = () => standardHost()
    .link(`${LIB_DIR}/libtss2-mu.so.0`, 'libtss2-mu.so.0.0.1').file(`${LIB_DIR}/libtss2-mu.so.0.0.1`)
    .file(`${LIB_DIR}/libcrypto.so.3`).file(`${LIB_DIR}/libgcc_s.so.1`)
    .link('/usr/lib64/ld-linux-x86-64.so.2', '../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2').file(`${LIB_DIR}/ld-linux-x86-64.so.2`);
  const verifyDeps = (fs: SimFs, bound: Record<string, string>, read?: string[]) => linuxVerifyDependencies(LIBRARY,
    (f) => { read?.push(f); return needed[f]!; }, (n) => bound[n] ?? null, (p) => fs.resolve(p)!);

  it('passes a trusted closure, reading each file once', () => {
    const read: string[] = [];
    verifyDeps(hostWithClosure(), loaded(), read);
    assert.deepEqual(read.sort(), Object.keys(needed).sort());
  });

  it('refuses a dependency loaded from anywhere untrusted, or that nothing answers to', () => {
    untrusted(() => verifyDeps(hostWithClosure(), { ...loaded(), 'libtss2-esys.so.0': '/home/dev/lib/libtss2-esys.so.0' }), "'libtss2-esys.so.0'", LIBRARY);
    untrusted(() => verifyDeps(hostWithClosure().file('/tmp/libcrypto.so.3'), { ...loaded(), 'libcrypto.so.3': '/tmp/libcrypto.so.3' }), `'libcrypto.so.3' (needed by '${ESYS}')`);
    const missing = loaded();
    delete missing['libgcc_s.so.1'];
    untrusted(() => verifyDeps(hostWithClosure(), missing), 'libgcc_s.so.1');
    const cause = new Error('statx failed with errno 13');
    assert.throws(() => linuxVerifyDependencies(LIBRARY, () => ['libc.so.6'], () => '/lib/x86_64-linux-gnu/libc.so.6', () => { throw cause; }),
      (e: unknown) => e instanceof UntrustedError && e.cause === cause);
  });
});

describe("Linux dynamic linker's list mode", () => {
  it('reports every file, skipping the vDSO', () => {
    const output = '\tlinux-vdso.so.1 (0x00007ffd2a5f2000)\n'
      + '\tlibtss2-esys.so.0 => /lib/x86_64-linux-gnu/libtss2-esys.so.0 (0x00007f1c2a000000)\n'
      + '\t/usr/lib/libpreloaded.so (0x00007f1c29e00000)\n'
      + '\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f1c29c00000)\n'
      + '\t/lib64/ld-linux-x86-64.so.2 (0x00007f1c2a200000)\n';
    assert.deepEqual(linuxParseListing('lib', output),
      ['/lib/x86_64-linux-gnu/libtss2-esys.so.0', '/usr/lib/libpreloaded.so', '/lib/x86_64-linux-gnu/libc.so.6', '/lib64/ld-linux-x86-64.so.2']);
  });

  it("skips the nameless first entry glibc's arm64 list mode prints", () => {
    // ld-linux-aarch64.so.1 --list, as on Ubuntu 24.04 arm64: the listed object comes first, unnamed.
    const output = '\t (0x0000ffff8a0f0000)\n'
      + '\tlinux-vdso.so.1 (0x0000ffff8a2e0000)\n'
      + '\tlibtss2-esys.so.0 => /lib/aarch64-linux-gnu/libtss2-esys.so.0 (0x0000ffff89f00000)\n'
      + '\tlibc.so.6 => /lib/aarch64-linux-gnu/libc.so.6 (0x0000ffff89d00000)\n'
      + '\t/lib/ld-linux-aarch64.so.1 (0x0000ffff8a2a0000)\n';
    assert.deepEqual(linuxParseListing('lib', output),
      ['/lib/aarch64-linux-gnu/libtss2-esys.so.0', '/lib/aarch64-linux-gnu/libc.so.6', '/lib/ld-linux-aarch64.so.1']);
    assert.deepEqual(linuxParseListing('lib', '\t(0xABCDEF0123456789)\n'), []);
  });

  it('refuses a line that only looks like the nameless entry', () => {
    for (const line of ['(0x)', '(0x12g4)', '(0x1000', '0x1000)', '( 0x1000)', '(0x1000) extra', '(0X1000)', 'x (0x1000) (0x2000)']) {
      assert.throws(() => linuxParseListing('lib', `\t${line}\n`), UntrustedError, `'${line}' should be refused`);
    }
  });

  it('refuses a name it cannot find, or a line it cannot read', () => {
    untrusted(() => linuxParseListing('lib', '\tlibmissing.so.1 => not found\n'), "can't find 'libmissing.so.1'");
    untrusted(() => linuxParseListing('lib', '\tstatically linked\n'), "doesn't understand");
    untrusted(() => linuxParseListing('lib', '\tlibx.so => relative/libx.so (0x1000)\n'), 'not an absolute path');
  });

  it('runs with only the startup LD_LIBRARY_PATH, LD_PRELOAD and GLIBC_TUNABLES', () => {
    const initial = new TextEncoder().encode('HOME=/root\0LD_LIBRARY_PATH=/opt/lib\0LD_AUDIT=/opt/audit.so\0PATH=/usr/bin\0LD_PRELOAD=/opt/pre.so\0'
      + 'GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX2\0');
    assert.deepEqual(linuxListingEnvironment(initial),
      { LD_LIBRARY_PATH: '/opt/lib', LD_PRELOAD: '/opt/pre.so', GLIBC_TUNABLES: 'glibc.cpu.hwcaps=-AVX2' });
    assert.deepEqual(linuxListingEnvironment(new Uint8Array(0)), {});
  });

  it('refuses the first untrusted path', () => {
    const checked: string[] = [];
    const trusted = (path: string) => {
      checked.push(path);
      if (path.startsWith('/tmp/')) throw new UntrustedError(`'${path}' is writable by others.`);
      return path;
    };
    linuxVerifyListing('lib', ['/lib/libc.so.6', '/lib64/ld-linux-x86-64.so.2'], trusted);
    checked.length = 0;
    untrusted(() => linuxVerifyListing('lib', ['/lib/libc.so.6', '/tmp/libtss2-esys.so.0', '/tmp/libcrypto.so.3'], trusted), '/tmp/libtss2-esys.so.0', 'nothing was loaded');
    assert.deepEqual(checked, ['/lib/libc.so.6', '/tmp/libtss2-esys.so.0']);
    // Against the simulated host's own path checks, too.
    const fs = standardHost();
    linuxVerifyListing(LIBRARY, [ESYS, `${LIB_DIR}/libc.so.6`], (p) => fs.resolve(p)!);
    untrusted(() => linuxVerifyListing(LIBRARY, [ESYS, '/home/dev/lib/libtss2-esys.so.0'], (p) => fs.resolve(p)!), '/home/dev/lib/libtss2-esys.so.0', 'uid 1000');
  });
});

describe('Linux library version', () => {
  const LIBRARY = '/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1.0.0';
  const LINK = '/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1';
  type Call = [string, ...string[]];

  /** A package manager answering from `answers`, keyed by "program arguments"; anything else isn't installed or fails. */
  function managers(answers: Record<string, string>): { query: (program: string, args: readonly string[]) => string | undefined; calls: Call[] } {
    const calls: Call[] = [];
    return { calls, query: (program, args) => { calls.push([program, ...args]); return answers[[program, ...args].join(' ')]; } };
  }
  const dpkg = (path: string, owner: string, shown: string) => ({
    [`${LINUX_DPKG_QUERY} --search ${path}`]: `${owner}: ${path}\n`,
    [`${LINUX_DPKG_QUERY} --show --showformat=\${db:Status-Abbrev} \${Version} ${owner}`]: shown,
  });
  const rpm = (path: string, shown: string) => ({ [`${LINUX_RPM} --query --file --queryformat %{VERSION}\\n ${path}`]: shown });

  it('reads the upstream version of a package version', () => {
    for (const text of ['0.9.2', '0.9.2-1', '1:0.9.2-1ubuntu1', '0.9.2~rc1', '0.9.2+build5', ' 0.9.2\n']) {
      assert.deepEqual(linuxParsePackageVersion(text), [0, 9, 2], text);
    }
    assert.deepEqual(linuxParsePackageVersion('12.0.345-6.el9'), [12, 0, 345]);
    for (const text of ['', '0.9', '0.9.x', 'v0.9.2', '0.9.2.1', '0.9.21234567890', '-0.9.2', 'a:0.9.2']) {
      assert.equal(linuxParsePackageVersion(text), undefined, text);
    }
  });

  it('asks dpkg which package owns the library, and for its version only when it is installed', () => {
    const installed = managers(dpkg(LIBRARY, 'libhkdfguard1:amd64', 'ii  0.9.2-1'));
    assert.equal(linuxPackageVersion([LIBRARY, LINK], installed.query), '0.9.2-1');
    assert.deepEqual(installed.calls, [
      [LINUX_DPKG_QUERY, '--search', LIBRARY],
      [LINUX_DPKG_QUERY, '--show', '--showformat=${db:Status-Abbrev} ${Version}', 'libhkdfguard1:amd64'],
    ]);

    // Found by the path it was looked up at, when dpkg records that one.
    assert.equal(linuxPackageVersion([LIBRARY, LINK], managers(dpkg(LINK, 'libhkdfguard1', 'ii  0.9.3')).query), '0.9.3');
    // Removed but not purged, half-installed, or an owner that isn't a package name: no answer.
    for (const shown of ['rc  0.9.2-1', 'iU  0.9.2-1', '']) {
      assert.equal(linuxPackageVersion([LIBRARY], managers(dpkg(LIBRARY, 'libhkdfguard1', shown)).query), undefined, shown);
    }
    assert.equal(linuxPackageVersion([LIBRARY], managers(dpkg(LIBRARY, 'diversion by x from', 'ii  9.9.9')).query), undefined);
    assert.equal(linuxPackageVersion([LIBRARY], managers(dpkg(LIBRARY, '--admindir=/tmp', 'ii  9.9.9')).query), undefined);
  });

  it('asks by the /lib alias too, only where /usr is merged', () => {
    const merged = (folder: string) => `/usr${folder}`;
    assert.deepEqual(linuxPackagePaths(LIBRARY, LINK, merged), [LIBRARY, LINK, '/lib/x86_64-linux-gnu/libhkdfguard.so.1.0.0']);
    assert.deepEqual(linuxPackagePaths('/usr/lib64/libhkdfguard.so.1', '/usr/lib64/libhkdfguard.so.1', merged), ['/usr/lib64/libhkdfguard.so.1', '/lib64/libhkdfguard.so.1']);
    // /lib is a folder of its own, missing, or untrusted: its files aren't this one.
    for (const separate of [(folder: string) => folder, () => undefined, () => '/somewhere/else']) {
      assert.deepEqual(linuxPackagePaths(LIBRARY, LINK, separate), [LIBRARY, LINK]);
    }
    assert.deepEqual(linuxPackagePaths('/opt/lib/libhkdfguard.so.1', '/opt/lib/libhkdfguard.so.1', merged), ['/opt/lib/libhkdfguard.so.1']);
    const viaAlias = managers(dpkg('/lib/x86_64-linux-gnu/libhkdfguard.so.1.0.0', 'libhkdfguard1:amd64', 'ii  0.9.2-1'));
    assert.equal(linuxPackageVersion(linuxPackagePaths(LIBRARY, LINK, merged), viaAlias.query), '0.9.2-1');
  });

  it('asks rpm when dpkg owns nothing, and reports no version when neither does', () => {
    assert.equal(linuxPackageVersion([LIBRARY], managers(rpm(LIBRARY, '0.9.2\n')).query), '0.9.2');
    assert.equal(linuxPackageVersion([LIBRARY, LINK], managers(rpm(LINK, '0.10.0\n')).query), '0.10.0');
    assert.equal(linuxPackageVersion([LIBRARY], managers(rpm(LIBRARY, '0.9.2\n0.9.1\n')).query), undefined);
    assert.equal(linuxPackageVersion([LIBRARY], managers(rpm(LIBRARY, '')).query), undefined);
    assert.equal(linuxPackageVersion([LIBRARY, LINK], managers({}).query), undefined);
  });

  it('accepts the minimum or later, and refuses an older, unreadable or unknown version', () => {
    assert.deepEqual(LINUX_MINIMUM_LIBRARY_VERSION, [0, 9, 4]);
    for (const version of ['0.9.4', '0.9.4-1', '1:0.9.4-1', '0.9.4+build5']) assert.equal(linuxRequireMinimumVersion(LIBRARY, version), '0.9.4', version);
    assert.equal(linuxRequireMinimumVersion(LIBRARY, '0.9.5~rc1-1'), '0.9.5');
    for (const version of ['0.9.3', '0.9.2-1', '0.9.1-9', '0.9.0', '0.8.99', '1:0.9.3-1', '0.0.0', '0.9.4~rc1']) {
      untrusted(() => linuxRequireMinimumVersion(LIBRARY, version), LIBRARY, 'older than the minimum', '0.9.4');
    }
    untrusted(() => linuxRequireMinimumVersion(LIBRARY, 'unstable'), "can't read", 'unstable');
    untrusted(() => linuxRequireMinimumVersion(LIBRARY, undefined), 'no installed package', LIBRARY, '0.9.4');
  });

  it('refuses a library without a note whose package\'s file would have one', () => {
    for (const version of ['0.9.5', '0.9.5-1', '0.9.5-1~ubuntu24.04.1', '0.9.10', '0.10.0-2', '1:1.0.0-1']) {
      untrusted(() => linuxRequireMinimumVersion(LIBRARY, version), "not that package's", version, LIBRARY);
    }
  });

  it('accepts a stated version from the minimum on', () => {
    for (const [text, version] of [['0.9.4', '0.9.4'], ['0.9.5', '0.9.5'], ['0.9.5-rc.1', '0.9.5'], ['0.9.10', '0.9.10'], ['0.10.0', '0.10.0'], ['1.0.0-alpha-2', '1.0.0'],
      ['65535.65535.65535', '65535.65535.65535']] as const) {
      assert.equal(linuxRequireStatedVersion(LIBRARY, text), version, text);
    }
    for (const version of ['0.9.3', '0.9.4-rc.1', '0.8.65535', '0.0.0']) {
      untrusted(() => linuxRequireStatedVersion(LIBRARY, version), 'older than the minimum', '0.9.4', version, LIBRARY);
    }
    for (const version of ['', '0.9', '0.9.5.1', 'v0.9.5', '0.9.5-', '0.9.5~rc1', '0.9.5 ', '0.9.5\n', '0.9.5\0', '1:0.9.5', '+1.0.0', '1.0.65536', '1..0', '1.0.0-a\nb']) {
      untrusted(() => linuxRequireStatedVersion(LIBRARY, version), "can't read", LIBRARY);
    }
  });
});
