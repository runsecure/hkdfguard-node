import { strict as assert } from 'node:assert';
import { closeSync, openSync, readSync } from 'node:fs';
import { describe, it } from 'node:test';
import { NotInstalledError, UntrustedError } from './errors.js';
import {
  MAC_MINIMUM_LIBRARY_VERSION, MAC_SYSTEM_PATH, MAC_VERSION_READ_LIMIT, macChoosePath, macDylibCurrentVersion, macDylibImage, macFormatVersion,
  macHomeFromAccount, macPackVersion, macRequireMinimumVersion, macRequireTrustedDependencies, macVerifyMappedImage, type MacDylibImage,
} from './macpolicy.js';
import { nativeAddon } from './native.js';
import { ENOENT } from './unixpath.js';

// Mach-O images built in memory for the version check, which runs on every platform.

const ARM64 = 0x0100000c, X86_64 = 0x01000007;
const version = macPackVersion;

function idDylib(v: number): Uint8Array {
  const cmd = new Uint8Array(32); // cmd, cmdsize, name offset, timestamp, current, compatibility, "x\0" + padding
  const view = new DataView(cmd.buffer);
  view.setUint32(0, 0xd, true);
  view.setUint32(4, 32, true);
  view.setUint32(8, 24, true);
  view.setUint32(16, v, true);
  view.setUint32(20, version(1, 0, 0), true);
  cmd[24] = 0x78;
  return cmd;
}

const LC_LOAD_DYLIB = 0xc, LC_LOAD_WEAK_DYLIB = 0x80000018, LC_REEXPORT_DYLIB = 0x8000001f, LC_LAZY_LOAD_DYLIB = 0x20, LC_LOAD_UPWARD_DYLIB = 0x80000023;

/** A dylib_command of type `cmd` naming `name` (or the raw bytes given), padded to 8 bytes. */
function loadDylib(name: string | Uint8Array, cmd = LC_LOAD_DYLIB): Uint8Array {
  const bytes = typeof name === 'string' ? new TextEncoder().encode(name) : name;
  const size = Math.ceil((24 + bytes.length + 1) / 8) * 8;
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  view.setUint32(0, cmd, true);
  view.setUint32(4, size, true);
  view.setUint32(8, 24, true);
  out.set(bytes, 24);
  return out;
}

function otherCommand(): Uint8Array { // LC_UUID
  const cmd = new Uint8Array(24);
  const view = new DataView(cmd.buffer);
  view.setUint32(0, 0x1b, true);
  view.setUint32(4, 24, true);
  return cmd;
}

function thinImage(cputype: number, ...commands: Uint8Array[]): Uint8Array {
  const body = commands.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(32 + body);
  const view = new DataView(out.buffer);
  view.setUint32(0, 0xfeedfacf, true);
  view.setUint32(4, cputype, true);
  view.setUint32(12, 6, true); // MH_DYLIB
  view.setUint32(16, commands.length, true);
  view.setUint32(20, body, true);
  let at = 32;
  for (const c of commands) { out.set(c, at); at += c.length; }
  return out;
}

/** A 32-bit fat image with each slice at a 4 KiB boundary. */
function fatImage(slices: [number, Uint8Array][]): Uint8Array {
  const out = new Uint8Array(4096 * (slices.length + 1));
  const view = new DataView(out.buffer);
  view.setUint32(0, 0xcafebabe, false);
  view.setUint32(4, slices.length, false);
  slices.forEach(([cpu, image], i) => {
    view.setUint32(8 + 20 * i, cpu, false);
    view.setUint32(8 + 20 * i + 8, 4096 * (i + 1), false);
    view.setUint32(8 + 20 * i + 12, image.length, false);
    out.set(image, 4096 * (i + 1));
  });
  return out;
}

function patched(image: Uint8Array, offset: number, value: number): Uint8Array {
  const copy = image.slice();
  new DataView(copy.buffer).setUint32(offset, value, true);
  return copy;
}

const untrusted = (fn: () => void, ...fragments: string[]) => assert.throws(fn, (e: unknown) =>
  e instanceof UntrustedError && fragments.every((f) => e.message.includes(f)));

describe('macOS library version', () => {
  it('reads LC_ID_DYLIB from a thin arm64 image', () => {
    assert.equal(macDylibCurrentVersion(thinImage(ARM64, otherCommand(), idDylib(version(0, 9, 0)))), version(0, 9, 0));
  });

  it('accepts the minimum and above, and refuses below it', () => {
    assert.equal(MAC_MINIMUM_LIBRARY_VERSION, version(0, 9, 4));
    assert.equal(MAC_MINIMUM_LIBRARY_VERSION, 0x0000_0904);
    for (const v of [version(0, 9, 4), version(0, 9, 5), version(0, 10, 0), version(1, 0, 0)]) {
      macRequireMinimumVersion('/lib.dylib', thinImage(ARM64, idDylib(v)));
    }
    untrusted(() => macRequireMinimumVersion('/lib.dylib', thinImage(ARM64, idDylib(version(0, 9, 3)))), '0.9.3', '0.9.4', '/lib.dylib');
    untrusted(() => macRequireMinimumVersion('/lib.dylib', thinImage(ARM64, idDylib(version(0, 9, 2)))), '0.9.2', '0.9.4', '/lib.dylib');
    untrusted(() => macRequireMinimumVersion('/lib.dylib', thinImage(ARM64, idDylib(version(0, 8, 0)))), '0.8.0', '0.9.4', '/lib.dylib');
  });

  it('refuses what is not a well-formed arm64 dylib', () => {
    const good = thinImage(ARM64, otherCommand(), idDylib(version(0, 9, 0)));
    const cases: Record<string, Uint8Array> = {
      'empty': new Uint8Array(0),
      'truncated header': good.subarray(0, 20),
      'truncated load commands': good.subarray(0, good.length - 8),
      'cmdsize overflow': patched(good, 36, 0xfffffff8),
      'cmdsize not 8-aligned': patched(good, 36, 20),
      'cmdsize below 8': patched(good, 36, 4),
      'ncmds beyond sizeofcmds': patched(thinImage(ARM64, otherCommand()), 16, 5),
      'sizeofcmds past the read': patched(thinImage(ARM64, idDylib(version(0, 9, 0))), 20, 1 << 20),
      'wrong magic': patched(good, 0, 0xfeedface),
      'no LC_ID_DYLIB': thinImage(ARM64, otherCommand()),
      'x86_64-only thin file': thinImage(X86_64, idDylib(version(0, 9, 0))),
      'fat without arm64': fatImage([[X86_64, thinImage(X86_64, idDylib(version(0, 9, 0)))]]),
    };
    for (const [name, data] of Object.entries(cases)) {
      assert.throws(() => macDylibCurrentVersion(data), Error, name);
      untrusted(() => macRequireMinimumVersion('/lib.dylib', data), '/lib.dylib');
    }
  });

  it('reads the arm64 slice of a fat image, and refuses one beyond the bytes read', () => {
    const data = fatImage([[X86_64, thinImage(X86_64, idDylib(version(1, 0, 0)))], [ARM64, thinImage(ARM64, idDylib(version(0, 10, 0)))]]);
    assert.equal(macDylibCurrentVersion(data), version(0, 10, 0));
    assert.throws(() => macDylibCurrentVersion(data.subarray(0, 2 * 4096 + 16)));
    assert.throws(() => macDylibCurrentVersion(data.subarray(0, 2 * 4096)));
    assert.equal(macFormatVersion(version(0, 10, 0)), '0.10.0');
  });

  it('refuses a fat image with more than one arm64 slice, whatever their versions', () => {
    const current = thinImage(ARM64, idDylib(version(1, 2, 0)));
    const old = thinImage(ARM64, idDylib(version(0, 8, 0)));
    for (const slices of [[current, old], [old, current], [current, current]]) {
      const data = fatImage(slices.map((image): [number, Uint8Array] => [ARM64, image]));
      assert.throws(() => macDylibCurrentVersion(data), /2 arm64 slices/);
      untrusted(() => macRequireMinimumVersion('/lib.dylib', data), '2 arm64 slices', '/lib.dylib');
    }
  });

  it('reads every kind of dependency, in order, and returns them with the version', () => {
    const data = thinImage(ARM64, idDylib(version(0, 9, 4)), otherCommand(),
      loadDylib('/usr/lib/libSystem.B.dylib'), loadDylib('/usr/lib/libweak.dylib', LC_LOAD_WEAK_DYLIB),
      loadDylib('/usr/lib/libre.dylib', LC_REEXPORT_DYLIB), loadDylib('/usr/lib/liblazy.dylib', LC_LAZY_LOAD_DYLIB),
      loadDylib('/usr/lib/libup.dylib', LC_LOAD_UPWARD_DYLIB));
    assert.deepEqual(macRequireMinimumVersion('/lib.dylib', data), {
      version: version(0, 9, 4),
      dependencies: ['/usr/lib/libSystem.B.dylib', '/usr/lib/libweak.dylib', '/usr/lib/libre.dylib', '/usr/lib/liblazy.dylib', '/usr/lib/libup.dylib'],
    });
    // The fat file's one arm64 slice is what is read.
    assert.deepEqual(macDylibImage(fatImage([[X86_64, thinImage(X86_64, idDylib(version(1, 0, 0)))], [ARM64, data]])).dependencies.length, 5);
  });

  it('refuses a malformed dependency or a second LC_ID_DYLIB', () => {
    const id = idDylib(version(0, 9, 4));
    const outside = loadDylib('/usr/lib/a.dylib');
    new DataView(outside.buffer).setUint32(8, outside.length, true);
    const inside = loadDylib('/usr/lib/a.dylib');
    new DataView(inside.buffer).setUint32(8, 16, true);
    const unterminated = loadDylib('/usr/lib/abcdefg'); // 24 + 16 + 1 rounds to 48: fill the padding
    unterminated.fill(0x61, 24);
    const tooShort = new Uint8Array(16);
    new DataView(tooShort.buffer).setUint32(0, LC_LOAD_DYLIB, true);
    new DataView(tooShort.buffer).setUint32(4, 16, true);
    const cases: [string, Uint8Array, RegExp][] = [
      ['name offset past the command', thinImage(ARM64, id, outside), /outside itself/],
      ['name offset inside the header', thinImage(ARM64, id, inside), /outside itself/],
      ['unterminated name', thinImage(ARM64, id, unterminated), /unterminated or empty/],
      ['empty name', thinImage(ARM64, id, loadDylib('')), /unterminated or empty/],
      ['name not UTF-8', thinImage(ARM64, id, loadDylib(new Uint8Array([0x2f, 0xff, 0xfe]))), /aren't UTF-8/],
      ['dylib command too short', thinImage(ARM64, id, tooShort), /too short for a dylib command/],
      ['two LC_ID_DYLIB', thinImage(ARM64, id, idDylib(version(0, 8, 0))), /more than one LC_ID_DYLIB/],
    ];
    for (const [name, data, pattern] of cases) {
      assert.throws(() => macDylibImage(data), pattern, name);
      untrusted(() => macRequireMinimumVersion('/lib.dylib', data), '/lib.dylib');
    }
  });

  it('accepts the release installed on this machine, when there is one', (t) => {
    let fd: number;
    try {
      fd = openSync(MAC_SYSTEM_PATH, 'r');
    } catch {
      t.skip(`no system install at ${MAC_SYSTEM_PATH}`);
      return;
    }
    const buffer = new Uint8Array(MAC_VERSION_READ_LIMIT);
    let total = 0;
    try {
      while (total < buffer.length) {
        const read = readSync(fd, buffer, total, buffer.length - total, null);
        if (read === 0) break;
        total += read;
      }
    } finally {
      closeSync(fd);
    }
    const image = macRequireMinimumVersion(MAC_SYSTEM_PATH, buffer.subarray(0, total));
    assert.ok(image.dependencies.length > 0);
  });
});

describe('macOS library dependencies', () => {
  const cache = new Set(['/usr/lib/libSystem.B.dylib', '/System/Library/Frameworks/Security.framework/Versions/A/Security']);
  const inCache = (path: string) => cache.has(path);

  it('accepts dependencies named by absolute path in the shared cache', () => {
    macRequireTrustedDependencies('/lib.dylib', [...cache], inCache);
    macRequireTrustedDependencies('/lib.dylib', [], () => assert.fail('nothing to look up'));
  });

  it('refuses one dyld finds by searching, without asking the cache', () => {
    for (const dependency of ['@rpath/libtss.dylib', '@loader_path/libx.dylib', '@executable_path/libx.dylib', 'libx.dylib']) {
      untrusted(() => macRequireTrustedDependencies('/lib.dylib', ['/usr/lib/libSystem.B.dylib', dependency], (path) => {
        assert.notEqual(path, dependency);
        return inCache(path);
      }), dependency, 'searching', '/lib.dylib');
    }
  });

  it('refuses an absolute one the shared cache lacks', () => {
    untrusted(() => macRequireTrustedDependencies('/lib.dylib', ['/usr/lib/libSystem.B.dylib', '/usr/local/lib/libssl.dylib'], inCache),
      '/usr/local/lib/libssl.dylib', 'shared cache');
  });

  it("accepts dependencies in this machine's shared cache, and refuses a file that isn't", (t) => {
    if (process.platform !== 'darwin') {
      t.skip('macOS only');
      return;
    }
    const native = nativeAddon();
    assert.equal(native.inSharedCache!('/usr/lib/libSystem.B.dylib'), true);
    assert.equal(native.inSharedCache!('/System/Library/Frameworks/Security.framework/Versions/A/Security'), true);
    assert.equal(native.inSharedCache!('/usr/local/lib/libnothing-here.dylib'), false);
    assert.equal(native.inSharedCache!(MAC_SYSTEM_PATH), false);
    assert.ok(native.loadedImageNames!().includes('/usr/lib/libSystem.B.dylib'));
  });
});

describe('macOS mapped image', () => {
  const dependencies = ['/usr/lib/libSystem.B.dylib', '/usr/lib/libobjc.A.dylib'];
  const verified: MacDylibImage = { version: version(0, 9, 4), dependencies };
  const mapped = (v: number, ...names: string[]) => thinImage(ARM64, idDylib(v), ...names.map((name) => loadDylib(name)));
  const loaded = ['/usr/lib/dyld', ...dependencies, '/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib'];

  it('accepts the image the file described, with every dependency loaded', () => {
    macVerifyMappedImage('/lib.dylib', verified, mapped(version(0, 9, 4), ...dependencies), loaded);
  });

  it('refuses an image whose version or dependencies differ from the file', () => {
    for (const [name, image] of [
      ['an older version', mapped(version(0, 9, 3), ...dependencies)],
      ['a dependency fewer', mapped(version(0, 9, 4), dependencies[0]!)],
      ['a dependency more', mapped(version(0, 9, 4), ...dependencies, '/usr/lib/libz.1.dylib')],
      ['another dependency', mapped(version(0, 9, 4), dependencies[0]!, '/tmp/libobjc.A.dylib')],
      ['the dependencies reordered', mapped(version(0, 9, 4), dependencies[1]!, dependencies[0]!)],
    ] as const) {
      untrusted(() => macVerifyMappedImage('/lib.dylib', verified, image, loaded), 'not the one verified', '/lib.dylib');
      assert.ok(name);
    }
  });

  it("refuses when dyld can't say what it mapped, or it can't be read", () => {
    untrusted(() => macVerifyMappedImage('/lib.dylib', verified, null, loaded), 'not the one verified');
    untrusted(() => macVerifyMappedImage('/lib.dylib', verified, new Uint8Array(8), loaded), "can't be read", 'truncated');
    untrusted(() => macVerifyMappedImage('/lib.dylib', verified, thinImage(X86_64, idDylib(version(0, 9, 4))), loaded), "can't be read", 'arm64');
  });

  it('refuses when a dependency was not loaded under its own name', () => {
    untrusted(() => macVerifyMappedImage('/lib.dylib', verified, mapped(version(0, 9, 4), ...dependencies), ['/usr/lib/libSystem.B.dylib', '/tmp/libobjc.A.dylib']),
      '/usr/lib/libobjc.A.dylib', 'unloaded');
  });
});

describe('macOS home folder', () => {
  it('uses only an absolute home from a successful account lookup', () => {
    assert.equal(macHomeFromAccount('/Users/dev'), '/Users/dev');
    for (const home of [null, undefined, '', 'Users/dev', '~/dev']) assert.equal(macHomeFromAccount(home), '', String(home));
  });

  it('with no usable home, considers only the system install', () => {
    const probed: string[] = [];
    assert.throws(() => macChoosePath((path) => { probed.push(path); return ENOENT; }, macHomeFromAccount(null), true), NotInstalledError);
    assert.deepEqual(probed, [MAC_SYSTEM_PATH]);
  });
});
