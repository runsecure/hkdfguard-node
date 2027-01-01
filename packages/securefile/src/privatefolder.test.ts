import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, toNamespacedPath, win32 } from 'node:path';
import { describe, it, type TestContext } from 'node:test';
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { icacls, windowsCurrentUserSid } from '@runsecure/hkdfguard-test-support';
import { KeyFileError, UnsupportedPlatformError } from './errors.js';
import { windowsAddon, type WindowsAddon } from './native.js';
import { prepareFolders, preparePrivateWindowsFolder } from './privatefolder.js';
import {
  AceType, ADMINISTRATORS, CREATOR_OWNER, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, INHERIT_ONLY_ACE, INVALID_FILE_ATTRIBUTES, OWNER_RIGHTS,
  SYSTEM, TRUSTED_INSTALLER, type WinAce, type WinSecurity,
} from './windows.js';

/*
 * P-11 (27 December 2026 review): the Windows rules for a folder to write into. They run on every
 * platform against folders described here; the last tests run them on real ones.
 */

const ROOT = 'C:\\';
const PARENT = 'C:\\build';
const OUT = 'C:\\build\\out';
const USER = 'S-1-5-21-1-2-3-1001';
const OTHER = 'S-1-5-21-1-2-3-1002';
const AUTHENTICATED_USERS = 'S-1-5-11';
const CREATOR_GROUP = 'S-1-3-1';
const FULL_CONTROL = 0x1f01ff;
const MODIFY = 0x1301bf;
const READ = 0x1200a9;

const allow = (sid: string, mask: number, flags = 0): WinAce => ({ type: AceType.allowed, flags, mask, sid });
const folder = (owner: string | null, ...extra: WinAce[]): WinSecurity => ({
  owner,
  daclAbsent: false,
  aces: [SYSTEM, ADMINISTRATORS, USER, OWNER_RIGHTS].map((sid) => allow(sid, FULL_CONTROL)).concat(allow(AUTHENTICATED_USERS, READ), extra),
});

interface Changes {
  security?: Record<string, WinSecurity | number>;
  attributes?: Record<string, number>;
  missing?: string[];
  path?: string;
}

// Prepares OUT (or `path`) with `security` and `attributes` in place of the folders' usual ones;
// answers the folders created. A missing one, once created, has its usual permissions.
async function prepare({ security = {}, attributes = {}, missing = [], path = OUT }: Changes = {}): Promise<string[]> {
  const folders: Record<string, WinSecurity | number> = { [ROOT]: folder(TRUSTED_INSTALLER), [PARENT]: folder(ADMINISTRATORS), [OUT]: folder(USER), ...security };
  const created: string[] = [];
  const plain = (name: string) => {
    assert.ok(name.startsWith('\\\\?\\'), `${name} is not in the form fs uses`);
    return name.slice(4);
  };
  const addon = {
    currentUserSid: () => USER,
    accountName: () => null,
    namedSecurity: (name: string) => (missing.includes(plain(name)) && !created.includes(plain(name)) ? 2 : folders[plain(name)]!),
    fileAttributes: (name: string) => attributes[plain(name)] ?? FILE_ATTRIBUTE_DIRECTORY,
  } as unknown as WindowsAddon;
  await prepareFolders(addon, path, async (name) => { created.push(name); });
  return created;
}

async function refused(changes: Changes, ...contains: string[]): Promise<void> {
  await assert.rejects(prepare(changes), (error: unknown) => {
    assert.ok(error instanceof InvalidArgumentError, String(error));
    for (const text of [`'${changes.path ?? OUT}' isn't a folder only this user and administrators can change: `, ...contains]) {
      assert.ok(error.message.includes(text), `'${error.message}' does not contain '${text}'`);
    }
    return true;
  });
}

describe('a Windows folder to write into', () => {
  it('passes when only the user and administrators can change it', async () => {
    assert.deepEqual(await prepare(), []);
  });

  it('is refused when it grants anyone else a way to change it, or what is created in it', async () => {
    // The last is modify: what a folder made under a drive's root inherits.
    for (const rights of [0x2, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000, 0x10000000, 0x40000000, MODIFY]) {
      await refused({ security: { [OUT]: folder(USER, allow(AUTHENTICATED_USERS, rights)) } }, `'${OUT}' grants `);
      for (const sid of [AUTHENTICATED_USERS, CREATOR_GROUP]) {
        await refused({ security: { [OUT]: folder(USER, allow(sid, rights, INHERIT_ONLY_ACE)) } }, `'${OUT}' grants `, ` to ${sid}, on what is created in it. `);
      }
    }
    await refused({ security: { [OUT]: folder(USER, { type: AceType.allowedObject, flags: INHERIT_ONLY_ACE, mask: MODIFY, sid: null }) } },
      'type 0x05, which this check can\'t evaluate, on what is created in it');
    await refused({ security: { [OUT]: { owner: USER, daclAbsent: true, aces: [] } } }, `'${OUT}' has no DACL`);
  });

  it('may pass on full control to the trusted, and read to anyone', async () => {
    await prepare({ security: { [OUT]: folder(USER, ...[SYSTEM, ADMINISTRATORS, USER, OWNER_RIGHTS, CREATOR_OWNER].map((sid) => allow(sid, FULL_CONTROL, INHERIT_ONLY_ACE)),
      allow(AUTHENTICATED_USERS, READ, INHERIT_ONLY_ACE), { type: AceType.denied, flags: INHERIT_ONLY_ACE, mask: MODIFY, sid: OTHER }) } });
  });

  it('is refused under a folder that lets anyone else swap what is below it, but not one that lets them create', async () => {
    for (const rights of [0x40, 0x10000, 0x40000, 0x80000, 0x10000000]) {
      await refused({ security: { [PARENT]: folder(ADMINISTRATORS, allow(OTHER, rights)) } }, `'${PARENT}' grants `);
    }
    await prepare({ security: { [PARENT]: folder(ADMINISTRATORS, allow(AUTHENTICATED_USERS, 0x116), allow(AUTHENTICATED_USERS, MODIFY, INHERIT_ONLY_ACE)) } });
  });

  it('may be on a drive whose root grants modify, but not deleting what is in it, nor be that root', async () => {
    const dataDrive = { [ROOT]: folder(SYSTEM, allow(AUTHENTICATED_USERS, MODIFY)) };
    await prepare({ security: dataDrive });
    await refused({ security: dataDrive, path: ROOT }, `'${ROOT}' grants `);
    await refused({ security: { [ROOT]: folder(SYSTEM, allow(AUTHENTICATED_USERS, 0x40)) } }, `'${ROOT}' grants `);
  });

  it('is refused when it or a folder above it has another owner, is a link, or isn\'t a folder', async () => {
    for (const path of [ROOT, PARENT, OUT]) {
      await refused({ security: { [path]: folder(OTHER) } }, `'${path}' is owned by ${OTHER}, not this user, `);
      await refused({ security: { [path]: folder(null) } }, `'${path}' is owned by an unknown principal`);
    }
    for (const path of [PARENT, OUT]) {
      for (const attributes of [FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES]) {
        await refused({ attributes: { [path]: attributes } }, `'${path}' is a symbolic link, junction or other reparse point`);
      }
      await refused({ attributes: { [path]: 0x20 } }, `'${path}' isn't a folder`);
    }
  });

  it('is created, with the missing folders above it, only once the one above has passed', async () => {
    assert.deepEqual(await prepare({ missing: [PARENT, OUT] }), [PARENT, OUT]);

    const created: string[] = [];
    const addon = {
      currentUserSid: () => USER,
      accountName: () => null,
      namedSecurity: (name: string) => (name === win32.toNamespacedPath(ROOT) ? folder(SYSTEM) : name === win32.toNamespacedPath(PARENT) ? folder(OTHER) : 2),
      fileAttributes: () => FILE_ATTRIBUTE_DIRECTORY,
    } as unknown as WindowsAddon;
    await assert.rejects(prepareFolders(addon, OUT, async (name) => { created.push(name); }), InvalidArgumentError);
    assert.deepEqual(created, []);
  });

  it('is refused when its permissions can\'t be read, or by an add-on built before this check', async () => {
    for (const [error, code] of [[5, 'EACCES'], [1450, 'EIO']] as const) {
      await assert.rejects(prepare({ security: { [OUT]: error } }), (e: unknown) => e instanceof KeyFileError && e.code === code && e.path === OUT);
    }
    await assert.rejects(prepareFolders({} as WindowsAddon, OUT, async () => undefined), UnsupportedPlatformError);
    await assert.rejects(prepareFolders({ currentUserSid: () => null } as unknown as WindowsAddon, OUT, async () => undefined), KeyFileError);
  });
});

describe('a real Windows folder to write into', { skip: process.platform !== 'win32' && 'Windows only: real access control lists.' }, () => {
  const EVERYONE = '*S-1-1-0';
  const create = async (path: string) => { await mkdir(path); };
  const setUp = (t: TestContext) => {
    const parent = mkdtempSync(join(tmpdir(), 'hkdfguard-private-folder-'));
    t.after(() => rmSync(parent, { recursive: true, force: true }));
    return { parent, out: join(parent, 'out') };
  };
  const rejected = (path: string, message: RegExp) => assert.rejects(preparePrivateWindowsFolder(path, create), (error: unknown) => {
    assert.ok(error instanceof InvalidArgumentError, String(error));
    assert.match(error.message, message);
    return true;
  });

  it('is this user\'s', () => {
    assert.equal(windowsAddon().currentUserSid!(), windowsCurrentUserSid());
  });

  it('is created when missing, and passes until someone else may change it or what is created in it', async (t) => {
    const { parent, out } = setUp(t);
    await preparePrivateWindowsFolder(join(out, 'deeper'), create);
    icacls(out, '/grant', '*S-1-3-0:(OI)(CI)(IO)F');
    await preparePrivateWindowsFolder(out, create);

    // Nothing on the folder itself, but every file written there would be Everyone's to change.
    icacls(out, '/grant', `${EVERYONE}:(OI)(IO)M`);
    await rejected(out, /\(S-1-1-0\), on what is created in it/);
    icacls(out, '/remove', EVERYONE);
    await preparePrivateWindowsFolder(out, create);

    icacls(parent, '/grant', `${EVERYONE}:M`);
    await rejected(parent, /\(S-1-1-0\)\. /);
    await rejected(out, /hkdfguard-private-folder-\w+' grants /);
  });

  it('is refused through a junction, creating nothing beyond it, and when it is a file', async (t) => {
    const { parent, out } = setUp(t);
    mkdirSync(out);
    const junction = join(parent, 'junction');
    symlinkSync(out, junction, 'junction');
    await rejected(junction, /is a symbolic link, junction/);
    await rejected(join(junction, 'new'), /is a symbolic link, junction/);
    assert.equal(existsSync(join(out, 'new')), false);

    const file = join(parent, 'file');
    writeFileSync(file, '');
    await rejected(file, /file' isn't a folder/);
  });

  it('is checked under the name fs writes to: past 260 characters, or ending in a dot', async (t) => {
    const { parent, out } = setUp(t);
    await preparePrivateWindowsFolder(join(parent, 'a'.repeat(200), 'b'.repeat(200)), create);

    // Windows alone would read "out." as "out", which is private; fs would write into "out.", which isn't.
    mkdirSync(out);
    mkdirSync(`${out}.`);
    execFileSync(join(process.env['SystemRoot']!, 'System32', 'icacls.exe'), [toNamespacedPath(`${out}.`), '/grant', `${EVERYONE}:M`], { stdio: 'ignore' });
    await preparePrivateWindowsFolder(out, create);
    await rejected(`${out}.`, /out\.' grants /);
  });
});
