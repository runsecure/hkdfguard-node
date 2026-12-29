import { strict as assert } from 'node:assert';
import { chmod, lchown, lstat, mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { describe, it, type TestContext } from 'node:test';
import {
  ClosedError, HkdfGuardError, InvalidArgumentError, isZero, type PipelineDataProtector as PipelineDataProtectorContract,
} from '@runsecure/hkdfguard-abstractions';
import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { decryptPipelineValue, icacls, PIPELINE_FORMAT_LIMIT, secretPipelineWriterContract } from '@runsecure/hkdfguard-test-support';
import { InvalidSecretDataError, PinnedBody, SecretPipelineWriter, SecretsNotFoundError, type SecretPipelineWriterOptions, type SecretRequest } from './index.js';
import { writeFileInto } from './writer.js';

const utf8 = (s: string) => new TextEncoder().encode(s);

/** A store of secret values by name, as UTF-8 bytes; names are ASCII letters, digits, hyphens and '/'. */
class FakeStore {
  readonly secrets = new Map<string, Uint8Array>();
  readonly reads: string[] = [];
  failWith: Error | undefined;
  /** Awaited inside every read, e.g. to hold it open. */
  hold: Promise<void> | undefined;

  static isValidName(name: string): boolean {
    return /^[A-Za-z0-9/-]*$/.test(name);
  }

  set(name: string, value: string): void {
    this.secrets.set(name, utf8(value));
  }
}

class FakeWriter extends SecretPipelineWriter {
  closed = 0;

  constructor(protector: PipelineDataProtectorContract, secretNames: readonly string[], private readonly store: FakeStore, defaultKey?: string,
    isValidSecretName: (name: string) => boolean = FakeStore.isValidName, options?: SecretPipelineWriterOptions) {
    super(protector, secretNames, isValidSecretName, defaultKey, options);
  }

  protected override async readSecret(name: string, requests: readonly SecretRequest[], values: Map<string, string>): Promise<void> {
    this.store.reads.push(name);
    await this.store.hold;
    if (this.store.failWith !== undefined) throw this.store.failWith;
    const secret = this.store.secrets.get(name);
    if (secret !== undefined) this.protectSecret(secret, requests, values);
  }

  protected override closeStore(): void {
    this.closed++;
  }
}

function hasSetfacl(): boolean {
  try {
    execFileSync('setfacl', ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

/** A store name rule that also allows '_', as the names spec's tables need (names spec §4.3). */
const allowingUnderscore = (name: string) => /^[A-Za-z0-9/_-]*$/.test(name);

/** A writer whose name rule is missing. */
class NullRuleWriter extends SecretPipelineWriter {
  constructor(protector: PipelineDataProtectorContract) {
    super(protector, ['app'], undefined as unknown as (name: string) => boolean);
  }

  protected override async readSecret(): Promise<void> {}
}

const newProtector = () => new PipelineDataProtector(new DefaultFormatProvider(PIPELINE_FORMAT_LIMIT), 3);

const fixture = (t: { after(fn: () => unknown): void }) => {
  const protector = newProtector();
  t.after(() => protector.close());
  const store = new FakeStore();
  const decrypt = (encrypted: string | undefined, fileName: string) => decryptPipelineValue(protector, encrypted!, fileName);
  return { protector, store, decrypt };
};

secretPipelineWriterContract('SecretPipelineWriter over an in-memory store', {
  newProtector,
  setUp: () => {
    const store = new FakeStore();
    return {
      createWriter: (protector, secretNames, options) => new FakeWriter(protector, secretNames, store, undefined, undefined, options),
      setText: (name, text) => store.set(name, text),
      setKeys: (name, json) => store.set(name, json),
      failReads: () => {
        store.failWith = new Error('down');
      },
      isReadFailure: (error) => error instanceof Error && error.message === 'down',
      reads: () => store.reads,
    };
  },
});

describe('SecretPipelineWriter', () => {
  it('reads the whole value for a name without a key, or the default key when there is one', async (t) => {
    const { protector, store, decrypt } = fixture(t);
    store.set('app', '{"value":"s3cret"}');
    const whole = new FakeWriter(protector, ['app'], store);
    const byDefault = new FakeWriter(protector, ['app'], store, 'value');

    await whole.pullSecrets();
    await byDefault.pullSecrets();

    assert.equal(decrypt(whole.protectedSecrets.get('app'), 'app'), '{"value":"s3cret"}');
    assert.equal(decrypt(byDefault.protectedSecrets.get('app'), 'app'), 's3cret');
  });

  it('reads a secret once, for its whole value and its keys', async (t) => {
    const { protector, store, decrypt } = fixture(t);
    store.set('prod/app', '{"user":"app"}');
    const writer = new FakeWriter(protector, ['prod/app', 'prod/app#user'], store);

    await writer.pullSecrets();

    assert.deepEqual(store.reads, ['prod/app']);
    assert.equal(decrypt(writer.protectedSecrets.get('prod__app'), 'prod__app'), '{"user":"app"}');
    assert.equal(decrypt(writer.protectedSecrets.get('prod__app__user'), 'prod__app__user'), 'app');
  });

  it('refuses a value that isn\'t UTF-8 text, as a whole value or a key', async (t) => {
    const { protector, store } = fixture(t);
    // Not UTF-8, and an encoded surrogate (U+D800), which UTF-8 never holds.
    for (const value of [new Uint8Array([0xff, 0xfe, 0x00, 0x80]), new Uint8Array([0xed, 0xa0, 0x80])]) {
      store.secrets.set('binary', value);
      const writer = new FakeWriter(protector, ['binary'], store);
      await assert.rejects(writer.pullSecrets(), InvalidSecretDataError);
      assert.equal(writer.protectedSecrets.size, 0);
    }

    // A member's raw bytes are checked too: an overlong '/' inside a string.
    store.secrets.set('keys', new Uint8Array([...utf8('{"k":"a'), 0xc0, 0xaf, ...utf8('"}')]));
    await assert.rejects(new FakeWriter(protector, ['keys#k'], store).pullSecrets(), InvalidSecretDataError);
  });

  it('protects the UTF-8 bytes it is given, never a decoded copy', async (t) => {
    const { protector, store, decrypt } = fixture(t);
    store.set('emoji', 'päss \u{1f511}');
    const writer = new FakeWriter(protector, ['emoji'], store);

    await writer.pullSecrets();

    assert.equal(decrypt(writer.protectedSecrets.get('emoji'), 'emoji'), 'päss \u{1f511}');
  });

  it('finds no keys in a whitespace value', async (t) => {
    const { protector, store } = fixture(t);
    store.set('blank', '   ');
    const writer = new FakeWriter(protector, ['blank#key'], store);

    await assert.rejects(writer.pullSecrets(), SecretsNotFoundError);
  });

  it('matches a key escaped in the JSON, and unescapes its value', async (t) => {
    const { protector, store, decrypt } = fixture(t);
    store.set('app', '{"pass\\u0077ord":"a\\nb\\u00e9\\ud83d\\udd11"}');
    const writer = new FakeWriter(protector, ['app#password'], store);

    await writer.pullSecrets();

    assert.equal(decrypt(writer.protectedSecrets.get('app__password'), 'app__password'), 'a\nbé\u{1f511}');
  });

  it('closes the store once through the interface, and refuses a pull afterwards', async (t) => {
    const { protector, store } = fixture(t);
    const writer = new FakeWriter(protector, ['app'], store);

    await writer.close();
    await writer.close();

    assert.equal(writer.closed, 1);
    await assert.rejects(writer.pullSecrets(), ClosedError);
  });

  it('refuses a pull while another runs', async (t) => {
    const { protector, store } = fixture(t);
    store.set('app', 'x');
    const held = Promise.withResolvers<void>();
    store.hold = held.promise;
    const writer = new FakeWriter(protector, ['app'], store);

    const first = writer.pullSecrets();
    await assert.rejects(writer.pullSecrets(), (error: unknown) => error instanceof HkdfGuardError && error.code === 'ERR_HKDFGUARD_INVALID_STATE');
    held.resolve();
    await first;
    assert.equal(writer.protectedSecrets.size, 1);
  });

  it('stops pulling once the signal is aborted', async (t) => {
    const { protector, store } = fixture(t);
    const controller = new AbortController();
    controller.abort(new Error('stop'));
    const writer = new FakeWriter(protector, ['app'], store);

    await assert.rejects(writer.pullSecrets(controller.signal), /stop/);
    assert.deepEqual(store.reads, []);
    await assert.rejects(writer.writeProtectedSecretFiles('x'), (error: unknown) => (error as HkdfGuardError).code === 'ERR_HKDFGUARD_INVALID_STATE');
  });

  for (const [secretName, fileName] of [['prod/app#password', 'prod__app__password'], ['prod/app', 'prod__app'], ['app', 'app']] as const) {
    it(`writes '${secretName}' as ${fileName}`, () => {
      assert.equal(SecretPipelineWriter.getFileName(secretName), fileName);
    });
  }

  it("refuses names whose file name is a Windows device's, or ends in '.'", (t) => {
    const { protector, store } = fixture(t);
    for (const name of ['con', 'NUL', 'COM1', 'LPT9']) {
      assert.throws(() => new FakeWriter(protector, [name], store), (e: unknown) => e instanceof InvalidArgumentError && /device name/.test((e as Error).message), name);
    }
    // Only a whole file name is a device's: prod/nul is written as prod__nul.
    assert.doesNotThrow(() => new FakeWriter(protector, ['prod/nul', 'app#COM1'], store));
  });

  it('refuses names that map to one file name', (t) => {
    const { protector, store } = fixture(t);
    assert.throws(() => new FakeWriter(protector, ['a/b', 'a#b'], store), InvalidArgumentError);
    assert.throws(() => new FakeWriter(protector, ['a/b', 'A__B'], store), InvalidArgumentError);
  });

  // Names spec §4.2: each could share its file name with another name, so each is refused, naming it.
  for (const [rule, names] of [
    ['N1', ['a__b', 'a/b__c', 'a#b__c']],
    ['N2', ['a_/b', 'a/_b', 'a_#b', 'a#_b']],
    ['N3', ['/a', 'a/', 'a//b', 'a/#b']],
    ['N4', ['a#b/c', 'a#b#c']],
  ] as const) {
    for (const name of names) {
      it(`refuses '${name}', whose file name another name could make (${rule})`, (t) => {
        const { protector, store } = fixture(t);
        assert.throws(() => new FakeWriter(protector, [name], store, undefined, allowingUnderscore),
          (e: unknown) => e instanceof InvalidArgumentError && (e as Error).message.startsWith(`'${name}' `)
            && /could also be another secret's/.test((e as Error).message));
      });
    }
  }

  // Names spec §4.3: an '_' that isn't beside a separator is the name's own.
  for (const [name, fileName] of [
    ['a_b', 'a_b'], ['_a/b', '_a__b'], ['a/b_', 'a__b_'], ['a_b/c_d#e_f', 'a_b__c_d__e_f'], ['prod/app#password', 'prod__app__password'],
  ] as const) {
    it(`accepts '${name}' as ${fileName}`, (t) => {
      const { protector, store } = fixture(t);
      assert.doesNotThrow(() => new FakeWriter(protector, [name], store, undefined, allowingUnderscore));
      assert.equal(SecretPipelineWriter.getFileName(name), fileName);
    });
  }

  it("refuses 'a/b' with 'a#b', and 'item' with 'ITEM', in one list", (t) => {
    const { protector, store } = fixture(t);
    assert.throws(() => new FakeWriter(protector, ['a/b', 'a#b'], store), InvalidArgumentError);
    assert.throws(() => new FakeWriter(protector, ['item', 'ITEM'], store), InvalidArgumentError);
  });

  it('checks the default key and the name rule', (t) => {
    const { protector, store } = fixture(t);
    assert.throws(() => SecretPipelineWriter.getFileName(undefined as unknown as string), TypeError);
    assert.throws(() => new FakeWriter(protector, ['app'], store, ''), InvalidArgumentError);
    assert.throws(() => new FakeWriter(protector, ['app'], store, 'a#b'), InvalidArgumentError);
    assert.throws(() => new NullRuleWriter(protector), TypeError);
    assert.throws(() => new FakeWriter(protector, 'app' as unknown as string[], store), TypeError);
  });

  it('copies the list', async (t) => {
    const { protector, store } = fixture(t);
    store.set('item', 's3cret');
    const names = ['item'];
    const writer = new FakeWriter(protector, names, store);
    names.push('other');

    await writer.pullSecrets();

    assert.deepEqual([...writer.protectedSecrets.keys()], ['item']);
  });
});

describe('SecretPipelineWriter writing files', () => {
  /** A pulled writer over one secret, 'item', and a fresh temp folder to write under. */
  const setUp = async (t: TestContext) => {
    const { protector, store, decrypt } = fixture(t);
    const parent = await mkdtemp(join(tmpdir(), 'hkdfguard-pipeline-files-'));
    t.after(() => rm(parent, { recursive: true, force: true }));
    store.set('item', 'new');
    const writer = new FakeWriter(protector, ['item'], store);
    await writer.pullSecrets();
    return { parent, writer, decrypt: (encrypted: string) => decrypt(encrypted, 'item') };
  };

  /** Makes a symbolic link, or skips the test on a Windows host whose account may not. */
  const symlinkOrSkip = async (t: TestContext, target: string, path: string, type: 'file' | 'dir'): Promise<boolean> => {
    try {
      await symlink(target, path, type);
      return true;
    } catch (error) {
      if (process.platform !== 'win32' || (error as NodeJS.ErrnoException).code !== 'EPERM') throw error;
      t.skip('This account may not create symbolic links.');
      return false;
    }
  };

  // Never writable by the group or others, whatever the umask; readable and writable by the owner.
  const assertMode = (mode: number, executable: boolean) => {
    assert.equal(mode & 0o022, 0, `mode ${(mode & 0o7777).toString(8)} is writable by group or others`);
    assert.equal(mode & 0o600, 0o600, `mode ${(mode & 0o7777).toString(8)} isn't owner read/write`);
    assert.equal((mode & 0o100) !== 0, executable, `mode ${(mode & 0o7777).toString(8)} executable`);
  };

  it('creates the folder and its files with modes no wider than the tar\'s, leaving no temporary file', async (t) => {
    const { parent, writer, decrypt } = await setUp(t);
    const folder = join(parent, 'deep', 'secrets');

    await writer.writeProtectedSecretFiles(folder);

    assert.deepEqual(await readdir(folder), ['item']);
    assert.equal(decrypt(await readFile(join(folder, 'item'), 'utf8')), 'new');
    if (process.platform !== 'win32') {
      assertMode((await stat(folder)).mode, true);
      assertMode((await stat(join(folder, 'item'))).mode, false);
    }
  });

  it('replaces a symbolic link at a secret\'s path instead of writing through it', async (t) => {
    const { parent, writer, decrypt } = await setUp(t);
    const folder = join(parent, 'secrets');
    await mkdir(folder, { mode: 0o700 });
    const elsewhere = join(parent, 'elsewhere');
    await writeFile(elsewhere, 'untouched');
    if (!await symlinkOrSkip(t, elsewhere, join(folder, 'item'), 'file')) return;

    await writer.writeProtectedSecretFiles(folder);

    assert.equal((await lstat(join(folder, 'item'))).isSymbolicLink(), false);
    assert.equal(decrypt(await readFile(join(folder, 'item'), 'utf8')), 'new');
    assert.equal(await readFile(elsewhere, 'utf8'), 'untouched');
    assert.deepEqual(await readdir(folder), ['item']);
  });

  it('refuses a folder that is a symbolic link, or that isn\'t a folder', async (t) => {
    const { parent, writer } = await setUp(t);
    const real = join(parent, 'real');
    await mkdir(real, { mode: 0o700 });
    const file = join(parent, 'file');
    await writeFile(file, 'a file');
    await assert.rejects(writer.writeProtectedSecretFiles(file));
    await assert.rejects(writer.writeJsonSecrets(join(file, 'secrets.json')));
    const link = join(parent, 'secrets');
    if (!await symlinkOrSkip(t, real, link, 'dir')) return;

    await assert.rejects(writer.writeProtectedSecretFiles(link), InvalidArgumentError);
    await assert.rejects(writer.writeJsonSecrets(join(link, 'secrets.json')), InvalidArgumentError);

    assert.deepEqual(await readdir(real), []);
  });

  it('refuses a folder someone else can change, or whose new files they could', { skip: process.platform !== 'win32' && 'Windows only: access control lists.' }, async (t) => {
    const { parent, writer } = await setUp(t);
    for (const [name, entry] of [['modify', '(OI)(CI)M'], ['new-files', '(OI)(IO)M']] as const) {
      const folder = join(parent, name);
      await mkdir(folder);
      icacls(folder, '/grant', `*S-1-1-0:${entry}`);
      const refusal = (e: unknown) => e instanceof InvalidArgumentError && /only this user and administrators can change: .* grants .*\(S-1-1-0\)/.test(e.message);
      await assert.rejects(writer.writeProtectedSecretFiles(folder), refusal);
      await assert.rejects(writer.writeJsonSecrets(join(folder, 'secrets.json')), refusal);
      assert.deepEqual(await readdir(folder), []);
    }
  });

  it('refuses a folder that is a junction, or beneath one', { skip: process.platform !== 'win32' && 'Windows only: junctions.' }, async (t) => {
    const { parent, writer } = await setUp(t);
    const real = join(parent, 'real');
    await mkdir(real);
    const junction = join(parent, 'junction');
    await symlink(real, junction, 'junction');
    for (const folder of [junction, join(junction, 'secrets')]) {
      await assert.rejects(writer.writeProtectedSecretFiles(folder), (e: unknown) => e instanceof InvalidArgumentError && /junction' is a symbolic link, junction/.test(e.message));
    }
    assert.deepEqual(await readdir(real), []);
  });

  it('refuses a folder every account can write, sticky or not', { skip: process.platform === 'win32' && 'Windows has no modes.' }, async (t) => {
    const { parent, writer } = await setUp(t);
    const open = join(parent, 'open');
    await mkdir(open, { mode: 0o700 });
    await chmod(open, 0o777);
    await assert.rejects(writer.writeProtectedSecretFiles(open), (e: unknown) => e instanceof InvalidArgumentError && /every account/.test(e.message));
    await assert.rejects(writer.writeJsonSecrets(join(open, 'secrets.json')), InvalidArgumentError);
    assert.deepEqual(await readdir(open), []);

    await chmod(open, 0o1777);
    await assert.rejects(writer.writeProtectedSecretFiles(open), InvalidArgumentError);
    // Above the folder written to, only root's own sticky folder (/tmp) is accepted.
    await assert.rejects(writer.writeProtectedSecretFiles(join(open, 'below')), InvalidArgumentError);
    assert.deepEqual(await readdir(open), []);
  });

  it('refuses a folder its group can write, or under a folder another account could write', { skip: process.platform === 'win32' && 'Windows has no modes.' }, async (t) => {
    const { parent, writer } = await setUp(t);
    const shared = join(parent, 'shared');
    await mkdir(shared, { mode: 0o700 });
    await chmod(shared, 0o770);
    await assert.rejects(writer.writeProtectedSecretFiles(shared), (e: unknown) => e instanceof InvalidArgumentError && /can be written by its group/.test(e.message));
    assert.deepEqual(await readdir(shared), []);
    // The folder itself is fine, but one above it isn't: renaming it away and planting another is open to that group.
    const below = join(shared, 'secrets');
    await assert.rejects(writer.writeProtectedSecretFiles(below), (e: unknown) => e instanceof InvalidArgumentError
      && e.message.startsWith(`'${shared}' can be written by its group`));
    await chmod(shared, 0o700);
    await writer.writeProtectedSecretFiles(below);
    assert.deepEqual(await readdir(below), ['item']);
  });

  // Security review L22: the folders above were walked by their spelling and stat'd through links, so
  // a link's own owner, and the folders its target sits under, were never checked.
  // The mode bits show none of these: macOS keeps the list apart from them.
  it('refuses a folder whose access control list lets another account change it, or a new file in it',
    { skip: process.platform !== 'darwin' && 'macOS only: chmod +a.' }, async (t) => {
      const { parent, writer } = await setUp(t);
      const listed = async (name: string, ...entries: string[]) => {
        const folder = join(parent, name);
        await mkdir(folder, { mode: 0o755 });
        for (const entry of entries) execFileSync('/bin/chmod', ['+a', entry, folder]);
        return folder;
      };
      const refusal = (folder: string) => (e: unknown) => e instanceof InvalidArgumentError
        && e.message.startsWith(`'${folder}' has an access control list letting `);

      const writable = await listed('writable', 'nobody allow add_file,delete_child');
      await assert.rejects(writer.writeProtectedSecretFiles(writable), refusal(writable));
      await assert.rejects(writer.writeJsonSecrets(join(writable, 'secrets.json')), refusal(writable));
      await assert.rejects(writer.writeProtectedSecretFiles(join(writable, 'below')), refusal(writable));
      const group = await listed('group', 'group:everyone allow delete_child');
      await assert.rejects(writer.writeProtectedSecretFiles(group), refusal(group));
      // It applies only to what is created in the folder: each secret's file.
      const inheriting = await listed('inheriting', 'nobody allow write,file_inherit,only_inherit');
      await assert.rejects(writer.writeProtectedSecretFiles(inheriting), refusal(inheriting));
      for (const folder of [writable, group, inheriting]) assert.deepEqual(await readdir(folder), []);

      const harmless = await listed('harmless', 'nobody allow list,search', 'group:everyone deny delete', 'root allow add_file');
      try {
        await writer.writeProtectedSecretFiles(harmless);
        assert.deepEqual(await readdir(harmless), ['item']);
      } finally {
        execFileSync('/bin/chmod', ['-N', harmless]); // the denied delete would keep the test's folder from being removed
      }
    });

  it('refuses a folder whose POSIX access control list lets another account write',
    { skip: (process.platform !== 'linux' || !hasSetfacl()) && 'Linux with setfacl only.' }, async (t) => {
      const { parent, writer } = await setUp(t);
      const folder = join(parent, 'listed');
      await mkdir(folder, { mode: 0o755 });
      execFileSync('setfacl', ['-m', 'u:65534:rwx', folder]);
      // The list's mask shows as the group's bits, which would be refused too: the message says the list was read.
      await assert.rejects(writer.writeProtectedSecretFiles(folder),
        (e: unknown) => e instanceof InvalidArgumentError && e.message.includes('access control list') && e.message.includes('65534'));
      execFileSync('setfacl', ['-b', folder]);
      execFileSync('setfacl', ['-m', 'u:65534:r-x', folder]);
      await writer.writeProtectedSecretFiles(folder);
      assert.deepEqual(await readdir(folder), ['item']);
    });

  it("checks the folders a link above the output folder leads to, not only the link's spelling", { skip: process.platform === 'win32' && 'Windows has no modes.' }, async (t) => {
    const { parent, writer } = await setUp(t);
    const shared = join(parent, 'shared');
    await mkdir(join(shared, 'target'), { recursive: true, mode: 0o700 });
    await chmod(shared, 0o770);
    const link = join(parent, 'out');
    if (!await symlinkOrSkip(t, join(shared, 'target'), link, 'dir')) return;
    // The link is this account's, but where it leads is under a folder its group can write.
    await assert.rejects(writer.writeProtectedSecretFiles(join(link, 'secrets')),
      (e: unknown) => e instanceof InvalidArgumentError && /can be written by its group/.test(e.message) && e.message.includes('shared'));
    assert.deepEqual(await readdir(join(shared, 'target')), []);

    // Once that folder is closed, the link is followed, and the missing folders made beneath it.
    await chmod(shared, 0o700);
    await writer.writeProtectedSecretFiles(join(link, 'a', 'b', 'secrets'));
    assert.deepEqual(await readdir(join(shared, 'target', 'a', 'b', 'secrets')), ['item']);
  });

  it('refuses a link above the output folder that another account owns', { skip: (process.platform === 'win32' || process.getuid?.() !== 0) && 'Needs root, to give a link to another account.' }, async (t) => {
    const { parent, writer } = await setUp(t);
    const target = join(parent, 'target');
    await mkdir(target, { mode: 0o700 });
    const link = join(parent, 'out');
    await symlink(target, link, 'dir');
    await lchown(link, 1, 1);
    await assert.rejects(writer.writeProtectedSecretFiles(join(link, 'secrets')),
      (e: unknown) => e instanceof InvalidArgumentError && /symbolic link another account owns \(user id 1\)/.test(e.message));
    assert.deepEqual(await readdir(target), []);
  });

  // Security review R1: a trusted link was resolved with realpath, which followed a link inside its
  // target that another account owns, unchecked.
  it("refuses a link another account owns inside a trusted link's target", { skip: (process.platform === 'win32' || process.getuid?.() !== 0) && 'Needs root, to give a link to another account.' }, async (t) => {
    const { parent, writer } = await setUp(t);
    const target = join(parent, 'real', 'inner');
    await mkdir(target, { recursive: true, mode: 0o700 });
    const hop = join(parent, 'hop');
    await symlink(join(parent, 'real'), hop, 'dir');
    await lchown(hop, 1, 1);
    const link = join(parent, 'out');
    await symlink(join(hop, 'inner'), link, 'dir');
    await assert.rejects(writer.writeProtectedSecretFiles(join(link, 'secrets')),
      (e: unknown) => e instanceof InvalidArgumentError && /symbolic link another account owns \(user id 1\)/.test(e.message) && e.message.includes('hop'));
    assert.deepEqual(await readdir(target), []);
  });

  it('follows a relative link one hop at a time, and refuses a loop', { skip: process.platform === 'win32' && 'Windows has no modes.' }, async (t) => {
    const { parent, writer } = await setUp(t);
    await mkdir(join(parent, 'a', 'target'), { recursive: true, mode: 0o700 });
    await mkdir(join(parent, 'b'), { mode: 0o700 });
    if (!await symlinkOrSkip(t, join('..', 'a', '.', 'target'), join(parent, 'b', 'out'), 'dir')) return;
    await writer.writeProtectedSecretFiles(join(parent, 'b', 'out', 'secrets'));
    assert.deepEqual(await readdir(join(parent, 'a', 'target', 'secrets')), ['item']);

    await symlink('loop', join(parent, 'loop'), 'dir');
    await assert.rejects(writer.writeProtectedSecretFiles(join(parent, 'loop', 'secrets')),
      (e: unknown) => e instanceof InvalidArgumentError && /more than 40 symbolic links/.test(e.message));
  });

  it('writes the JSON file into place by rename, replacing a link, leaving no temporary file', async (t) => {
    const { parent, writer, decrypt } = await setUp(t);
    const folder = join(parent, 'config');
    await mkdir(folder, { mode: 0o700 });
    const elsewhere = join(parent, 'elsewhere.json');
    await writeFile(elsewhere, '{}');
    const path = join(folder, 'secrets.json');
    if (!await symlinkOrSkip(t, elsewhere, path, 'file')) return;

    await writer.writeJsonSecrets(path);

    assert.equal((await lstat(path)).isSymbolicLink(), false);
    assert.equal(decrypt(JSON.parse(await readFile(path, 'utf8')).item), 'new');
    assert.equal(await readFile(elsewhere, 'utf8'), '{}');
    assert.deepEqual(await readdir(folder), ['secrets.json']);
    if (process.platform !== 'win32') assertMode((await stat(path)).mode, false);
  });
});

describe('SecretPipelineWriter writing files with replaceExisting', () => {
  const isExists = (error: unknown) => (error as NodeJS.ErrnoException).code === 'EEXIST';
  const temporaryFiles = async (folder: string) => (await readdir(folder)).filter((entry) => entry.startsWith('.hkdfguard-'));

  /** A pulled writer over `names`, the store holding `values`, and a fresh folder to write into. */
  const setUp = async (t: TestContext, values: Record<string, string>, names: string[]) => {
    const { protector, store, decrypt } = fixture(t);
    const parent = await mkdtemp(join(tmpdir(), 'hkdfguard-pipeline-replace-'));
    t.after(() => rm(parent, { recursive: true, force: true }));
    for (const [name, value] of Object.entries(values)) store.set(name, value);
    const writer = new FakeWriter(protector, names, store);
    await writer.pullSecrets();
    const folder = join(parent, 'secrets');
    return { protector, store, writer, folder, decrypt };
  };

  it('replaces each file when writing twice by default', async (t) => {
    const { store, writer, folder, protector } = await setUp(t, { item: 'first' }, ['item']);
    await writer.writeProtectedSecretFiles(folder);
    store.set('item', 'second');
    await writer.pullSecrets();

    await writer.writeProtectedSecretFiles(folder);

    assert.equal(decryptPipelineValue(protector, await readFile(join(folder, 'item'), 'utf8'), 'item'), 'second');
    assert.deepEqual(await readdir(folder), ['item']);
  });

  it('writes every file into an empty folder', async (t) => {
    const { writer, folder, decrypt } = await setUp(t, { item: 'one', other: 'two' }, ['item', 'other']);

    await writer.writeProtectedSecretFiles(folder, { replaceExisting: false });

    assert.deepEqual((await readdir(folder)).sort(), ['item', 'other']);
    assert.equal(decrypt(await readFile(join(folder, 'other'), 'utf8'), 'other'), 'two');
  });

  for (const [what, place] of [
    ['a file in another case', (folder: string) => writeFile(join(folder, 'ITEM'), 'old')],
    ['a folder', (folder: string) => mkdir(join(folder, 'item'), { mode: 0o700 })],
  ] as const) {
    it(`writes nothing into a folder already holding ${what} by one of the names`, async (t) => {
      const { writer, folder } = await setUp(t, { item: 'new', zzz: 'new' }, ['item', 'zzz']);
      await mkdir(folder, { mode: 0o700 });
      await place(folder);
      const before = await readdir(folder);

      await assert.rejects(writer.writeProtectedSecretFiles(folder, { replaceExisting: false }),
        (e: unknown) => isExists(e) && /nothing was written/.test((e as Error).message));

      assert.deepEqual(await readdir(folder), before);
      if (before[0] === 'ITEM') assert.equal(await readFile(join(folder, 'ITEM'), 'utf8'), 'old');
    });
  }

  it("keeps a second writer, for 'a#b', from replacing the first's 'a/b' in a shared folder", async (t) => {
    const { protector, store, writer, folder } = await setUp(t, { 'a/b': 'first', a: '{"b":"second"}' }, ['a/b']);
    await writer.writeProtectedSecretFiles(folder, { replaceExisting: false });
    const second = new FakeWriter(protector, ['a#b'], store);
    await second.pullSecrets();

    await assert.rejects(second.writeProtectedSecretFiles(folder, { replaceExisting: false }), isExists);

    assert.deepEqual(await readdir(folder), ['a__b']);
    assert.equal(decryptPipelineValue(protector, await readFile(join(folder, 'a__b'), 'utf8'), 'a__b'), 'first');
  });

  it("doesn't replace a file that appears after the check, and leaves no temporary file", async (t) => {
    const { folder } = await setUp(t, { item: 'x' }, ['item']);
    await mkdir(folder, { mode: 0o700 });
    // What appears at the name between writeProtectedSecretFiles' check and the file's final step.
    await writeFile(join(folder, 'item'), 'appeared');

    await assert.rejects(writeFileInto(folder, 'item', (handle) => handle.writeFile('new'), false), isExists);

    assert.equal(await readFile(join(folder, 'item'), 'utf8'), 'appeared');
    assert.deepEqual(await temporaryFiles(folder), []);
  });

  it('refuses options that are not an object, or a replaceExisting that is not a boolean', async (t) => {
    const { writer, folder } = await setUp(t, { item: 'x' }, ['item']);
    await assert.rejects(writer.writeProtectedSecretFiles(folder, null as unknown as object), TypeError);
    await assert.rejects(writer.writeProtectedSecretFiles(folder, { replaceExisting: 'no' as unknown as boolean }), TypeError);
  });
});

describe('PinnedBody', () => {
  it('reads the whole body, growing as needed, and zeroes each chunk and outgrown buffer', async () => {
    const body = utf8(JSON.stringify({ value: 'x'.repeat(100_000) }));
    const chunks: Uint8Array[] = [];
    for (let i = 0; i < body.length; i += 7000) chunks.push(Uint8Array.from(body.subarray(i, i + 7000)));

    const { buffer, length } = await PinnedBody.read(Readable.from(chunks.map((c) => Buffer.from(c))));

    assert.deepEqual(buffer.subarray(0, length), body);
    assert.ok(length < buffer.length);
  });

  it('copies a whole body, leaving it to its owner', async () => {
    const body = utf8('{"value":"s3cret"}');
    const { buffer, length } = await PinnedBody.read(body);
    assert.deepEqual(buffer.subarray(0, length), body);
    assert.notEqual(buffer.buffer, body.buffer);
    assert.ok(!isZero(body));
  });

  it('zeroes the chunks it was handed', async () => {
    const chunks = [utf8('{"value":'), utf8('"s3cret"}')];
    await PinnedBody.read(chunks);
    assert.ok(chunks.every(isZero));
  });

  it('refuses a body of the maximum or more, and anything but bytes', async () => {
    await assert.rejects(PinnedBody.read([new Uint8Array(PinnedBody.MAX_LENGTH)]), InvalidSecretDataError);
    await assert.rejects(PinnedBody.read([new Uint8Array(PinnedBody.MAX_LENGTH - 1), new Uint8Array(1)]), InvalidSecretDataError);
    const { length } = await PinnedBody.read([new Uint8Array(PinnedBody.MAX_LENGTH - 1)]);
    assert.equal(length, PinnedBody.MAX_LENGTH - 1);
    await assert.rejects(PinnedBody.read(undefined as never), TypeError);
    await assert.rejects(PinnedBody.read(['text'] as never), TypeError);
    await assert.rejects(PinnedBody.read(42 as never), TypeError);
  });
});
