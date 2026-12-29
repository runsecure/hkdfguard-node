import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { describe, it, type TestContext } from 'node:test';
import { inspect } from 'node:util';
import {
  AeadAlgorithm, ClosedError, InvalidArgumentError, InvalidConfigurationKeyError, UnsupportedPlatformError, type PipelineValueEncryptor,
} from '@runsecure/hkdfguard-abstractions';
import { DefaultFormatProvider, InvalidFormatError } from '@runsecure/hkdfguard-dek';
import { timeouts } from './agent.js';
import { MAX_PLAINTEXT_LENGTH, PipelineAgent, PipelineAgentError, PipelineToolError, type PipelineAgentOptions } from './index.js';

/*
 * PipelineAgent against a fake tool: a shell script that records how it was called and answers from
 * files beside it. packages/integration's pipeline-agent.test.ts runs the real one.
 */

const FAKE = String.raw`#!/bin/sh
here=$(dirname "$0")
command=$1
{ for a in "$@"; do printf '%s\n' "$a"; done; } > "$here/$command.args"
env > "$here/$command.env"
echo "$command" >> "$here/calls"
[ "$command" = encrypt ] && [ ! -f "$here/unread" ] && cat > "$here/encrypt.stdin"
[ -f "$here/$command.sh" ] && . "$here/$command.sh"
[ -f "$here/$command.out" ] && cat "$here/$command.out"
exit 0
`;

const HOUR = 60 * 60_000;

function manifest({ signed = true, host = 'orders-01' } = {}): string {
  return `{"format":"hkdfguard-pipeline-manifest-v1","mode":"sealed","signer_fingerprint":"ab","signed":${signed},"values":[],
"hosts":[{"name":"${host}","delivery_key_id":"cd","envelope_id":"ef","created_at":100,"expires_at":1000}],"added_later":1}`;
}

class FakeTool {
  readonly folder: string;
  readonly path: string;
  readonly socket: string;

  constructor(t: TestContext) {
    // Short: a socket's path has at most 107 characters.
    this.folder = mkdtempSync(join(tmpdir(), 'hkg-'));
    t.after(() => rmSync(this.folder, { recursive: true, force: true }));
    this.path = join(this.folder, 'tool');
    this.socket = join(this.folder, 'agent.sock');
    writeFileSync(this.path, FAKE, { mode: 0o700 });
    this.write('start.out', `HKDFGUARD_PIPELINE_AGENT=${this.socket}\n`);
  }

  write(name: string, contents: string): void {
    writeFileSync(join(this.folder, name), contents);
  }

  read(name: string): Buffer {
    return readFileSync(join(this.folder, name));
  }

  lines(name: string): string[] {
    return existsSync(join(this.folder, name)) ? this.read(name).toString().split('\n').slice(0, -1) : [];
  }

  /** Has encrypt print a value of the form a plaintext of `length` bytes has. */
  answer(version: number, length: number): string {
    const value = `enc::v${version}::${Buffer.alloc(12 + length + 16).toString('base64')}`;
    this.write('encrypt.out', `${value}\n`);
    return value;
  }

  /** Has export write a release for one host, orders-01, with a manifest of its own. */
  exports(text: string): void {
    this.write('manifest', text);
    this.write('export.sh', 'out=$5; mkdir -p "$out/hosts/orders-01"; cp "$here/manifest" "$out/manifest.json"\n'
      + 'for n in envelope message mu; do echo x > "$out/hosts/orders-01/dek.$n"; done');
  }

  start(options: Partial<Record<keyof PipelineAgentOptions, unknown>> = {}, signal?: AbortSignal): Promise<PipelineAgent> {
    return PipelineAgent.start({
      serviceName: 'com.company.orders', hostsFile: '/deploy/hosts.toml', keyVersion: 3, algorithm: AeadAlgorithm.Aes256Gcm,
      toolPath: this.path, agentFolder: '/run/agents', ...options,
    } as PipelineAgentOptions, signal);
  }
}

/** Sets an environment variable, or removes it, for the length of a test. */
function setEnvironment(t: TestContext, name: string, value: string | undefined): void {
  const set = (to: string | undefined): void => { if (to === undefined) delete process.env[name]; else process.env[name] = to; };
  const before = process.env[name];
  t.after(() => set(before));
  set(value);
}

async function until(condition: () => boolean): Promise<void> {
  for (const deadline = Date.now() + 30_000; !condition();) {
    assert.ok(Date.now() < deadline, 'it never happened');
    await delay(5);
  }
}

const linux = process.platform === 'linux';
const onLinux = { skip: linux ? false : 'hkdfguard-pipeline runs on Linux only' };

it('says what to use elsewhere', { skip: linux ? 'for every platform but Linux' : false }, async () => {
  await assert.rejects(PipelineAgent.start({ serviceName: 's', hostsFile: 'h', keyVersion: 1, algorithm: AeadAlgorithm.Aes256Gcm }),
    (error: Error) => error instanceof UnsupportedPlatformError && error.message.includes('managed'));
});

describe('PipelineAgent.start', onLinux, () => {
  it('runs a sealed agent with no credential in its environment', async (t) => {
    const tool = new FakeTool(t);
    setEnvironment(t, 'AWS_SECRET_ACCESS_KEY', 'do-not-pass-on');
    const agent: PipelineValueEncryptor & PipelineAgent = await tool.start({ lifetimeMs: 5 * 60_000 });

    assert.deepEqual(tool.lines('start.args'), ['start', '--service-name', 'com.company.orders', '--export', 'sealed', '--hosts', '/deploy/hosts.toml',
      '--ttl', '300', '--agent-dir', '/run/agents']);
    // PWD, SHLVL, OLDPWD and _ are the fake's shell's own.
    const allowed = ['PATH', 'HOME', 'LANG', 'TZ', 'PWD', 'SHLVL', 'OLDPWD', '_'];
    assert.deepEqual(tool.lines('start.env').map((line) => line.split('=')[0]!).filter((name) => !allowed.includes(name)), []);
    assert.deepEqual([agent.keyVersion, agent.algorithm], [3, AeadAlgorithm.Aes256Gcm]);
  });

  it('refuses options before running the tool', async (t) => {
    const tool = new FakeTool(t);
    setEnvironment(t, 'XDG_RUNTIME_DIR', undefined);
    const refused: Partial<Record<keyof PipelineAgentOptions | 'other', unknown>>[] = [
      { serviceName: '' }, { serviceName: undefined }, { hostsFile: '' }, { hostsFile: undefined }, { hostsFile: 'a\0b' }, { algorithm: 'Aes' },
      { keyVersion: -1 }, { keyVersion: 2 ** 31 }, { keyVersion: 1.5 }, { keyVersion: '3' }, { toolPath: 'hkdfguard-pipeline' }, { toolPath: 1 },
      { agentFolder: undefined }, { agentFolder: '' }, { lifetimeMs: 1000 }, { lifetimeMs: 25 * HOUR }, { lifetimeMs: 60_001 }, { lifetimeMs: NaN },
      { lifetimeMs: '60000' }, { other: 1 },
    ];
    for (const options of refused) {
      await assert.rejects(tool.start(options), (error) => error instanceof InvalidArgumentError || error instanceof TypeError, inspect(options));
    }
    assert.deepEqual(tool.lines('calls'), []);
  });

  it("uses the user's runtime folder", async (t) => {
    const tool = new FakeTool(t);
    setEnvironment(t, 'XDG_RUNTIME_DIR', '/run/user/7');
    await tool.start({ agentFolder: undefined });
    assert.equal(tool.lines('start.args').at(-1), '/run/user/7');
  });

  it("reports the tool's refusal, made printable", async (t) => {
    const tool = new FakeTool(t);
    tool.write('start.sh', String.raw`printf 'error: RLIMIT_MEMLOCK is \033[31mtoo low\nraise it\n' >&2; exit 1`);
    await assert.rejects(tool.start(), (error) => {
      assert.ok(error instanceof PipelineToolError);
      assert.deepEqual([error.command, error.exitCode, error.toolMessage], ['start', 1, String.raw`RLIMIT_MEMLOCK is \u{1b}[31mtoo low raise it`]);
      return true;
    });
  });

  it('reports a missing tool', async (t) => {
    const tool = new FakeTool(t);
    await assert.rejects(tool.start({ toolPath: join(tool.folder, 'absent') }), { code: 'ENOENT' });
  });

  it("refuses an answer that isn't a socket", async (t) => {
    const tool = new FakeTool(t);
    const name = 'HKDFGUARD_PIPELINE_AGENT=';
    for (const answer of ['', `${name}\n`, `${name}relative\n`, 'OTHER=/a\n', '/a\n', `${name}/a\n/b\n`]) {
      tool.write('start.out', answer);
      await assert.rejects(tool.start(), PipelineAgentError);
    }
  });

  it('runs nothing when aborted already', async (t) => {
    const tool = new FakeTool(t);
    const reason = new Error('stop');
    await assert.rejects(tool.start({}, AbortSignal.abort(reason)), reason);
    assert.deepEqual(tool.lines('calls'), []);
  });

  it('ends the agent when a Ctrl-C aborts its start', async (t) => {
    // Sent to a whole process group, as a terminal does: the tool must outlive it to say where its agent is.
    const tool = new FakeTool(t);
    tool.write('start.sh', 'touch "$here/starting"; sleep 0.5');
    const code = `import agent from ${JSON.stringify(join(__dirname, 'index.js'))};
      const { PipelineAgent } = agent;
      const abort = new AbortController();
      process.on('SIGINT', () => abort.abort('interrupted'));
      try {
        await PipelineAgent.start({ serviceName: 'com.company.orders', hostsFile: '/h', keyVersion: 3, algorithm: ${AeadAlgorithm.Aes256Gcm},
          toolPath: ${JSON.stringify(tool.path)}, agentFolder: '/run/agents' }, abort.signal);
      } catch (error) { process.exitCode = error === 'interrupted' ? 42 : 1; }`;
    const pipeline = spawn(process.execPath, ['--input-type=module', '-e', code], { detached: true, stdio: 'inherit' });
    t.after(() => pipeline.kill('SIGKILL'));
    const exited = once(pipeline, 'exit');
    await until(() => existsSync(join(tool.folder, 'starting')));
    process.kill(-pipeline.pid!, 'SIGINT');
    assert.deepEqual(await exited, [42, null]);
    assert.deepEqual(tool.lines('calls'), ['start', 'stop']);
  });
});

describe('PipelineAgent.encrypt', onLinux, () => {
  it('sends the value on standard input only', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start();
    const text = 'pässwörd\n';
    const bytes = Buffer.from(text);
    const want = tool.answer(3, bytes.length);
    for (const plaintext of [text, bytes, new Uint8Array(bytes)]) {
      assert.equal(agent.encrypt(plaintext, 'prod__orders__key'), want);
      assert.equal(tool.read('encrypt.stdin').toString(), text);
      rmSync(join(tool.folder, 'encrypt.stdin'));
      assert.deepEqual(tool.lines('encrypt.args'), ['encrypt', '--agent', tool.socket, '--secret-name', 'prod__orders__key', '--purpose', 'configuration',
        '--algorithm', 'aesgcm256', '--key-version', '3', '--value-stdin']);
    }
    assert.equal(bytes.toString(), text); // the caller's, left as it was
  });

  it('takes an empty value, and one longer than a pipe holds', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start({ formatProvider: new DefaultFormatProvider(2 << 20) });
    for (const plaintext of ['', new Uint8Array(0), Buffer.alloc(MAX_PLAINTEXT_LENGTH, '0123456789abcdef')]) {
      const want = tool.answer(3, plaintext.length);
      assert.equal(agent.encrypt(plaintext, 'name'), want);
      assert.ok(tool.read('encrypt.stdin').equals(Buffer.from(plaintext as string)));
    }
  });

  it('names ChaCha20-Poly1305, and a UTF-8 secret name, as the tool does', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start({ algorithm: AeadAlgorithm.ChaCha20Poly1305 });
    tool.answer(3, 1);
    agent.encrypt('x', 'café-🔑');
    assert.ok(tool.lines('encrypt.args').includes('chachapoly'));
    assert.ok(tool.lines('encrypt.args').includes('café-🔑'));
  });

  it('refuses anything but the value encrypted', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start();
    const value = tool.answer(3, 1);
    for (const answer of ['', `${value.slice('enc::v3::'.length)}\n`, `${value}\nmore\n`, `${tool.answer(4, 1)}\n`, `${tool.answer(3, 2)}\n`]) {
      tool.write('encrypt.out', answer);
      assert.throws(() => agent.encrypt('x', 'name'), (error) => error instanceof PipelineAgentError || error instanceof InvalidFormatError, answer);
    }
  });

  it("refuses a value over the hosts' format limit", async (t) => {
    const tool = new FakeTool(t);
    const value = 'x'.repeat(4000);
    const want = tool.answer(3, value.length);
    const [agent, wider] = [await tool.start(), await tool.start({ formatProvider: new DefaultFormatProvider(8192) })];
    assert.throws(() => agent.encrypt(value, 'name'), InvalidFormatError);
    assert.equal(wider.encrypt(value, 'name'), want);
  });

  it('refuses bad arguments without running the tool or quoting the name', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start();
    for (const name of ['', '\ud800', 'private\0name']) {
      assert.throws(() => agent.encrypt('x', name), (error) => error instanceof InvalidConfigurationKeyError && !inspect(error).includes('private'));
    }
    for (const plaintext of ['\ud800', new Uint8Array(MAX_PLAINTEXT_LENGTH + 1)]) assert.throws(() => agent.encrypt(plaintext, 'name'), InvalidArgumentError);
    for (const plaintext of [undefined, null, 1, ['x']]) assert.throws(() => agent.encrypt(plaintext as never, 'name'), TypeError);
    assert.throws(() => agent.encrypt('x', undefined as never));
    assert.deepEqual(tool.lines('calls'), ['start']);
  });

  it('never quotes the name or the value when the tool hangs or is gone', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start();
    const callMs = timeouts.callMs;
    t.after(() => { timeouts.callMs = callMs; });
    timeouts.callMs = 300;
    tool.write('encrypt.sh', 'exec sleep 30');
    const failures: unknown[] = [];
    const encrypt = (): void => {
      try {
        agent.encrypt('s3cret', 'private-name');
      } catch (error) {
        failures.push(error);
      }
    };
    encrypt();
    rmSync(tool.path);
    encrypt();
    assert.ok(failures[0] instanceof PipelineAgentError && failures[0].message.includes('took over'));
    assert.equal((failures[1] as NodeJS.ErrnoException).code, 'ENOENT');
    for (const failure of failures) assert.doesNotMatch(inspect(failure, { showHidden: true, depth: null }), /private-name|s3cret/);
  });

  it('gives the reason of a tool that ends without reading the value', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start();
    tool.write('unread', '');
    tool.write('encrypt.sh', "echo 'error: the agent has ended' >&2; exit 1");
    assert.throws(() => agent.encrypt(new Uint8Array(MAX_PLAINTEXT_LENGTH), 'name'),
      (error) => error instanceof PipelineToolError && error.toolMessage === 'the agent has ended');
  });

  it('refuses output past the limit', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start();
    tool.write('encrypt.sh', 'head -c 5000000 /dev/zero');
    assert.throws(() => agent.encrypt('x', 'name'), /printed over/);
  });
});

describe('PipelineAgent.close', onLinux, () => {
  it('stops the agent once, and ends encrypting and exporting', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start();
    const closing = [agent.close(), agent.close()];
    await until(() => tool.lines('calls').includes('stop') || existsSync(join(tool.folder, 'stop.args')));
    assert.throws(() => agent.encrypt('x', 'name')); // under way or over, by now
    await Promise.all(closing);
    await agent.close();
    assert.deepEqual(tool.lines('calls'), ['start', 'stop']);
    assert.throws(() => agent.encrypt('x', 'name'), ClosedError);
    await assert.rejects(agent.exportSealed('out', { expiresInMs: HOUR, signingKeyFile: 'k' }), ClosedError);
  });

  it('succeeds once the agent is gone, and only then', async (t) => {
    const tool = new FakeTool(t);
    tool.write('stop.sh', "echo 'error: no' >&2; exit 1");
    const agent = await tool.start();
    const listener = createServer().listen(tool.socket);
    await once(listener, 'listening');
    await assert.rejects(agent.close(), PipelineToolError);
    listener.close();
    await once(listener, 'close'); // which removes the socket, as an agent does when its lifetime is over
    await agent.close();

    // Killed, an agent leaves its socket behind with nothing listening.
    const killed = spawn(process.execPath, ['-e', 'require("net").createServer().listen(process.argv[1])', tool.socket], { stdio: 'ignore' });
    await until(() => existsSync(tool.socket));
    killed.kill('SIGKILL');
    await once(killed, 'exit');
    assert.ok(existsSync(tool.socket));
    await (await tool.start()).close();
  });
});

describe('PipelineAgent.exportSealed', onLinux, () => {
  for (const signed of [true, false]) {
    it(`returns each host's files and ends the agent, ${signed ? 'signed' : 'unsigned'}`, async (t) => {
      const tool = new FakeTool(t);
      const agent = await tool.start();
      tool.exports(manifest({ signed }));
      const out = join(tool.folder, 'out');
      const host = join(out, 'hosts', 'orders-01');
      const release = await agent.exportSealed(out, { expiresInMs: 15 * 60_000, ...(signed ? { signingKeyFile: '/k/s.key' } : { signerPublicKeyFile: '/k/s.pub' }) });

      assert.deepEqual(tool.lines('export.args'), ['export', '--agent', tool.socket, '--out', out, '--expires-in', '900',
        ...(signed ? ['--sign-key', '/k/s.key'] : ['--unsigned', '--signer-public-key', '/k/s.pub'])]);
      assert.deepEqual(release, {
        folder: out, manifestFile: join(out, 'manifest.json'), signerFingerprint: 'ab', signed,
        hosts: [{
          name: 'orders-01', envelopeFile: join(host, 'dek.envelope'), ...(signed ? {} : { messageFile: join(host, 'dek.message'), muFile: join(host, 'dek.mu') }),
          deliveryKeyId: 'cd', envelopeId: 'ef', createdAt: new Date(100_000), expiresAt: new Date(1_000_000),
        }],
      });
      assert.throws(() => agent.encrypt('x', 'name'), ClosedError);
      await agent.close();
      assert.ok(!tool.lines('calls').includes('stop'));
    });
  }

  it('can be made again once refused or aborted', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start();
    const out = join(tool.folder, 'out');
    const options = { expiresInMs: HOUR, signingKeyFile: '/k' };
    tool.write('export.sh', "echo 'error: no key' >&2; exit 1");
    await assert.rejects(agent.exportSealed(out, options), /no key/);

    tool.write('export.sh', 'touch "$here/exporting"; sleep 30'); // sleep, left behind, holds the pipes open
    const abort = new AbortController();
    const reason = new Error('stop');
    const started = Date.now();
    const exporting = agent.exportSealed(out, options, abort.signal);
    exporting.catch(() => undefined);
    await until(() => existsSync(join(tool.folder, 'exporting')));
    assert.throws(() => agent.encrypt('x', 'name'), { code: 'ERR_HKDFGUARD_INVALID_STATE' });
    abort.abort(reason);
    await assert.rejects(exporting, reason);
    assert.ok(Date.now() - started < 20_000);

    tool.answer(3, 1);
    agent.encrypt('x', 'name');
    tool.exports(manifest());
    await agent.exportSealed(out, options);
  });

  it('refuses options without running the tool', async (t) => {
    const tool = new FakeTool(t);
    const agent = await tool.start();
    const refused: [string, object][] = [
      ['out', { expiresInMs: 0, signingKeyFile: 'k' }], ['out', { expiresInMs: HOUR }], ['out', { signingKeyFile: 'k' }],
      ['out', { expiresInMs: HOUR, signingKeyFile: 'k', signerPublicKeyFile: 'p' }], ['', { expiresInMs: HOUR, signingKeyFile: 'k' }],
      ['out', { expiresInMs: HOUR, signingKeyFile: '' }], ['out', { expiresInMs: HOUR, signKeyFile: 'k' }],
    ];
    for (const [folder, options] of refused) await assert.rejects(agent.exportSealed(folder, options as never), InvalidArgumentError, inspect(options));
    assert.deepEqual(tool.lines('calls'), ['start']);
  });

  it("refuses a release it can't trust, once the agent has ended", async (t) => {
    const tool = new FakeTool(t);
    const good = manifest();
    const refused = ['{', '[]', 'null', '['.repeat(200_000), good.replace('manifest-v1', 'manifest-v2'), good.replace('"sealed"', '"plain"'),
      manifest({ signed: false }), manifest({ host: '../orders-01' }), manifest({ host: '.' }), manifest({ host: '' }), manifest({ host: 'orders-02' }),
      good.replace('1000', '"1000"'), good.replace('1000', '1.5'), good.replace('1000', '9'.repeat(15)), good.replace('"cd"', '1'), good.replace('{"name"', '1, {"name"'),
      good.replace(/"hosts":\[.*\]/, '"hosts":[]')];
    for (const text of refused) {
      assert.notEqual(text, good);
      const agent = await tool.start();
      tool.exports(text);
      await assert.rejects(agent.exportSealed(join(tool.folder, 'out'), { expiresInMs: HOUR, signingKeyFile: '/k' }),
        (error) => error instanceof PipelineAgentError && error.message.includes('start again with a new agent'), text.slice(0, 200));
      await agent.close();
    }
    assert.ok(!tool.lines('calls').includes('stop'));
  });
});
