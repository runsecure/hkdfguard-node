import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, existsSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { describe, it, type TestContext } from 'node:test';
import { AeadAlgorithm, type PipelineValueEncryptor } from '@runsecure/hkdfguard-abstractions';
import { PipelineAgent, PipelineToolError } from '@runsecure/hkdfguard-cryptoprovider-pipelineagent';
import { SecretPipelineWriter, type SecretRequest } from '@runsecure/hkdfguard-pipeline';

/*
 * End to end over the real hkdfguard-pipeline: a pipeline whose DEK never enters Node encrypts a secret
 * store's values and seals the DEK, and a host wraps it from the envelope and decrypts them.
 *
 * scripts/check-pipeline-agent.sh builds the two tools and runs these. The host is hkdfguard built with
 * --cfg hkdfguard_test_paths, so that it reads the policy a test writes and needs no root, TPM or
 * installed policy.
 */

const SERVICE = 'com.example.orders';
const KEY_VERSION = 3;
const TOOL = process.env.HKDFGUARD_TEST_PIPELINE_TOOL ?? '';
const HOST_TOOL = process.env.HKDFGUARD_TEST_PIPELINE_HOST_TOOL ?? '';
const skip = process.platform === 'linux' && TOOL !== '' && HOST_TOOL !== '' ? false
  : 'on Linux, set HKDFGUARD_TEST_PIPELINE_TOOL and HKDFGUARD_TEST_PIPELINE_HOST_TOOL to hkdfguard-pipeline and a test build of hkdfguard, '
    + 'or run scripts/check-pipeline-agent.sh';

/** Over a secret store held in memory. */
class MemoryWriter extends SecretPipelineWriter {
  readonly #store: ReadonlyMap<string, string>;

  constructor(protector: PipelineValueEncryptor, store: ReadonlyMap<string, string>) {
    super(protector, [...store.keys()], () => true);
    this.#store = store;
  }

  protected override async readSecret(name: string, requests: readonly SecretRequest[], values: Map<string, string>): Promise<void> {
    this.protectSecret(Buffer.from(this.#store.get(name)!), requests, values);
  }
}

/** A host and its pipeline, on this machine. */
class Host {
  readonly folder: string;
  readonly signerFingerprint: string;
  readonly #agents: PipelineAgent[] = [];

  constructor(t: TestContext) {
    // Neither the agent nor the host uses a folder beneath /tmp.
    this.folder = mkdtempSync(join(process.env.HKDFGUARD_TEST_TMPDIR || join(homedir(), '.cache'), 'hkg-'));
    t.after(async () => {
      // First: an agent whose socket has been deleted can't be told to end.
      for (const agent of this.#agents) await agent.close();
      rmSync(this.folder, { recursive: true, force: true });
    });
    for (const name of ['secrets', 'delivery', 'delivery/state', 'keys', 'run']) mkdirSync(this.path(name), { mode: 0o700 });
    this.#write(`secrets/${SERVICE}`, randomBytes(32));
    this.run('signer-key', 'create', '--private-key-out', this.path('signer.key'), '--public-key-out', this.path('signer.pub'));
    this.signerFingerprint = this.run('delivery-signer', 'fingerprint', '--public-key', this.path('signer.pub')).trim();
    this.#write('policy.toml', `security_model = "developer"
[selection]
mode = "require"
provider = "external-secret"
[external_secret]
dir = "${this.folder}/secrets"
[startup_behavior]
setup_min_delay_ms = 0
[key_files]
roots = ["${this.folder}"]
[delivery]
key_dir = "${this.folder}/delivery"
[delivery.pinned_signers]
"${SERVICE}" = ["${this.signerFingerprint}"]
`);
    const key = this.run('delivery-key', 'create', '--service-name', SERVICE, '--public-key-out', this.path('host-01.ek')).trim();
    this.#write('hosts.toml', `[[hosts]]\nname = "host-01"\nencapsulation_key = "host-01.ek"\nfingerprint = "${key}"\n`);
  }

  path(name: string): string {
    return join(this.folder, name);
  }

  #write(name: string, contents: string | Uint8Array): void {
    writeFileSync(this.path(name), contents, { mode: 0o600, flag: 'wx' });
  }

  /** Runs hkdfguard; its standard error is in the message of the Error a failure throws. */
  run(...args: string[]): string {
    return execFileSync(HOST_TOOL, args, {
      encoding: 'utf8', timeout: 60_000, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, HKDFGUARD_POLICY_FILE: this.path('policy.toml') },
    });
  }

  /** Starts an agent, closed when the test ends. */
  async agent(algorithm: AeadAlgorithm = AeadAlgorithm.Aes256Gcm): Promise<PipelineAgent> {
    const agent = await PipelineAgent.start({
      serviceName: SERVICE, hostsFile: this.path('hosts.toml'), keyVersion: KEY_VERSION, algorithm, toolPath: TOOL, agentFolder: this.path('run'), lifetimeMs: 120_000,
    });
    this.#agents.push(agent);
    return agent;
  }

  wrap(envelope: string): string {
    const keyFile = this.path('keys/orders.key');
    this.run('wrap', '-sn', SERVICE, '-kf', keyFile, '--dek-envelope-file', envelope);
    return keyFile;
  }

  async requireNoAgent(): Promise<void> {
    for (let i = 0; readdirSync(this.path('run')).length > 0; i++) { // the agent answers just before it removes its folder
      assert.ok(i < 100, "the agent's folder was left behind");
      await delay(20);
    }
  }
}

describe('pipeline agent, over the real tools', { skip }, () => {
  for (const [algorithm, name] of [[AeadAlgorithm.Aes256Gcm, 'aesgcm256'], [AeadAlgorithm.ChaCha20Poly1305, 'chachapoly']] as const) {
    it(`secrets are read on the host the DEK was sealed to, under ${name}`, async (t) => {
      const host = new Host(t);
      const store = new Map([['prod/api-key', 'k-0123456789'], ['prod/greeting', 'pässwörd with a newline\n']]);
      const agent = await host.agent(algorithm);
      const writer = new MemoryWriter(agent, store);
      await writer.pullSecrets();
      await writer.writeProtectedSecretFiles(host.path('out'));
      await writer.close();
      const release = await agent.exportSealed(host.path('release'), { expiresInMs: 600_000, signingKeyFile: host.path('signer.key') });
      await host.requireNoAgent();

      assert.ok(release.signed);
      assert.equal(release.signerFingerprint, host.signerFingerprint);
      assert.equal(release.hosts.length, 1);
      const sealed = release.hosts[0]!;
      assert.deepEqual([sealed.name, sealed.expiresAt.getTime() - sealed.createdAt.getTime()], ['host-01', 600_000]);
      const keyFile = host.wrap(sealed.envelopeFile);
      for (const [secret, want] of store) {
        const fileName = secret.replace('/', '__');
        const [, version, value] = /^enc::v(\d+)::(.+)$/.exec(readFileSync(join(host.path('out'), fileName), 'utf8'))!;
        assert.equal(version, String(KEY_VERSION));
        const decrypt = (bound: string): string =>
          host.run('decrypt', '-sn', SERVICE, '-kf', keyFile, '--secret-name', bound, '--algorithm', name, '--value', value!, '--raw');
        assert.equal(decrypt(fileName), want);
        assert.throws(() => decrypt('another'));
      }
    });
  }

  it('with an outside signer the envelopes are unsigned', async (t) => {
    const host = new Host(t);
    const agent = await host.agent();
    const release = await agent.exportSealed(host.path('release'), { expiresInMs: 60_000, signerPublicKeyFile: host.path('signer.pub') });
    assert.ok(!release.signed);
    assert.equal(release.signerFingerprint, host.signerFingerprint);
    assert.equal(statSync(release.hosts[0]!.muFile!).size, 64);
    assert.throws(() => host.wrap(release.hosts[0]!.envelopeFile));
  });

  it('closed, it exports nothing', async (t) => {
    const host = new Host(t);
    const agent = await host.agent();
    agent.encrypt('', 'empty');
    // A signing key that isn't there leaves the agent running, to be asked again.
    await assert.rejects(agent.exportSealed(host.path('release'), { expiresInMs: 60_000, signingKeyFile: host.path('absent') }), PipelineToolError);
    agent.encrypt('x', 'café-🔑');
    await agent.close();
    await host.requireNoAgent();
    assert.ok(!existsSync(host.path('release')));
  });
});
