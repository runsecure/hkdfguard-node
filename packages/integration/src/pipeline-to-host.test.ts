import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { AeadAlgorithm, AuthenticationFailedError, type ProtectedReadOnlyCache } from '@runsecure/hkdfguard-abstractions';
import { FilePerSecretCache } from '@runsecure/hkdfguard-cache';
import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { buildKeyRing, DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { EncryptedConfigurationReader, mapLookup } from '@runsecure/hkdfguard-encryptedconfig';
import { NativeCryptoProviderFactory } from '@runsecure/hkdfguard-native';
import { SecretPipelineWriter, type SecretRequest } from '@runsecure/hkdfguard-pipeline';
import { KeyFileTrust } from '@runsecure/hkdfguard-securefile';
import { hkdfguardTool, keyFileDirectory, windowsCurrentUserSid } from '@runsecure/hkdfguard-test-support';
import { serviceWithKeyFiles } from './nativehost.js';

/*
 * Pipeline to host, end to end (spec §14.4): a PipelineDataProtector of each algorithm, with no
 * native library and no key ring - only its own DEK - encrypts a store's secrets through a
 * SecretPipelineWriter (as FilePerSecretCache's files) and configuration values, then pipes its DEK,
 * through writeDek, to hkdfguard wrap --dek-stdin, as a release pipeline does. The host reads every
 * value back through a ring over the resulting key file, registered with the protector's version
 * and algorithm. One key file per algorithm: two sessions in this process.
 */

const KEY_VERSION = 7;

/** A store's secrets, by name. */
const STORE = new Map<string, string>([
  ['db-password', 'correct horse battery staple'],
  ['api-key', `sk_live_${'x'.repeat(40)}`],
  ['greeting', 'héllo, wörld - 你好'],
  ['big', 'z'.repeat(20_000)],
]);

/** Configuration values, by configuration key. */
const SECRETS: Record<string, string> = {
  'ConnectionStrings:Admin': 'Server=db;User=admin;Password=correct horse battery staple',
  'Api:Key': `sk_live_${'x'.repeat(40)}`,
  Greeting: 'héllo, wörld - 你好',
  Big: 'z'.repeat(20_000),
};

/** A writer over STORE: a name maps to its whole value. */
class InMemoryStoreWriter extends SecretPipelineWriter {
  constructor(protector: PipelineDataProtector) {
    super(protector, [...STORE.keys()], (name) => /^[a-z0-9-]+$/.test(name));
  }

  protected override async readSecret(name: string, requests: readonly SecretRequest[], values: Map<string, string>): Promise<void> {
    const value = STORE.get(name);
    if (value !== undefined) this.protectSecret(new TextEncoder().encode(value), requests, values);
  }
}

/** Trusts files this account writes, as a host trusts the account that deploys its secrets. */
const ownTrust = (): KeyFileTrust => process.platform === 'win32'
  ? new KeyFileTrust({ windowsPrincipals: [windowsCurrentUserSid()] })
  : new KeyFileTrust({ unixUserIds: [process.geteuid!()], unixGroupIds: [process.getegid!()] });

/** Wraps the protector's DEK into a new key file in `directory` with hkdfguard wrap, fed by writeDek. */
async function wrapWithTool(protector: PipelineDataProtector, directory: string, service: string): Promise<string> {
  const tool = hkdfguardTool();
  assert.ok(tool !== undefined, "The hkdfguard command was not found beside the installed native library; it is installed with the library's package.");
  const path = join(directory, `${randomUUID().replaceAll('-', '')}.key`);
  const child = spawn(tool, ['wrap', '--key-file-path', path, '--service-name', service, '--dek-stdin'], { stdio: ['pipe', 'pipe', 'pipe'] });
  let output = '';
  child.stdout.on('data', (chunk) => { output += String(chunk); });
  child.stderr.on('data', (chunk) => { output += String(chunk); });
  const exited = new Promise<number | null>((resolve, reject) => {
    child.once('error', reject);
    child.once('close', resolve);
  });
  await protector.writeDek(child.stdin);
  child.stdin.end();
  const code = await exited;
  assert.equal(code, 0, `hkdfguard wrap exited ${code}: ${output}`);
  return path;
}

async function reveal(source: ProtectedReadOnlyCache, name: string): Promise<string> {
  const length = await source.maxDecryptedLength(name);
  assert.notEqual(length, undefined, `'${name}' is not stored`);
  const result = new Uint8Array(length!);
  return new TextDecoder().decode(result.subarray(0, await source.decrypt(name, result)));
}

describe('pipeline to host', () => {
  for (const algorithm of [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305]) {
    const name = algorithm === AeadAlgorithm.Aes256Gcm ? 'AES-256-GCM' : 'ChaCha20-Poly1305';

    it(`reads back ${name} secret files and configuration through the key file the pipeline wrapped`, async (t) => {
      const h = await serviceWithKeyFiles(t, 'hkdfguard-pipeline-');
      if (h === undefined) return;
      const secretsFolder = keyFileDirectory(t, 'hkdfguard-pipeline-secrets-'); // a trusted folder chain
      if (secretsFolder === undefined) return;
      const format = new DefaultFormatProvider(64 * 1024);

      // The pipeline: no native library, no key ring - only the protector's own DEK.
      const protector = new PipelineDataProtector(format, KEY_VERSION, algorithm);
      let keyFile: string;
      const values: Record<string, string> = {};
      try {
        const writer = new InMemoryStoreWriter(protector);
        try {
          await writer.pullSecrets();
          await writer.writeProtectedSecretFiles(secretsFolder);
        } finally {
          await writer.close();
        }
        for (const [key, secret] of Object.entries(SECRETS)) values[key] = protector.encrypt(secret, key);
        keyFile = await wrapWithTool(protector, h.directory, h.service);
      } finally {
        protector.close();
      }

      // The host: the key file at the pipeline's version, with the pipeline's algorithm.
      const ring = await buildKeyRing({
        serviceName: h.service,
        cryptoProviderFactory: new NativeCryptoProviderFactory(),
        formatProvider: format,
        keyFiles: { [KEY_VERSION]: { path: keyFile, algorithm } },
      });
      try {
        const cache = new FilePerSecretCache(secretsFolder, ownTrust(), ring, format);
        for (const [secret, expected] of STORE) assert.equal(await reveal(cache, secret), expected, secret);

        const reader = new EncryptedConfigurationReader(ring, mapLookup(values));
        for (const [key, expected] of Object.entries(SECRETS)) assert.equal(await reveal(reader, key), expected, key);

        // A value moved to another configuration key - an edited configuration file - fails authentication.
        const edited = new EncryptedConfigurationReader(ring, mapLookup({ ...values, 'Api:Key': values['ConnectionStrings:Admin']! }));
        await assert.rejects(reveal(edited, 'Api:Key'), AuthenticationFailedError);
      } finally {
        await ring.close();
      }
    });
  }
});
