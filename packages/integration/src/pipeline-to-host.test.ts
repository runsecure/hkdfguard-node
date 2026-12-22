import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { AeadAlgorithm, AuthenticationFailedError, type ProtectedReadOnlyCache } from '@runsecure/hkdfguard-abstractions';
import { AesGcmPipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { buildKeyRing, DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { EncryptedConfigurationReader, mapLookup } from '@runsecure/hkdfguard-encryptedconfig';
import { NativeCryptoProviderFactory } from '@runsecure/hkdfguard-native';
import { hkdfguardTool } from '@runsecure/hkdfguard-test-support';
import { serviceWithKeyFiles } from './nativehost.js';

/*
 * Pipeline to host, end to end (spec §14.4): a pipeline protector of each algorithm encrypts
 * configuration with no native library and no key ring - only its own DEK - and pipes that DEK,
 * through writeDek, to hkdfguard wrap --dek-stdin, as a release pipeline does. The host then reads
 * every value back through a ring over the resulting key file, registered with the protector's
 * version and algorithm. One key file per algorithm: two sessions in this process.
 */

const KEY_VERSION = 7;

const SECRETS: Record<string, string> = {
  'ConnectionStrings:Admin': 'Server=db;User=admin;Password=correct horse battery staple',
  'Api:Key': `sk_live_${'x'.repeat(40)}`,
  Greeting: 'héllo, wörld - 你好',
  Big: 'z'.repeat(20_000),
};

/** Wraps the protector's DEK into a new key file in `directory` with hkdfguard wrap, fed by writeDek. */
async function wrapWithTool(protector: AesGcmPipelineDataProtector, directory: string, service: string): Promise<string> {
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

    it(`reads back ${name} configuration through the key file the pipeline wrapped`, async (t) => {
      const h = await serviceWithKeyFiles(t, 'hkdfguard-pipeline-');
      if (h === undefined) return;
      const format = new DefaultFormatProvider(64 * 1024);

      // The pipeline: no native library, no key ring - only the protector's own DEK.
      const protector = new AesGcmPipelineDataProtector(format, KEY_VERSION, algorithm);
      let keyFile: string;
      const values: Record<string, string> = {};
      try {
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
