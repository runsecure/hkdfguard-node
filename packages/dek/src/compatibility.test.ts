import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { configurationAad, configurationPurpose } from '@runsecure/hkdfguard-abstractions';
import { TestProvider } from '@runsecure/hkdfguard-test-support';
import { DEFAULT_MAX_ENCRYPTED_LENGTH, DefaultFormatProvider } from './format.js';
import { DataEncryptionKey } from './key.js';
import { KeyRing } from './keyring.js';

/**
 * The compatibility corpora (hkdfguard-dotnet docs/specs/native-integration-v1.md §14.3): values
 * written before the native value-form change, by this port (corpus-node-0.9.2.json, generated
 * from commit 4613951 and never edited) and by .NET (corpus-dotnet-0.9.2.json, copied unchanged
 * from hkdfguard-dotnet). Every value must read back to its plaintext through a ring holding the
 * corpus DEK: pipeline values through the protector bound to configurationPurpose(key), which is
 * what encrypted configuration reads them with; protector values through createProtector(name).
 * The files, in testdata/compatibility, hold made-up plaintexts and no real credential, and are never edited. When the API changes, this test changes with it and the values stay.
 */

interface CorpusEntry {
  kind: 'pipeline' | 'protector';
  keyVersion: number;
  name: string;
  aad: string;
  plaintext: string;
  plaintextBase64: string;
  value: string;
}

interface Corpus {
  description: string;
  source: { repository: string; commit: string; generatedAt: string; writers: string };
  algorithm: string;
  dek: string;
  entries: CorpusEntry[];
}

const corpusDirectory = join(__dirname, '..', 'testdata', 'compatibility');
const load = (file: string): Corpus => JSON.parse(readFileSync(join(corpusDirectory, file), 'utf8')) as Corpus;

function ringFor(corpus: Corpus, version: number): KeyRing {
  const provider = new TestProvider();
  provider.key.set(Buffer.from(corpus.dek, 'base64'));
  const ring = new KeyRing(new DefaultFormatProvider());
  ring.add(version, new DataEncryptionKey(provider));
  return ring;
}

for (const [file, repository] of [['corpus-node-0.9.2.json', 'hkdfguard-node'], ['corpus-dotnet-0.9.2.json', 'hkdfguard-dotnet']] as const) {
  describe(`compatibility corpus ${file}`, () => {
    const corpus = load(file);

    it('covers both writers, the empty plaintext and the format limit', () => {
      assert.equal(corpus.source.repository, repository);
      assert.equal(corpus.algorithm, 'Aes256Gcm');
      assert.equal(Buffer.from(corpus.dek, 'base64').length, 32);
      assert.match(corpus.source.commit, /^[0-9a-f]{40}$/);
      assert.ok(corpus.entries.some((e) => e.kind === 'pipeline'));
      assert.ok(corpus.entries.some((e) => e.kind === 'protector'));
      assert.ok(corpus.entries.some((e) => e.plaintext.length === 0));
      // At the default limit: one more base64 block (4 characters) would pass it.
      assert.ok(corpus.entries.some((e) => e.value.length <= DEFAULT_MAX_ENCRYPTED_LENGTH
        && e.value.length + 4 > DEFAULT_MAX_ENCRYPTED_LENGTH));
    });

    corpus.entries.forEach((entry, index) => {
      it(`entry ${index} (${entry.kind}, ${entry.plaintextBase64.length} base64 chars) records its writer's AAD`, () => {
        const expected = entry.kind === 'pipeline' ? configurationAad(entry.name) : Buffer.from(entry.name, 'utf8');
        assert.deepEqual(Buffer.from(entry.aad, 'base64'), Buffer.from(expected));
        assert.equal(Buffer.from(entry.plaintextBase64, 'base64').toString('utf8'), entry.plaintext);
        assert.ok(entry.value.startsWith(`enc::v${entry.keyVersion}::`));
      });

      it(`entry ${index} (${entry.kind}, ${entry.plaintextBase64.length} base64 chars) decrypts to its plaintext`, () => {
        const ring = ringFor(corpus, entry.keyVersion);
        const protector = ring.createProtector(entry.kind === 'pipeline' ? configurationPurpose(entry.name) : entry.name);
        const result = new Uint8Array(protector.maxDecryptedLength(entry.value));
        const written = protector.decrypt(entry.value, result);
        assert.deepEqual(Buffer.from(result.subarray(0, written)), Buffer.from(entry.plaintextBase64, 'base64'));
      });
    });
  });
}
