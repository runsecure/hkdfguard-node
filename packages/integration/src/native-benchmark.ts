import { randomBytes } from 'node:crypto';
import type { TestContext } from 'node:test';
import { AeadAlgorithm, cacheAad, EphemeralKeyStorage, type CryptoProvider, type DataProtector } from '@runsecure/hkdfguard-abstractions';
import { buildKeyRing, InvalidFormatError, type KeyRing } from '@runsecure/hkdfguard-dek';
import { NativeCryptoProviderFactory } from '@runsecure/hkdfguard-native';
import { nativeKeyFileDirectory } from '@runsecure/hkdfguard-test-support';
import { ALGORITHMS, encryptWith, newKeyFile, testService } from './nativehost.js';

/*
 * NativeCryptoProvider single-threaded - the Node counterpart of the .NET
 * NativeCryptoProviderBenchmarks: the native library's AEAD over a key file and over a native
 * ephemeral key, at 32 B, 1 KiB and 64 KiB, for both algorithms; plus the DataProtector round trip
 * (string in, "enc::v1::" value out and back) through a ring over each. Not a test: never run by
 * npm test. Needs the installed library and a provisioned service, found as the end-to-end tests
 * find them (nativehost.ts); key files also need a folder beneath the key file roots, and are left
 * out without one.
 *
 *   npm run build && node packages/integration/dist/native-benchmark.js [--sample-ms=200] [--samples=7]
 *
 * Each row is the median of the samples' time per operation, after one sample's warm-up. The
 * protector round trip is left out at 64 KiB: its value would be over the format's 4096-character
 * limit (DEFAULT_MAX_ENCRYPTED_LENGTH).
 */

const SIZES = [32, 1024, 65_536];
const PURPOSE = 'ConnectionStrings:Primary';

function option(name: string, fallback: number): number {
  const given = process.argv.find((a) => a.startsWith(`--${name}=`))?.split('=')[1];
  const value = given === undefined ? fallback : Number(given);
  if (!Number.isInteger(value) || value <= 0) throw new RangeError(`--${name} must be a positive integer.`);
  return value;
}

const SAMPLE_MS = option('sample-ms', 200);
const SAMPLES = option('samples', 7);

/** Median nanoseconds per call of `fn`, after a warm-up sample. */
function measure(fn: () => unknown): number {
  const sample = (): number => {
    const deadline = SAMPLE_MS * 1e6;
    let calls = 0;
    const start = process.hrtime.bigint();
    let elapsed = 0;
    // Batches keep the clock out of the measurement for fast calls.
    for (let batch = 1; elapsed < deadline; batch = Math.min(batch * 2, 4096)) {
      for (let i = 0; i < batch; i++) fn();
      calls += batch;
      elapsed = Number(process.hrtime.bigint() - start);
    }
    return elapsed / calls;
  };
  sample();
  const samples = Array.from({ length: SAMPLES }, sample).sort((a, b) => a - b);
  return samples[Math.floor(samples.length / 2)]!;
}

const format = (ns: number): string => (Number.isNaN(ns) ? 'over limit' : ns >= 1e6 ? `${(ns / 1e6).toFixed(2)} ms` : ns >= 1e3 ? `${(ns / 1e3).toFixed(2)} µs` : `${ns.toFixed(0)} ns`);

type Storage = 'key file' | 'native ephemeral';

interface Row { storage: Storage; algorithm: string; size: number; encrypt: number; decrypt: number; roundTrip: number }

function fitsProtector(protector: DataProtector, text: string): boolean {
  try {
    protector.encrypt(text);
    return true;
  } catch (error) {
    if (error instanceof InvalidFormatError) return false;
    throw error;
  }
}

function benchmark(storage: Storage, algorithm: AeadAlgorithm, provider: CryptoProvider, protector: DataProtector): Row[] {
  return SIZES.map((size) => {
    const template = randomBytes(size);
    const scratch = new Uint8Array(size);
    const aad = cacheAad(PURPOSE);
    const encrypted = new Uint8Array(provider.valueBufferLength(size));
    const value = encryptWith(provider, template, aad);
    const decrypted = new Uint8Array(provider.maxPlaintextLength(value.length));
    // A string of exactly `size` UTF-8 bytes. A protector's value is capped at
    // DEFAULT_MAX_ENCRYPTED_LENGTH characters, so the largest size has no round trip.
    const text = 'x'.repeat(size);
    const fits = fitsProtector(protector, text);
    const textResult = fits ? new Uint8Array(protector.maxDecryptedLength(protector.encrypt(text))) : new Uint8Array(0);
    return {
      storage,
      algorithm: Object.entries(AeadAlgorithm).find(([, number]) => number === algorithm)?.[0] ?? String(algorithm),
      size,
      // The provider zeroes what it encrypts, so each call encrypts a fresh copy.
      encrypt: measure(() => { scratch.set(template); return provider.encrypt(scratch, encrypted, aad); }),
      decrypt: measure(() => provider.decrypt(value, decrypted, aad)),
      roundTrip: fits ? measure(() => protector.decrypt(protector.encrypt(text), textResult)) : Number.NaN,
    };
  });
}

async function main(): Promise<void> {
  const cleanups: (() => unknown)[] = [];
  // nativehost's helpers take a test context: skipping ends the run, saying why.
  const context = {
    skip(reason?: string) {
      console.log(`skipped: ${reason ?? 'no reason given'}`);
    },
    after(fn: () => unknown) {
      cleanups.push(fn);
    },
  } as unknown as TestContext;

  const service = await testService(context);
  if (service === undefined) return;
  const factory = new NativeCryptoProviderFactory();
  const rows: Row[] = [];
  const closing: { close(): Promise<void> }[] = [];
  try {
    const directory = nativeKeyFileDirectory({ ...context, skip: (reason?: string) => console.log(`key files left out: ${reason}`) } as TestContext, 'hkdfguard-bench-');
    for (const algorithm of ALGORITHMS) {
      if (directory !== undefined) {
        // One key file per algorithm, as a deployment has.
        const path = await newKeyFile(directory, service);
        const provider = await factory.openKeyFile(service, path, algorithm);
        const ring: KeyRing = await buildKeyRing({ serviceName: service, cryptoProviderFactory: factory, keyFiles: { 1: path }, algorithm });
        closing.push(provider, ring);
        rows.push(...benchmark('key file', algorithm, provider, ring.createProtector(PURPOSE)));
      }
      const provider = await factory.createNativeEphemeral(service, algorithm);
      const ring: KeyRing = await buildKeyRing({
        serviceName: service, cryptoProviderFactory: factory, ephemeralKeyStorage: EphemeralKeyStorage.Native, ephemeralKeys: [1], algorithm,
      });
      closing.push(provider, ring);
      rows.push(...benchmark('native ephemeral', algorithm, provider, ring.createProtector(PURPOSE)));
    }
  } finally {
    for (const item of closing) await item.close();
    for (const cleanup of cleanups.reverse()) await cleanup();
  }

  console.log(`node ${process.version}, ${process.platform}/${process.arch}; median of ${SAMPLES} samples of ${SAMPLE_MS} ms`);
  console.table(rows.map((r) => ({
    storage: r.storage, algorithm: r.algorithm, bytes: r.size, encrypt: format(r.encrypt), decrypt: format(r.decrypt), 'protector round trip': format(r.roundTrip),
  })));
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
