import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { InvalidArgumentError, isZero } from '@runsecure/hkdfguard-abstractions';
import { NativeBinding, overlaps } from './binding.js';
import { NativeContractError, NotInstalledError, StatusError, UntrustedError } from './errors.js';
import { allowMacUserInstall, hardenProcess, hardenProcessForTests } from './hardening.js';
import { HkdfGuardNative } from './hkdfguardnative.js';
import { hostLibrary, isMacUserInstallAllowedForTesting, swapLoaderForTesting } from './host.js';
import {
  BoundNativeLibrary, HARDEN_REQUIRE_PROTECTED_SIGNATURE, NativeCapabilities, WRAPPED_MAX_LENGTH, type NativeCallResult, type NativeLibrary,
} from './library.js';
import type { LibraryHandle, NativeAddon } from './native.js';
import { linuxStatusDescriptions, macStatusDescriptions, sharedStatusDescriptions, Status, windowsStatusDescriptions } from './status.js';

const ALL = NativeCapabilities.aead | NativeCapabilities.secrets | NativeCapabilities.hardening | NativeCapabilities.wrapped;

/** One recorded call: its function, and copies of its arguments. */
interface Call { fn: string; args: unknown[] }

/**
 * A NativeLibrary that records its calls and answers as configured: `status` (OK by default) and
 * `written` (by default what the call "wrote": the bytes in `fill`, up to the output's length).
 */
class FakeLibrary implements NativeLibrary {
  path = '/fake/libhkdfguard';
  version: string | undefined = '0.9.4';
  capabilities = ALL;
  status = 0;
  written: number | undefined;
  /** Written into the output of every call; on a failure too, when scribble is set. */
  fill = Uint8Array.of(0x41, 0x42, 0x43, 0x44);
  scribble = false;
  rejectWith: Error | undefined;
  calls: Call[] = [];
  describe: (status: number) => string | undefined = () => undefined;
  harden: ((flags: number) => number) | undefined;
  hardenFlags: number[] = [];

  private answer(fn: string, args: unknown[], output: Uint8Array | undefined): NativeCallResult {
    this.calls.push({ fn, args: args.map((a) => (a instanceof Uint8Array ? Uint8Array.from(a) : a)) });
    if (output !== undefined && (this.status === 0 || this.scribble)) output.set(this.fill.subarray(0, output.length));
    return [this.status, this.written ?? Math.min(this.fill.length, output?.length ?? 0)];
  }

  private async later(fn: string, args: unknown[], output: Uint8Array): Promise<NativeCallResult> {
    if (this.rejectWith !== undefined) {
      this.calls.push({ fn, args });
      output.fill(0x5a); // as if the copy had already landed
      throw this.rejectWith;
    }
    return this.answer(fn, args, output);
  }

  encrypt(...args: [string, string, number, Uint8Array, Uint8Array, Uint8Array]): NativeCallResult { return this.answer('encrypt', args, args[5]); }
  decrypt(...args: [string, string, number, Uint8Array, Uint8Array, Uint8Array]): NativeCallResult { return this.answer('decrypt', args, args[5]); }
  encryptWrapped(...args: [string, Uint8Array, number, Uint8Array, Uint8Array, Uint8Array]): NativeCallResult { return this.answer('encryptWrapped', args, args[5]); }
  decryptWrapped(...args: [string, Uint8Array, number, Uint8Array, Uint8Array, Uint8Array]): NativeCallResult { return this.answer('decryptWrapped', args, args[5]); }
  openSecretFile(...args: [string, Uint8Array]): NativeCallResult { return this.answer('openSecretFile', args, args[1]); }
  unwrapSecret(...args: [string, string, Uint8Array, Uint8Array]): NativeCallResult { return this.answer('unwrapSecret', args, args[3]); }
  generateAndWrapDek(...args: [string, Uint8Array]): Promise<NativeCallResult> { return this.later('generateAndWrapDek', args, args[1]); }
  encryptAsync(...args: [string, string, number, Uint8Array, Uint8Array, Uint8Array]): Promise<NativeCallResult> { return this.later('encryptAsync', args, args[5]); }
  encryptWrappedAsync(...args: [string, Uint8Array, number, Uint8Array, Uint8Array, Uint8Array]): Promise<NativeCallResult> { return this.later('encryptWrappedAsync', args, args[5]); }
  async releaseWrappedKey(...args: [string, Uint8Array]): Promise<number> { return this.answer('releaseWrappedKey', args, undefined)[0]; }
  describeStatus(status: number): string | undefined { return this.describe(status); }
  hardenProcess(flags: number): number {
    this.hardenFlags.push(flags);
    return this.harden === undefined ? 0 : this.harden(flags);
  }
}

const SERVICE = 'com.example.svc';
const PATH = '/etc/hkdfguard/keys/svc/v1.key';
const PAYLOAD = Uint8Array.of(9, 8, 7, 6);
const bytes = (n: number, value = 0xaa) => new Uint8Array(n).fill(value);

/**
 * Every call of the binding, made against `library` with fresh buffers: its name, the capability
 * group it needs, the output it writes, and how to call it. Async calls are awaited.
 */
function everyCall(): { fn: string; group: number; output: Uint8Array; call: (b: NativeBinding) => Promise<NativeCallResult> }[] {
  const make = (fn: string, group: number, size: number, call: (b: NativeBinding, out: Uint8Array) => NativeCallResult | Promise<NativeCallResult>) => {
    const output = bytes(size);
    return { fn, group, output, call: async (b: NativeBinding) => call(b, output) };
  };
  return [
    make('encrypt', NativeCapabilities.aead, 41, (b, o) => b.encrypt(SERVICE, PATH, 1, bytes(3, 1), bytes(4, 2), o)),
    make('decrypt', NativeCapabilities.aead, 16, (b, o) => b.decrypt(SERVICE, PATH, 2, bytes(3, 1), bytes(40, 0x41), o)),
    make('encryptWrapped', NativeCapabilities.wrapped, 41, (b, o) => b.encryptWrapped(SERVICE, PAYLOAD, 1, bytes(3, 1), bytes(4, 2), o)),
    make('decryptWrapped', NativeCapabilities.wrapped, 16, (b, o) => b.decryptWrapped(SERVICE, PAYLOAD, 1, bytes(3, 1), bytes(40, 0x41), o)),
    make('openSecretFile', NativeCapabilities.secrets, 510, (b, o) => b.openSecretFile(PATH, o)),
    make('unwrapSecret', NativeCapabilities.secrets, 256, (b, o) => b.unwrapSecret(SERVICE, 'tls-pfx-password', bytes(100, 3), o)),
    make('generateAndWrapDek', NativeCapabilities.wrapped, WRAPPED_MAX_LENGTH, (b, o) => b.generateAndWrapDek(SERVICE, o)),
    make('encryptAsync', NativeCapabilities.aead, 41, (b, o) => b.encryptAsync(SERVICE, PATH, 1, bytes(3, 1), new Uint8Array(0), o)),
    make('encryptWrappedAsync', NativeCapabilities.wrapped, 41, (b, o) => b.encryptWrappedAsync(SERVICE, PAYLOAD, 1, bytes(3, 1), new Uint8Array(0), o)),
  ];
}

describe('NativeBinding', () => {
  it('passes every argument through unchanged, and gives back the status and count', async () => {
    const library = new FakeLibrary();
    const binding = new NativeBinding(library);
    const aad = bytes(3, 1), plaintext = bytes(4, 2), value = bytes(41);
    assert.deepEqual(binding.encrypt(SERVICE, PATH, 2, aad, plaintext, value), [0, 4]);
    assert.deepEqual(library.calls[0], { fn: 'encrypt', args: [SERVICE, PATH, 2, aad, plaintext, bytes(41)] });
    assert.deepEqual(value.subarray(0, 4), library.fill, 'straight into the caller\'s buffer');
    for (const { fn, call } of everyCall()) {
      library.calls = [];
      const [status, written] = await call(binding);
      assert.equal(status, 0, fn);
      assert.equal(written, 4, fn);
      assert.equal(library.calls.length, 1, fn);
      assert.equal(library.calls[0]!.fn, fn);
    }
    library.calls = [];
    assert.equal(await binding.releaseWrappedKey(SERVICE, PAYLOAD), 0);
    assert.deepEqual(library.calls, [{ fn: 'releaseWrappedKey', args: [SERVICE, PAYLOAD] }]);
  });

  it('passes an empty AAD for none', () => {
    const library = new FakeLibrary();
    new NativeBinding(library).encrypt(SERVICE, PATH, 1, undefined, bytes(1), bytes(41));
    new NativeBinding(library).decryptWrapped(SERVICE, PAYLOAD, 1, undefined, bytes(40), bytes(16));
    assert.deepEqual(library.calls.map((c) => (c.args[3] as Uint8Array).length), [0, 0]);
  });

  it('reports a missing group as not supported, without calling native code, and zeroes the output', async () => {
    for (const { fn, group, output, call } of everyCall()) {
      const library = new FakeLibrary();
      library.capabilities = ALL & ~group;
      assert.deepEqual(await call(new NativeBinding(library)), [Status.notSupported, 0], fn);
      assert.deepEqual(library.calls, [], fn);
      assert.ok(isZero(output), fn);
    }
    const library = new FakeLibrary();
    library.capabilities = NativeCapabilities.aead;
    assert.equal(await new NativeBinding(library).releaseWrappedKey(SERVICE, PAYLOAD), Status.notSupported);
    assert.equal(new NativeBinding(library).hardenProcess(0), Status.notSupported);
    assert.deepEqual(library.calls, []);
    assert.deepEqual(library.hardenFlags, []);
  });

  it('zeroes the output on every status but OK, whatever the library left in it', async () => {
    for (const { fn, output, call } of everyCall()) {
      const library = new FakeLibrary();
      library.status = Status.ciphertextAuthFailed;
      library.scribble = true;
      const [status] = await call(new NativeBinding(library));
      assert.equal(status, Status.ciphertextAuthFailed, fn);
      assert.ok(isZero(output), fn);
    }
  });

  it('refuses a count outside the buffer on OK, zeroing the output', async () => {
    for (const written of [-1, 1_000_000, 1.5, Number.NaN]) {
      for (const { fn, output, call } of everyCall()) {
        const library = new FakeLibrary();
        library.written = written;
        await assert.rejects(call(new NativeBinding(library)), (e: unknown) =>
          e instanceof NativeContractError && e.code === 'ERR_HKDFGUARD_NATIVE_CONTRACT' && e.message.includes('the result was discarded'), `${fn} ${written}`);
        assert.ok(isZero(output), `${fn} ${written}`);
      }
    }
  });

  it('accepts a count of exactly the buffer, and of zero', async () => {
    const library = new FakeLibrary();
    library.written = 41;
    assert.deepEqual(new NativeBinding(library).encrypt(SERVICE, PATH, 1, undefined, bytes(4), bytes(41)), [0, 41]);
    library.written = 0;
    assert.deepEqual(new NativeBinding(library).decrypt(SERVICE, PATH, 1, undefined, bytes(40), bytes(12)), [0, 0]);
  });

  it('zeroes the output when an asynchronous call fails', async () => {
    for (const { fn, output, call } of everyCall().filter((c) => ['generateAndWrapDek', 'encryptAsync', 'encryptWrappedAsync'].includes(c.fn))) {
      const library = new FakeLibrary();
      library.rejectWith = new Error('the output buffer was detached');
      await assert.rejects(call(new NativeBinding(library)), library.rejectWith, fn);
      assert.ok(isZero(output), fn);
    }
  });

  it('refuses invalid strings before any native call', () => {
    const library = new FakeLibrary();
    const binding = new NativeBinding(library);
    for (const bad of ['svc\0evil', 'a\ud800b', 7 as unknown as string, undefined as unknown as string]) {
      assert.throws(() => binding.encrypt(bad, PATH, 1, undefined, bytes(1), bytes(41)), InvalidArgumentError);
      assert.throws(() => binding.encrypt(SERVICE, bad, 1, undefined, bytes(1), bytes(41)), InvalidArgumentError);
      assert.throws(() => binding.openSecretFile(bad, bytes(510)), InvalidArgumentError);
      assert.throws(() => binding.unwrapSecret(SERVICE, bad, bytes(10), bytes(256)), InvalidArgumentError);
    }
    assert.throws(() => binding.encrypt(SERVICE, PATH, 1, undefined, bytes(1), bytes(41)) && binding.encrypt('s\0', PATH, 1, undefined, bytes(1), bytes(41)),
      { message: 'service contains a NUL character.' });
    assert.equal(library.calls.length, 1); // only the valid call above
  });

  it('refuses buffers that are not Uint8Arrays, and algorithms that are not integers', () => {
    const library = new FakeLibrary();
    const binding = new NativeBinding(library);
    assert.throws(() => binding.encrypt(SERVICE, PATH, 1, undefined, 'text' as never, bytes(41)), { message: 'plaintext must be a Uint8Array.' });
    assert.throws(() => binding.decrypt(SERVICE, PATH, 1, undefined, bytes(40), [] as never), { message: 'plaintext must be a Uint8Array.' });
    assert.throws(() => binding.encrypt(SERVICE, PATH, 1.5, undefined, bytes(1), bytes(41)), InvalidArgumentError);
    assert.throws(() => binding.encrypt(SERVICE, PATH, 2 ** 31, undefined, bytes(1), bytes(41)), InvalidArgumentError);
    assert.throws(() => binding.hardenProcess(-1), InvalidArgumentError);
    assert.deepEqual(library.calls, []);
  });

  it('refuses a view of a SharedArrayBuffer, which another thread could change during the call', () => {
    const library = new FakeLibrary();
    const binding = new NativeBinding(library);
    const shared = () => new Uint8Array(new SharedArrayBuffer(64));
    assert.throws(() => binding.encrypt(SERVICE, PATH, 1, undefined, shared().subarray(0, 1), bytes(41)),
      { message: 'plaintext must not be a view of a SharedArrayBuffer: copy it into a Uint8Array of its own.' });
    assert.throws(() => binding.encrypt(SERVICE, PATH, 1, shared().subarray(0, 3), bytes(1), bytes(41)), { message: /^aad must not be a view of a SharedArrayBuffer/ });
    assert.throws(() => binding.decrypt(SERVICE, PATH, 1, undefined, bytes(40), shared()), { message: /^plaintext must not be a view of a SharedArrayBuffer/ });
    assert.throws(() => binding.unwrapSecret(SERVICE, 'name', shared(), bytes(10)), { message: /^wrapped must not be a view of a SharedArrayBuffer/ });
    assert.deepEqual(library.calls, []);
  });

  it('refuses an output that shares memory with an input, and allows views of one buffer that do not', () => {
    const library = new FakeLibrary();
    const binding = new NativeBinding(library);
    const shared = new Uint8Array(200);
    const plaintext = shared.subarray(0, 10), value = shared.subarray(5, 46);
    assert.throws(() => binding.encrypt(SERVICE, PATH, 1, undefined, plaintext, value), { message: 'value must not share memory with plaintext.' });
    assert.throws(() => binding.encryptWrapped(SERVICE, shared.subarray(40, 50), 1, undefined, bytes(1), shared.subarray(0, 41)),
      { message: 'value must not share memory with payload.' });
    assert.throws(() => binding.decrypt(SERVICE, PATH, 1, shared.subarray(100, 110), bytes(40), shared.subarray(95, 105)),
      { message: 'plaintext must not share memory with aad.' });
    assert.throws(() => binding.unwrapSecret(SERVICE, 'name', shared.subarray(0, 100), shared.subarray(50, 150)), InvalidArgumentError);
    assert.deepEqual(library.calls, []);
    binding.encrypt(SERVICE, PATH, 1, shared.subarray(0, 3), shared.subarray(3, 13), shared.subarray(13, 54));
    assert.equal(library.calls.length, 1);
  });

  it('reports what the library reports about itself', () => {
    const library = new FakeLibrary();
    library.describe = (s) => (s === -117 ? 'tampered' : undefined);
    const binding = new NativeBinding(library);
    assert.equal(binding.capabilities, ALL);
    assert.equal(binding.libraryPath, '/fake/libhkdfguard');
    assert.equal(binding.libraryVersion, '0.9.4');
    assert.equal(binding.describe(-117), 'tampered');
    assert.equal(binding.describe(-1), undefined);
  });
});

describe('overlaps', () => {
  it('tells views that share a byte from ones that do not', () => {
    const buffer = new ArrayBuffer(16);
    const at = (offset: number, length: number) => new Uint8Array(buffer, offset, length);
    assert.equal(overlaps(at(0, 8), at(8, 8)), false);
    assert.equal(overlaps(at(0, 9), at(8, 8)), true);
    assert.equal(overlaps(at(4, 4), at(0, 16)), true);
    assert.equal(overlaps(at(4, 0), at(0, 16)), false);
    assert.equal(overlaps(new Uint8Array(4), new Uint8Array(4)), false);
  });
});

describe('BoundNativeLibrary', () => {
  /** An add-on reporting `capabilities` at bind, recording each call it gets. */
  function fakeAddon(capabilities: number): { addon: NativeAddon; calls: string[] } {
    const calls: string[] = [];
    const record = (name: string, result: unknown) => (...args: unknown[]) => { calls.push(`${name}:${args.length}`); return result; };
    const addon = {
      bind: () => capabilities,
      encrypt: record('encrypt', [0, 40]),
      decrypt: record('decrypt', [0, 0]),
      encryptWrapped: record('encryptWrapped', [0, 40]),
      decryptWrapped: record('decryptWrapped', [0, 0]),
      openSecretFile: record('openSecretFile', [0, 300]),
      unwrapSecret: record('unwrapSecret', [0, 12]),
      generateAndWrapDek: record('generateAndWrapDek', Promise.resolve([0, 284])),
      encryptAsync: record('encryptAsync', Promise.resolve([0, 40])),
      encryptWrappedAsync: record('encryptWrappedAsync', Promise.resolve([0, 40])),
      releaseWrappedKey: record('releaseWrappedKey', Promise.resolve([Status.payloadMalformed, 0])),
      hardenProcess: (_library: LibraryHandle, flags: number) => { calls.push(`hardenProcess:${flags}`); return flags === 0 ? 0 : Status.processHardeningFailed; },
    } as unknown as NativeAddon;
    return { addon, calls };
  }
  const handle = {} as LibraryHandle;

  it('refuses a library that exports none of the HkdfGuard functions', () => {
    const { addon } = fakeAddon(NativeCapabilities.none);
    assert.throws(() => BoundNativeLibrary.bind(addon, handle, '/lib/x', undefined, linuxStatusDescriptions),
      (e: unknown) => e instanceof UntrustedError && e.message.includes('not the HkdfGuard native library'));
  });

  it('records the groups, path and version, and passes every call to the add-on with its handle', async () => {
    const { addon, calls } = fakeAddon(NativeCapabilities.aead | NativeCapabilities.hardening);
    const library = BoundNativeLibrary.bind(addon, handle, '/lib/x', '0.9.4', windowsStatusDescriptions);
    assert.equal(library.capabilities, NativeCapabilities.aead | NativeCapabilities.hardening);
    assert.equal(library.path, '/lib/x');
    assert.equal(library.version, '0.9.4');
    const b = new Uint8Array(1);
    library.encrypt('s', 'p', 1, b, b, b);
    library.decrypt('s', 'p', 1, b, b, b);
    library.encryptWrapped('s', b, 1, b, b, b);
    library.decryptWrapped('s', b, 1, b, b, b);
    library.openSecretFile('p', b);
    library.unwrapSecret('s', 'n', b, b);
    assert.deepEqual(await library.generateAndWrapDek('s', b), [0, 284]);
    await library.encryptAsync('s', 'p', 1, b, b, b);
    await library.encryptWrappedAsync('s', b, 1, b, b, b);
    assert.equal(await library.releaseWrappedKey('s', b), Status.payloadMalformed);
    assert.deepEqual(calls, ['encrypt:7', 'decrypt:7', 'encryptWrapped:7', 'decryptWrapped:7', 'openSecretFile:3', 'unwrapSecret:5',
      'generateAndWrapDek:3', 'encryptAsync:7', 'encryptWrappedAsync:7', 'releaseWrappedKey:3']);
    assert.equal(library.describeStatus(Status.kekAccessDenied), windowsStatusDescriptions.get(Status.kekAccessDenied));
  });

  it('passes the hardening flags through and returns the status', () => {
    const { addon, calls } = fakeAddon(ALL);
    const library = BoundNativeLibrary.bind(addon, handle, '/lib/x', '0.9.4', windowsStatusDescriptions);
    assert.equal(library.hardenProcess(0), 0);
    assert.equal(library.hardenProcess(HARDEN_REQUIRE_PROTECTED_SIGNATURE), Status.processHardeningFailed);
    assert.deepEqual(calls, ['hardenProcess:0', 'hardenProcess:1']);
    assert.throws(() => hardenProcessForTests({ requireProtectedSignature: true }, library), { message: /status -20 \(process hardening failed: .*access lists/ });
  });
});

describe('HkdfGuardNative', () => {
  it("has the header's constants", () => {
    assert.equal(HkdfGuardNative.AEAD_OVERHEAD, 28);
    assert.equal(HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH, 1_610_612_705);
    assert.equal(HkdfGuardNative.SECRET_MAX_LENGTH, 256);
    assert.equal(HkdfGuardNative.SECRET_NAME_MAX_LENGTH, 64);
    assert.equal(HkdfGuardNative.SECRET_WRAPPED_MAX_LENGTH, 510);
    assert.equal(HkdfGuardNative.WRAPPED_MAX_LENGTH, 284);
    // HKDFGUARD_AEAD_VALUE_LEN(n) = 4 * ((n + 28 + 2) / 3)
    for (const n of [0, 1, 2, 3, 100, 1000]) assert.equal(HkdfGuardNative.aeadValueLength(n), 4 * Math.floor((n + 30) / 3), String(n));
    assert.equal(HkdfGuardNative.aeadValueLength(0), 40);
    // The largest plaintext's value, with its NUL, still fits an int.
    assert.ok(HkdfGuardNative.aeadValueLength(HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH) + 1 <= 2 ** 31 - 1);
  });

  it('calls the host library, loading it once, through the rules', async () => {
    let loads = 0;
    const library = new FakeLibrary();
    library.describe = (s) => (s === -5 ? 'crypto' : undefined);
    const restore = swapLoaderForTesting(() => { loads++; return library; });
    try {
      assert.equal(HkdfGuardNative.capabilities, ALL);
      assert.equal(HkdfGuardNative.libraryPath, library.path);
      assert.equal(HkdfGuardNative.libraryVersion, '0.9.4');
      assert.equal(HkdfGuardNative.describe(-5), 'crypto');
      const value = bytes(41);
      assert.deepEqual(HkdfGuardNative.encrypt(SERVICE, PATH, 1, undefined, bytes(2), value), [0, 4]);
      assert.deepEqual(HkdfGuardNative.decrypt(SERVICE, PATH, 1, undefined, bytes(40), bytes(12)), [0, 4]);
      assert.deepEqual(HkdfGuardNative.encryptWrapped(SERVICE, PAYLOAD, 1, undefined, bytes(2), bytes(41)), [0, 4]);
      assert.deepEqual(HkdfGuardNative.decryptWrapped(SERVICE, PAYLOAD, 1, undefined, bytes(40), bytes(12)), [0, 4]);
      assert.deepEqual(await HkdfGuardNative.encryptAsync(SERVICE, PATH, 1, undefined, bytes(0), bytes(41)), [0, 4]);
      assert.deepEqual(await HkdfGuardNative.encryptWrappedAsync(SERVICE, PAYLOAD, 1, undefined, bytes(0), bytes(41)), [0, 4]);
      assert.deepEqual(await HkdfGuardNative.generateAndWrapDek(SERVICE, bytes(WRAPPED_MAX_LENGTH)), [0, 4]);
      assert.equal(await HkdfGuardNative.releaseWrappedKey(SERVICE, PAYLOAD), 0);
      assert.deepEqual(HkdfGuardNative.openSecretFile(PATH, bytes(510)), [0, 4]);
      assert.deepEqual(HkdfGuardNative.unwrapSecret(SERVICE, 'name', bytes(10), bytes(256)), [0, 4]);
      assert.throws(() => HkdfGuardNative.encrypt('bad\0', PATH, 1, undefined, bytes(2), value), InvalidArgumentError);
      assert.equal(loads, 1);
      assert.equal(library.calls.length, 10);
    } finally {
      restore();
    }
  });
});

describe('hardenProcess', () => {
  it('succeeds when the library reports 0, passing no flags by default', () => {
    const library = new FakeLibrary();
    hardenProcessForTests(undefined, library);
    hardenProcessForTests({}, library);
    hardenProcessForTests({ requireProtectedSignature: false }, library);
    hardenProcessForTests({ requireProtectedSignature: undefined }, library);
    assert.deepEqual(library.hardenFlags, [0, 0, 0, 0]);
  });

  it('passes the native flag for requireProtectedSignature', () => {
    const library = new FakeLibrary();
    hardenProcessForTests({ requireProtectedSignature: true }, library);
    assert.deepEqual(library.hardenFlags, [HARDEN_REQUIRE_PROTECTED_SIGNATURE]);
    assert.equal(HARDEN_REQUIRE_PROTECTED_SIGNATURE, 0x1); // HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE, the same bit on every platform
  });

  it('refuses an unknown or invalid option before loading or calling the native library', () => {
    let loads = 0;
    const restore = swapLoaderForTesting(() => { loads++; return new FakeLibrary(); });
    try {
      const library = new FakeLibrary();
      const invalid: unknown[] = [
        { requireProtectedSignatures: true }, { requireProtectedSignature: true, strict: true }, { requireProtectedSignature: 'yes' },
        { requireProtectedSignature: 1 }, { requireProtectedSignature: null }, null, [], 1, 'strict', true,
      ];
      for (const options of invalid) {
        assert.throws(() => hardenProcessForTests(options as never, library), InvalidArgumentError, JSON.stringify(options));
        assert.throws(() => hardenProcess(options as never), InvalidArgumentError, JSON.stringify(options));
      }
      assert.throws(() => hardenProcess({ strict: true } as never), { message: "Unknown process hardening option 'strict'." });
      assert.deepEqual(library.hardenFlags, []);
      assert.equal(loads, 0);
    } finally {
      restore();
    }
  });

  it('allows the macOS per-user install only before the library is loaded, and never by default', () => {
    const restore = swapLoaderForTesting(() => new FakeLibrary());
    try {
      assert.equal(isMacUserInstallAllowedForTesting(), false);
      allowMacUserInstall();
      allowMacUserInstall(); // again: nothing more
      assert.equal(isMacUserInstallAllowedForTesting(), true);
      hostLibrary();
      allowMacUserInstall(); // loaded, but already allowed: it changes nothing, so it is no error
    } finally {
      restore();
    }
    const again = swapLoaderForTesting(() => new FakeLibrary());
    try {
      hostLibrary(); // loaded without it
      if (process.platform === 'darwin') {
        assert.throws(() => allowMacUserInstall(), (e: unknown) => (e as { code?: string }).code === 'ERR_HKDFGUARD_INVALID_STATE'
          && (e as Error).message.includes('before the library is first used'));
      } else {
        // No per-user install here, so the call changes nothing, and is never refused.
        allowMacUserInstall();
        allowMacUserInstall();
      }
      assert.equal(isMacUserInstallAllowedForTesting(), false);
    } finally {
      again();
    }
  });

  it('loads the host library when none is given', () => {
    const library = new FakeLibrary();
    const restore = swapLoaderForTesting(() => library);
    try {
      hardenProcess();
      hardenProcess({ requireProtectedSignature: true });
      assert.deepEqual(library.hardenFlags, [0, HARDEN_REQUIRE_PROTECTED_SIGNATURE]);
    } finally {
      restore();
    }
  });

  it('names a failure and its meaning, or just the status', () => {
    const library = new FakeLibrary();
    library.harden = () => -20;
    library.describe = () => 'process hardening failed';
    assert.throws(() => hardenProcessForTests({}, library), (e: unknown) => e instanceof StatusError && e.status === Status.processHardeningFailed
      && e.operation === 'process hardening' && e.service === undefined
      && e.message === 'Native process hardening failed with status -20 (process hardening failed).');
    const unknown = new FakeLibrary();
    unknown.harden = () => -99;
    assert.throws(() => hardenProcessForTests({ requireProtectedSignature: true }, unknown), (e: unknown) => e instanceof StatusError && e.message.endsWith('status -99.'));
  });

  it("describes a hardening failure in each platform's own terms", () => {
    for (const [table, hint] of [[windowsStatusDescriptions, 'access lists'], [linuxStatusDescriptions, 'ptrace'], [macStatusDescriptions, 'Hardened Runtime']] as const) {
      assert.ok(table.get(Status.processHardeningFailed)!.includes(hint), hint);
    }
  });
});

describe('hostLibrary', () => {
  it('loads once and returns the same binding every time', () => {
    let loads = 0;
    const library = new FakeLibrary();
    const restore = swapLoaderForTesting(() => { loads++; return library; });
    try {
      assert.equal(hostLibrary(), library);
      assert.equal(hostLibrary(), library);
      assert.equal(loads, 1);
    } finally {
      restore();
    }
  });

  it('does not cache a failure, and classifies an unexpected one as untrusted', () => {
    let attempts = 0;
    const library = new FakeLibrary();
    let restore = swapLoaderForTesting(() => {
      if (++attempts === 1) throw new NotInstalledError('not yet');
      return library;
    });
    try {
      assert.throws(() => hostLibrary(), NotInstalledError);
      assert.equal(hostLibrary(), library);
    } finally {
      restore();
    }

    const cause = new Error("lstat('/usr') failed with errno 13");
    restore = swapLoaderForTesting(() => { throw cause; });
    try {
      assert.throws(() => hostLibrary(), (e: unknown) => e instanceof UntrustedError && e.cause === cause);
      assert.throws(() => HkdfGuardNative.capabilities, UntrustedError);
    } finally {
      restore();
    }
  });
});

describe('status codes', () => {
  // HKDFGUARD_OK and HKDFGUARD_ERR_*, as every platform's hkdfguard.h defines them.
  const header: Record<keyof typeof Status, number> = {
    ok: 0, invalidArgument: -1, bufferTooSmall: -2, providerUnavailable: -3, providerError: -4, cryptoError: -5, internalError: -6,
    invalidServiceName: -8, policyInvalid: -9, payloadMalformed: -10, payloadAuthFailed: -11, payloadUnsupported: -12, payloadVersionRefused: -13,
    kekFingerprintMismatch: -16, kekNotFound: -17, kekAccessDenied: -18, kekInvalid: -19, processHardeningFailed: -20,
    fileNotFound: -32, fileAccessDenied: -33, fileIo: -34, fileTooShort: -35, fileTooLong: -36, filePlaintextKey: -37, fileMalformed: -38, fileUntrusted: -39, fileOutsideRoots: -40,
    winGroupInvalid: -64,
    linuxGroupInvalid: -80,
    macAccessControlCreationFailed: -96, macKeyGenerationFailed: -97, macKeychainWriteFailed: -98, macKekVerificationFailed: -99, macKeychainReadFailed: -100,
    sessionSuspended: -112, sessionLimitReached: -113, encryptionLimitReached: -114, algorithmUnsupported: -115, ciphertextMalformed: -116,
    ciphertextAuthFailed: -117, memoryProtectionFailed: -118, keyRotationRequired: -119, payloadExpired: -120,
    notSupported: -2147483648,
  };
  const defined = Object.values(header).filter((s) => s !== 0);
  const reserved = [-7, -14, -15, ...Array.from({ length: 11 }, (_, i) => -21 - i), ...Array.from({ length: 23 }, (_, i) => -41 - i),
    -65, -79, -81, -95, -101, -111, -121, -127, 0, 1, -1000];
  const tables: [string, ReadonlyMap<number, string>][] = [
    ['shared', sharedStatusDescriptions], ['Windows', windowsStatusDescriptions], ['Linux', linuxStatusDescriptions], ['macOS', macStatusDescriptions],
  ];

  it('are the header values', () => {
    assert.deepEqual({ ...Status }, header);
    assert.equal(Status.notSupported, -(2 ** 31)); // .NET's int.MinValue: no native code returns it
  });

  it('are each described on every platform, and no reserved code is', () => {
    for (const [name, table] of tables) {
      for (const status of defined) assert.ok((table.get(status) ?? '') !== '', `${name} ${status}`);
      for (const status of reserved) assert.equal(table.get(status), undefined, `${name} ${status}`);
      assert.equal(table.size, defined.length, name);
    }
  });

  it('share their meanings, each platform adding only its own hints', () => {
    const hinted = (table: ReadonlyMap<number, string>) => defined.filter((s) => table.get(s) !== sharedStatusDescriptions.get(s));
    assert.deepEqual(hinted(windowsStatusDescriptions), [Status.providerUnavailable, Status.providerError, Status.policyInvalid, Status.payloadVersionRefused, Status.kekNotFound, Status.kekAccessDenied, Status.kekInvalid, Status.processHardeningFailed, Status.fileOutsideRoots]);
    assert.deepEqual(hinted(linuxStatusDescriptions), [Status.providerUnavailable, Status.providerError, Status.policyInvalid, Status.kekFingerprintMismatch, Status.processHardeningFailed, Status.fileOutsideRoots]);
    assert.deepEqual(hinted(macStatusDescriptions), [Status.providerUnavailable, Status.payloadAuthFailed, Status.payloadUnsupported, Status.kekNotFound, Status.kekAccessDenied, Status.kekInvalid, Status.processHardeningFailed, Status.fileOutsideRoots]);

    const kekAccessDenied = windowsStatusDescriptions.get(Status.kekAccessDenied)!;
    assert.ok(kekAccessDenied.includes('not authorized') && kekAccessDenied.includes('HkdfGuardUsers') && kekAccessDenied.includes('KeyUseGroups'));
    assert.ok(windowsStatusDescriptions.get(Status.policyInvalid)!.includes('HKLM\\Software\\Policies\\HkdfGuard'));
    assert.ok(windowsStatusDescriptions.get(Status.kekNotFound)!.includes('run hkdfguard provision'));
    assert.ok(windowsStatusDescriptions.get(Status.payloadVersionRefused)!.includes('ClassicalMode'));
    assert.ok(windowsStatusDescriptions.get(Status.providerUnavailable)!.includes('ClassicalMode'));
    assert.ok(linuxStatusDescriptions.get(Status.policyInvalid)!.includes('/etc/hkdfguard/policy.toml'));
    assert.ok(linuxStatusDescriptions.get(Status.kekNotFound)!.includes('run hkdfguard provision'));
    assert.ok(linuxStatusDescriptions.get(Status.kekFingerprintMismatch)!.includes('different KEK'));
    assert.ok(macStatusDescriptions.get(Status.kekAccessDenied)!.includes('keychain'));
    assert.ok(macStatusDescriptions.get(Status.providerUnavailable)!.includes('Secure Enclave'));
    assert.ok(macStatusDescriptions.get(Status.kekNotFound)!.includes('hkdfguard provision'));
    assert.ok(macStatusDescriptions.get(Status.payloadUnsupported)!.includes('RequirePostQuantum'));
    assert.ok(sharedStatusDescriptions.get(Status.filePlaintextKey)!.includes('UNWRAPPED'));
    assert.ok(windowsStatusDescriptions.get(Status.fileOutsideRoots)!.includes('KeyRootPaths'));
    assert.ok(linuxStatusDescriptions.get(Status.fileOutsideRoots)!.includes('[key_files] roots'));
    assert.ok(macStatusDescriptions.get(Status.fileOutsideRoots)!.includes('KeyFileRoots'));
    for (const status of [Status.fileTooShort, Status.fileMalformed, Status.payloadMalformed]) {
      assert.ok(sharedStatusDescriptions.get(status)!.includes('must be wrapped again'), String(status));
    }
    assert.ok(sharedStatusDescriptions.get(Status.notSupported)!.includes('0.9.4'));
  });
});

