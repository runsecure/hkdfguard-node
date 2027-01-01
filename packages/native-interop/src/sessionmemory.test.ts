import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { WorkingSetError } from './errors.js';
import { nativeAddon, type NativeAddon } from './native.js';
import { NativeSessionMemory, reserveWorkingSet } from './sessionmemory.js';

/*
 * NativeSessionMemory: the sizing and the working-set calls against a fake add-on everywhere, and on
 * Windows against this very process.
 */

const KIB = 1024n;
const MIN_ENABLE = 0x1, MIN_DISABLE = 0x2, MAX_ENABLE = 0x4, MAX_DISABLE = 0x8;
const ERROR_PRIVILEGE_NOT_HELD = 1314;

/**
 * The add-on's workingSetSize and setWorkingSetSize over a scripted working set, refusing, as
 * Windows does, a minimum above the maximum.
 */
class FakeWorkingSet {
  sets: [bigint, bigint, number][] = [];
  getCalls = 0;

  constructor(
    public minimum = 200n * KIB,
    public maximum = 1380n * KIB,
    public flags = 0,
    readonly options: { getFails?: boolean; setFailsOn?: number } = {},
  ) {}

  addon(): () => NativeAddon {
    const fake = {
      workingSetSize: (): [bigint, bigint, number] | number => {
        this.getCalls++;
        return this.options.getFails ? ERROR_PRIVILEGE_NOT_HELD : [this.minimum, this.maximum, this.flags];
      },
      setWorkingSetSize: (minimum: bigint, maximum: bigint, flags: number): number => {
        this.sets.push([minimum, maximum, flags]);
        if (this.sets.length === this.options.setFailsOn || minimum > maximum) return ERROR_PRIVILEGE_NOT_HELD;
        this.minimum = minimum;
        this.maximum = maximum;
        this.flags = flags;
        return 0;
      },
    };
    return () => fake as unknown as NativeAddon;
  }
}

const bytes = (sessions: number) => BigInt(NativeSessionMemory.bytesFor(sessions));

describe('NativeSessionMemory', () => {
  it('a session locks 28 KiB, and the process 4 KiB once', () => {
    assert.equal(NativeSessionMemory.bytesFor(1), 32 * 1024);
    assert.equal(NativeSessionMemory.bytesFor(8), 228 * 1024); // the admin guide's default
    assert.equal(NativeSessionMemory.bytesFor(64), 1796 * 1024); // the admin guide's ceiling for SessionMaxSessions
    assert.equal(NativeSessionMemory.MAX_SESSIONS, 320);
  });

  for (const sessions of [0, -1, 64 + 256 + 1]) {
    it(`refuses ${sessions} sessions, outside the policy ceilings`, () => {
      const fake = new FakeWorkingSet();
      assert.throws(() => reserveWorkingSet(sessions, 'win32', fake.addon()),
        (error: unknown) => error instanceof InvalidArgumentError && /sessions must be 1 to 320/.test(error.message));
      assert.equal(fake.getCalls, 0);
    });
  }

  for (const sessions of [true, 8.5, '8', null, undefined, NaN, Infinity, 8n]) {
    it(`refuses a session count that isn't a whole number: ${String(sessions)}`, () => {
      const fake = new FakeWorkingSet();
      assert.throws(() => reserveWorkingSet(sessions as number, 'win32', fake.addon()), InvalidArgumentError);
      assert.equal(fake.getCalls, 0);
    });
  }

  it('raises the maximum first, then the minimum, both soft', () => {
    const fake = new FakeWorkingSet(200n * KIB, 210n * KIB); // a maximum the raised minimum would pass
    reserveWorkingSet(8, 'win32', fake.addon());

    const more = bytes(8);
    assert.deepEqual(fake.sets, [
      [200n * KIB, 210n * KIB + more, MIN_DISABLE | MAX_DISABLE],
      [200n * KIB + more, 210n * KIB + more, MIN_DISABLE | MAX_DISABLE],
    ]);
    assert.deepEqual([fake.minimum, fake.maximum], [200n * KIB + more, 210n * KIB + more]);
  });

  for (const [reported, kept, why] of [
    [0, MIN_DISABLE | MAX_DISABLE, "neither reported: Windows' soft default"],
    [MIN_DISABLE | MAX_DISABLE, MIN_DISABLE | MAX_DISABLE, 'both soft'],
    [MIN_DISABLE | MAX_ENABLE, MIN_DISABLE | MAX_ENABLE, 'a hard maximum the process or its job set'],
    [MIN_ENABLE | MAX_ENABLE, MIN_ENABLE | MAX_ENABLE, 'both hard'],
    [MIN_ENABLE | MIN_DISABLE | MAX_ENABLE, MIN_DISABLE | MAX_ENABLE, 'both bits for one limit: soft'],
  ] as const) {
    it(`keeps each limit hard or soft as it was: ${why}`, () => {
      const fake = new FakeWorkingSet(200n * KIB, 1380n * KIB, reported);
      reserveWorkingSet(8, 'win32', fake.addon());
      assert.deepEqual(fake.sets.map(([, , flags]) => flags), [kept, kept]);
    });
  }

  it('adds each call to what earlier calls reserved', () => {
    const fake = new FakeWorkingSet();
    reserveWorkingSet(8, 'win32', fake.addon());
    reserveWorkingSet(2, 'win32', fake.addon());
    assert.equal(fake.minimum, 200n * KIB + bytes(8) + bytes(2));
    assert.equal(fake.maximum, 1380n * KIB + bytes(8) + bytes(2));
  });

  for (const platform of ['linux', 'darwin'] as const) {
    it(`does nothing on ${platform}, without loading the add-on`, () => {
      reserveWorkingSet(8, platform, () => assert.fail('the add-on was loaded'));
    });
  }

  it('still checks the count off Windows', () => {
    assert.throws(() => reserveWorkingSet(0, 'linux', () => assert.fail('the add-on was loaded')), InvalidArgumentError);
  });

  it("throws WorkingSetError, setting nothing, when the working set can't be read", () => {
    const fake = new FakeWorkingSet(200n * KIB, 1380n * KIB, 0, { getFails: true });
    assert.throws(() => reserveWorkingSet(8, 'win32', fake.addon()), (error: unknown) =>
      error instanceof WorkingSetError
      && error.code === 'ERR_HKDFGUARD_NATIVE_WORKING_SET'
      && error.operation === 'GetProcessWorkingSetSizeEx'
      && error.windowsError === ERROR_PRIVILEGE_NOT_HELD
      && error.message === "GetProcessWorkingSetSizeEx could not raise the working set for the native library's locked session memory: Windows error 1314.");
    assert.deepEqual(fake.sets, []);
  });

  it('changes nothing when the maximum is refused', () => {
    const fake = new FakeWorkingSet(200n * KIB, 1380n * KIB, 0, { setFailsOn: 1 });
    assert.throws(() => reserveWorkingSet(8, 'win32', fake.addon()),
      (error: unknown) => error instanceof WorkingSetError && error.operation === 'SetProcessWorkingSetSizeEx');
    assert.equal(fake.sets.length, 1);
    assert.deepEqual([fake.minimum, fake.maximum], [200n * KIB, 1380n * KIB]);
  });

  it('puts the maximum and its flags back when the minimum is refused', () => {
    const fake = new FakeWorkingSet(200n * KIB, 1380n * KIB, 0, { setFailsOn: 2 });
    assert.throws(() => reserveWorkingSet(8, 'win32', fake.addon()),
      (error: unknown) => error instanceof WorkingSetError && error.operation === 'SetProcessWorkingSetSizeEx');
    assert.equal(fake.sets.length, 3);
    assert.deepEqual([fake.minimum, fake.maximum, fake.flags], [200n * KIB, 1380n * KIB, 0]);
  });

  it('works in sizes past 2^53 without losing precision', () => {
    const big = 2n ** 60n;
    const fake = new FakeWorkingSet(big, big + 1n);
    reserveWorkingSet(1, 'win32', fake.addon());
    assert.deepEqual([fake.minimum, fake.maximum], [big + bytes(1), big + 1n + bytes(1)]);
  });

  it("on Windows, raises this process's working set", (t) => {
    if (process.platform !== 'win32') {
      t.skip('Windows only');
      return;
    }
    const native = nativeAddon();
    const read = (): [bigint, bigint, number] => {
      const current = native.workingSetSize!();
      assert.notEqual(typeof current, 'number', `GetProcessWorkingSetSizeEx failed: ${String(current)}`);
      return current as [bigint, bigint, number];
    };
    const before = read();
    NativeSessionMemory.reserve(1);
    const after = read();
    assert.deepEqual(after.slice(0, 2), [before[0] + bytes(1), before[1] + bytes(1)]);
    assert.equal(after[2] & (MIN_DISABLE | MAX_DISABLE), MIN_DISABLE | MAX_DISABLE);
  });

  it('is exported from the package', async () => {
    const index = await import('./index.js');
    assert.equal(index.NativeSessionMemory, NativeSessionMemory);
    assert.equal(index.WorkingSetError, WorkingSetError);
  });
});
