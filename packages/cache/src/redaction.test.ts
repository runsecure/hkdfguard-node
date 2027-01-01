import { strict as assert } from 'node:assert';
import { inspect } from 'node:util';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { HkdfGuardTelemetry, type Logger } from '@runsecure/hkdfguard-diagnostics';
import { KeyRing } from '@runsecure/hkdfguard-dek';
import { capturingLogger, RecordingKey, useSpanRecorder } from '@runsecure/hkdfguard-test-support';
import { cacheEntriesForTests, ProtectedCache, ReadOnlyProtectedCache } from './cache.js';
import { ProtectedCacheCollection } from './collection.js';
import { RemoteSecretCache, SecretNameMatching } from './remote.js';

// With sensitive logging off, no failure's log entry or span names a secret; the error thrown does.

const utf8 = (s: string) => new TextEncoder().encode(s);

function ringWithKey(): KeyRing {
  const ring = new KeyRing();
  ring.add(1, new RecordingKey());
  return ring;
}

/** A remote cache whose every fetch fails quoting what `quote` makes of the name. */
class FailingCache extends RemoteSecretCache {
  constructor(logger: Logger | undefined, readonly quote: (name: string) => string) {
    super(ringWithKey(), SecretNameMatching.exact, logger);
  }

  protected override isValidName(): boolean {
    return true;
  }

  protected override async fetch(name: string): Promise<void> {
    throw new Error(`the store failed for ${this.quote(name)}`, { cause: new Error(name) });
  }
}

describe('failures with sensitive logging off', () => {
  let recorder: ReturnType<typeof useSpanRecorder>;
  let log: ReturnType<typeof capturingLogger>;
  beforeEach(() => { recorder = useSpanRecorder(); log = capturingLogger(); });
  afterEach(async () => { HkdfGuardTelemetry.root.enableSensitiveLogging = false; await recorder.dispose(); });

  const shown = () => inspect([log.entries, recorder.spans().map((s) => [s.name, s.status, s.attributes, s.events])], { depth: 12, showHidden: true });
  function assertHidden(name: RegExp, entries: number): void {
    assert.equal(log.withEventId(2).length, entries);
    assert.match(shown(), /\[redacted\]/);
    assert.doesNotMatch(shown(), name);
  }

  it('a duplicate add', () => {
    const cache = new ProtectedCache(ringWithKey(), { logger: log.logger });
    cache.add('Db-Password', utf8('a'));
    assert.throws(() => cache.add('db-password', utf8('b')), /'db-password'/);
    assertHidden(/db-password/i, 1);
  });

  it('a stored value that fails to decrypt', async () => {
    const ring = new KeyRing();
    ring.add(1, new RecordingKey());
    const cache = new ProtectedCache(ring, { logger: log.logger });
    cache.add('Db-Password', utf8('a'));
    const entry = cacheEntriesForTests(cache).get('DB-PASSWORD')!;
    // Under a key version the ring never had.
    cacheEntriesForTests(cache).set('DB-PASSWORD', { ...entry, keyVersion: 9 });
    await assert.rejects(cache.decrypt('db-password', new Uint8Array(8)));
    assert.equal(log.withEventId(2).length, 1);
    assert.doesNotMatch(shown(), /db-password/i);
  });

  it('a value that fails to re-encrypt', () => {
    const ring = new KeyRing();
    const key = new RecordingKey();
    ring.add(1, key);
    const cache = new ProtectedCache(ring, { logger: log.logger });
    cache.add('db-password', utf8('a'));
    key.decrypt = () => { throw new Error('cannot open DB-PASSWORD'); };
    ring.add(2, new RecordingKey());
    assert.equal(cacheEntriesForTests(cache).get('DB-PASSWORD')?.keyVersion, 1);
    assertHidden(/db-password/i, 1);
  });

  it("a source's failure", async () => {
    const cache = new ReadOnlyProtectedCache(ringWithKey(), { fetch: async (name) => { throw new Error(`no ${name}`); } }, { logger: log.logger });
    await assert.rejects(cache.decrypt('db-password', new Uint8Array(8)), /no db-password/);
    assertHidden(/db-password/i, 1);
  });

  for (const [how, quote] of [
    ['as written', (name: string) => name],
    ['in a URL', (name: string) => `https://store/v1/${encodeURIComponent(name)}?x=1`],
    ['in JSON', (name: string) => `{"id":"${name.replaceAll('/', '\\/')}"}`],
  ] as const) {
    it(`a fetch of a secret and its key, quoted ${how}, also through a collection`, async () => {
      const collection = new ProtectedCacheCollection(new FailingCache(log.logger, quote));
      await assert.rejects(collection.decrypt('Team/Orders#Api-Key', new Uint8Array(8)), /the store failed for .*Orders/);
      assertHidden(/orders|api-key/i, 1);
      assert.equal(recorder.spans().filter((s) => s.events.length > 0).length, 3); // populate, the cache's decrypt, the collection's
    });
  }

  it('are whole with it on', async () => {
    HkdfGuardTelemetry.root.enableSensitiveLogging = true;
    await assert.rejects(new FailingCache(log.logger, (name) => name).decrypt('orders', new Uint8Array(8)));
    assert.match(String((log.withEventId(2)[0]!.attributes['error'] as Error).message), /failed for orders/);
  });
});
