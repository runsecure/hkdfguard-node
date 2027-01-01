import { strict as assert } from 'node:assert';
import { inspect } from 'node:util';
import { it } from 'node:test';
import type { ProtectedReadOnlyCache } from '@runsecure/hkdfguard-abstractions';
import { useSpanRecorder } from '@runsecure/hkdfguard-test-support';
import { newRing, PlainSource } from './cache.test-support.js';
import { ResolvingProtectedCacheCollection } from './index.js';

it("a failure naming a template's item, or the lookup, puts neither on the span while sensitive logging is off", async () => {
  // Holds nothing, and fails for the item quoting the name its store knows it by.
  const failing: ProtectedReadOnlyCache & { loggedNames(name: string): string[] } = {
    decrypt: async () => 0,
    maxDecryptedLength: async (name) => {
      if (name === 'db-password') throw new Error('orders-conn needs db-password, stored as prod_dbpw');
      return undefined;
    },
    loggedNames: (name) => (name === 'db-password' ? [name, 'prod_dbpw'] : [name]),
  };
  const recorder = useSpanRecorder();
  try {
    const collection = new ResolvingProtectedCacheCollection(newRing())
      .addTemplateSource(new PlainSource({ 'orders-conn': 'Password=${db-password}' })).add(failing);
    await assert.rejects(collection.decrypt('orders-conn', new Uint8Array(64)), /needs db-password/);
    const failed = recorder.spans().filter((s) => s.events.length > 0);
    assert.equal(failed.length, 1);
    assert.equal(failed[0]!.status.message, '[redacted] needs [redacted], stored as [redacted]');
    assert.doesNotMatch(inspect([failed[0]!.status, failed[0]!.events], { depth: 9 }), /orders-conn|db-password|prod_dbpw/);
  } finally {
    await recorder.dispose();
  }
});
