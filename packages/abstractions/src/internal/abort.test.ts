import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { untilAborted } from './abort.js';

describe('untilAborted', () => {
  it('observes a promise it leaves behind when the signal is already aborted (security review H16)', async () => {
    const unhandled: unknown[] = [];
    const record = (reason: unknown) => unhandled.push(reason);
    process.on('unhandledRejection', record);
    try {
      const failure = new Error('the work failed after the caller gave up');
      const work = new Promise<never>((_resolve, reject) => setTimeout(() => reject(failure), 5));
      const reason = new Error('aborted');
      await assert.rejects(untilAborted(work, AbortSignal.abort(reason)), (e: unknown) => e === reason);
      await new Promise((resolve) => setTimeout(resolve, 30));
      assert.deepEqual(unhandled, []);
    } finally {
      process.off('unhandledRejection', record);
    }
  });

  it('resolves or rejects with the promise when the signal stays quiet', async () => {
    assert.equal(await untilAborted(Promise.resolve(7), new AbortController().signal), 7);
    await assert.rejects(untilAborted(Promise.reject(new Error('no')), new AbortController().signal), /no/);
  });
});
