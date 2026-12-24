import { strict as assert } from 'node:assert';
import { afterEach, describe, it } from 'node:test';
import { SpanStatusCode } from '@opentelemetry/api';
import {
  AttributeNames, CacheMetrics, EventNames, HkdfGuardLog, HkdfGuardTelemetry, LogKeys, MetricNames, recordException, Results, SpanNames,
  type ComponentTelemetry, type Logger,
} from './index.js';
import { useFailingTracer, useMetricRecorder, useSpanRecorder } from '@runsecure/hkdfguard-test-support';

const allComponents: [string, ComponentTelemetry][] = Object.entries(HkdfGuardTelemetry);

function withSensitiveLogging(component: ComponentTelemetry, enabled: boolean): () => void {
  const original = component.enableSensitiveLogging;
  component.enableSensitiveLogging = enabled;
  return () => { component.enableSensitiveLogging = original; };
}

describe('names', () => {
  it('match the other ports exactly', () => {
    assert.equal(AttributeNames.operationName, 'hkdfguard.operation.name');
    assert.equal(EventNames.sensitiveOperation, 'hkdfguard.sensitive_operation');
    assert.equal(MetricNames.cacheOperations, 'hkdfguard.cache.operations');
    assert.equal(SpanNames.cache.populate, 'hkdfguard.cache.populate');
    assert.deepEqual(Object.values(Results), ['success', 'error', 'not_found']);
    assert.deepEqual(allComponents.map(([, c]) => c.sourceName), [
      'HkdfGuard', 'HkdfGuard.Cache', 'HkdfGuard.DataEncryptionKey', 'HkdfGuard.EncryptedConfiguration',
      'HkdfGuard.CryptoProvider.Managed',
    ]);
  });
});

describe('ComponentTelemetry', () => {
  let recorder: ReturnType<typeof useSpanRecorder> | undefined;
  afterEach(async () => { await recorder?.dispose(); recorder = undefined; });

  for (const [key, component] of allComponents) {
    it(`${key}: spans carry the component's scope name`, () => {
      recorder = useSpanRecorder();
      component.withSpan('test-span', () => undefined);
      assert.equal(recorder.spans()[0]?.instrumentationScope.name, component.sourceName);
    });

    it(`${key}: a thrown error is recorded, marks the span errored, and is rethrown`, () => {
      recorder = useSpanRecorder();
      assert.throws(() => component.withSpan('test-span', () => { throw new Error('boom'); }), /boom/);
      const span = recorder.spans()[0]!;
      assert.equal(span.status.code, SpanStatusCode.ERROR);
      assert.equal(span.status.message, 'boom');
      assert.ok(span.events.some((e) => e.name === 'exception'));
    });

    it(`${key}: a rejected promise is recorded too, and the span ends when it settles`, async () => {
      recorder = useSpanRecorder();
      await assert.rejects(component.withSpan('test-span', async () => { throw new Error('later'); }), /later/);
      assert.equal(recorder.spans()[0]?.status.code, SpanStatusCode.ERROR);
      assert.equal(await component.withSpan('ok', async () => 42), 42);
      assert.equal(recorder.spans().length, 2);
    });

    it(`${key}: sensitive operations are logged only while enabled`, () => {
      recorder = useSpanRecorder();
      let restore = withSensitiveLogging(component, false);
      component.withSpan('off', (span) => component.logSensitiveOperation(span, 'test-op', { key: 'value' }));
      restore();
      restore = withSensitiveLogging(component, true);
      component.withSpan('on', (span) => component.logSensitiveOperation(span, 'test-op', { [AttributeNames.name]: 'item' }));
      component.logSensitiveOperation(undefined, 'test-op');
      restore();

      const [off, on] = recorder.spans();
      assert.equal(off?.events.length, 0);
      assert.equal(on?.events.length, 1);
      assert.equal(on?.events[0]?.name, EventNames.sensitiveOperation);
      assert.equal(on?.events[0]?.attributes?.[AttributeNames.operationName], 'test-op');
      assert.equal(on?.events[0]?.attributes?.[AttributeNames.name], 'item');
    });
  }

  for (const failAt of ['start', 'span', 'after', 'drop', 'skip', 'late'] as const) {
    it(`a tracer that throws or misbehaves (${failAt}) changes neither what an operation returns nor what it throws, and it runs once`, async () => {
      const component = HkdfGuardTelemetry.root;
      const restore = withSensitiveLogging(component, true);
      const failing = useFailingTracer(failAt);
      try {
        let runs = 0;
        assert.equal(component.withSpan('ok', (span) => { runs++; component.logSensitiveOperation(span, 'test-op'); return 7; }), 7);
        assert.equal(runs, 1);
        assert.throws(() => component.withSpan('failed', () => { runs++; throw new Error('the operation failed'); }), /the operation failed/);
        assert.equal(runs, 2);
        assert.equal(await component.withSpan('async', async () => { runs++; return 42; }), 42);
        await assert.rejects(component.withSpan('async failed', async () => { runs++; throw new Error('failed later'); }), /failed later/);
        assert.equal(runs, 4);
        // A tracer that calls back late doesn't run any of them a second time.
        await new Promise(setImmediate);
        assert.equal(runs, 4);
      } finally {
        failing.dispose();
        restore();
      }
    });
  }

  it('recordException with no span does nothing', () => {
    assert.doesNotThrow(() => recordException(undefined, new Error('boom')));
  });

  it('Root shares its flag with Cache, DataProtection and EncryptedConfiguration', () => {
    const { root, cache, dataProtection, encryptedConfiguration } = HkdfGuardTelemetry;
    const restore = withSensitiveLogging(root, true);
    try {
      assert.ok(cache.enableSensitiveLogging && dataProtection.enableSensitiveLogging && encryptedConfiguration.enableSensitiveLogging);
      cache.enableSensitiveLogging = false;
      assert.ok(!root.enableSensitiveLogging && !dataProtection.enableSensitiveLogging && !encryptedConfiguration.enableSensitiveLogging);
    } finally {
      restore();
    }
  });

  it('the managed crypto provider flag is independent of Root', () => {
    const { root, cryptoProviderManaged } = HkdfGuardTelemetry;
    const restores = [withSensitiveLogging(root, true), withSensitiveLogging(cryptoProviderManaged, false)];
    try {
      assert.ok(!cryptoProviderManaged.enableSensitiveLogging);
      cryptoProviderManaged.enableSensitiveLogging = true;
      root.enableSensitiveLogging = false;
      assert.ok(cryptoProviderManaged.enableSensitiveLogging);
    } finally {
      restores.reverse().forEach((restore) => restore());
    }
  });
});

describe('CacheMetrics', () => {
  it('counts operations on the Cache meter, with their attributes', async () => {
    const recorder = useMetricRecorder();
    try {
      CacheMetrics.operations.add(1, { [AttributeNames.result]: 'success' });
      const points = await recorder.collect();
      assert.equal(points.get(`HkdfGuard.Cache|${MetricNames.cacheOperations}|{operation}|${AttributeNames.result}=success`), 1);
    } finally {
      await recorder.dispose();
    }
  });
});

describe('HkdfGuardLog', () => {
  type Entry = { level: string; message: string; attributes: Record<string, unknown> };
  function capture(): { logger: Logger; entries: Entry[] } {
    const entries: Entry[] = [];
    const at = (level: string) => (message: string, attributes: Record<string, unknown>) => { entries.push({ level, message, attributes }); };
    return { logger: { debug: at('debug'), info: at('info'), warn: at('warn'), error: at('error') }, entries };
  }

  const cases: [string, (l: Logger) => void, string, number, string, boolean][] = [
    ['sensitiveOperationLogged', (l) => HkdfGuardLog.sensitiveOperationLogged(l, 'hkdfguard.cache.add', 'item'), 'debug', 1, 'hkdfguard.cache.add completed for item.', false],
    ['operationFailed', (l) => HkdfGuardLog.operationFailed(l, 'hkdfguard.cache.add', new Error('boom')), 'error', 2, 'hkdfguard.cache.add failed.', true],
    ['ephemeralKeyRotated', (l) => HkdfGuardLog.ephemeralKeyRotated(l, 8), 'info', 6, 'Ephemeral key rotated: version 8 is now current.', false],
    ['ephemeralKeyRotationFailed', (l) => HkdfGuardLog.ephemeralKeyRotationFailed(l, 7, new Error('KEK')), 'error', 7, 'Ephemeral key rotation failed; version 7 stays current until the next attempt.', true],
    ['ephemeralKeyRetired', (l) => HkdfGuardLog.ephemeralKeyRetired(l, 5), 'info', 8, 'Ephemeral key retired: version 5 has been removed and its key zeroed; values encrypted under it no longer decrypt.', false],
    ['ephemeralKeyRetirementFailed', (l) => HkdfGuardLog.ephemeralKeyRetirementFailed(l, 5, new Error('x')), 'error', 9, 'Ephemeral key version 5 was removed from the ring, but disposing it failed.', true],
    ['encryptionBudgetWarning', (l) => HkdfGuardLog.encryptionBudgetWarning(l, 100, 200), 'warn', 10, 'This key has performed 100 encryptions of its 200 limit; rotate it before the limit, when it stops encrypting.', false],
    ['ephemeralKeyRotationStarted', (l) => HkdfGuardLog.ephemeralKeyRotationStarted(l, 7, 'encryption limit reached'), 'info', 14, 'Early ephemeral key rotation started: version 7 can no longer encrypt (encryption limit reached).', false],
    ['nativeKeyAccessSuspended', (l) => HkdfGuardLog.nativeKeyAccessSuspended(l, 'key version 3'), 'error', 15, 'Key access suspended for key version 3: the native library could not refresh it and its policy fails closed. Calls fail until a refresh succeeds; see the native audit log.', false],
    ['nativeKeyAccessResumed', (l) => HkdfGuardLog.nativeKeyAccessResumed(l, 'key version 3'), 'info', 16, 'Key access resumed for key version 3.', false],
    ['nativeEncryptionLimitReached', (l) => HkdfGuardLog.nativeEncryptionLimitReached(l, 'key version 3'), 'error', 17, 'key version 3 has reached its encryption limit: it no longer encrypts; values under it still decrypt.', false],
    ['nativeKeyRotationRequired', (l) => HkdfGuardLog.nativeKeyRotationRequired(l, 'key version 3', 'Deploy a new key file.'), 'error', 18, "key version 3 has passed the native policy's encrypt_max_age_seconds and no longer encrypts; values under it still decrypt. Deploy a new key file.", false],
    ['nativePayloadExpired', (l) => HkdfGuardLog.nativePayloadExpired(l, 'key version 3'), 'error', 19, "key version 3 has passed the native policy's max_age_seconds, or its DEK is dated in the future: it no longer encrypts or decrypts.", false],
  ];

  for (const [name, call, level, eventId, message, carriesError] of cases) {
    it(`${name} writes event ${eventId} at ${level}`, () => {
      const { logger, entries } = capture();
      call(logger);
      assert.equal(entries.length, 1);
      const [entry] = entries;
      assert.equal(entry?.level, level);
      assert.equal(entry?.message, message);
      assert.equal(entry?.attributes[LogKeys.eventId], eventId);
      assert.equal(entry?.attributes[LogKeys.error] !== undefined, carriesError);
    });
  }

  it('marks critical entries, which go to error', () => {
    const { logger, entries } = capture();
    HkdfGuardLog.nativeKeyAccessSuspended(logger, 'key version 3');
    assert.equal(entries[0]?.attributes[LogKeys.level], 'critical');
    assert.equal(entries[0]?.attributes[LogKeys.key], 'key version 3');
  });

  it('does not reuse the removed event ids 3, 4, 5, 11 and 12', () => {
    const ids = new Set<unknown>();
    for (const [, call] of cases) {
      const { logger, entries } = capture();
      call(logger);
      ids.add(entries[0]?.attributes[LogKeys.eventId]);
    }
    for (const removed of [3, 4, 5, 11, 12]) assert.ok(!ids.has(removed), `event ${removed}`);
  });

  it('writes nothing without a logger, or without the level', () => {
    for (const [name, call] of cases) {
      assert.doesNotThrow(() => call(undefined as unknown as Logger), name);
      assert.doesNotThrow(() => call({}), name);
    }
  });

  it('accepts console', () => {
    const logger: Logger = console;
    assert.ok(logger.warn);
  });
});

describe('enableSensitiveLogging (security review L35)', () => {
  it('takes only a boolean: "false" or 0 from configuration would read as on', () => {
    const component = HkdfGuardTelemetry.root;
    for (const value of ['false', 0, 1, 'true', undefined, null]) {
      assert.throws(() => { component.enableSensitiveLogging = value as never; }, TypeError, String(value));
      assert.equal(component.enableSensitiveLogging, false, String(value));
    }
  });
});
