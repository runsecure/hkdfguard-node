import { strict as assert } from 'node:assert';
import { inspect } from 'node:util';
import { describe, it } from 'node:test';
import { SpanStatusCode } from '@opentelemetry/api';
import { useSpanRecorder } from '@runsecure/hkdfguard-test-support';
import { HkdfGuardTelemetry, loggedNames, REDACTED_NAME } from './index.js';

const telemetry = HkdfGuardTelemetry.cache;
const logged = (message: string, ...names: string[]) => (telemetry.loggedError(new Error(message), ...names) as Error).message;

describe('loggedError', () => {
  it('replaces every occurrence of every name, ignoring ASCII case', () => {
    assert.equal(logged("no 'Db-Pass', nor DB-PASS", 'db-pass'), `no '${REDACTED_NAME}', nor ${REDACTED_NAME}`);
    assert.equal(logged('arn:secret:db-pass-AbCdEf', 'db-pass'), `arn:secret:${REDACTED_NAME}-AbCdEf`);
    assert.equal(logged('app/db and db', 'db', 'app/db'), `${REDACTED_NAME} and ${REDACTED_NAME}`);
    assert.equal(logged('nothing here', 'db-pass', ''), 'nothing here');
  });

  it('matches a name of one or two bytes only as a whole token', () => {
    assert.equal(logged("'db' in dbase, db-1 and x_db", 'db'), `'${REDACTED_NAME}' in dbase, db-1 and x_db`);
  });

  for (const [how, spelled] of [
    ['a path', 'a%2Fb%20%22%C3%A9%22$'],
    ['a query', 'a%2Fb+%22%C3%A9%22%24'],
    ['encodeURI', 'a/b%20%22%C3%A9%22$'],
    ['lower-case escapes', 'a%2fb%20%22%c3%a9%22%24'],
    ['JSON', 'a/b \\"é\\"$'],
    ['JSON with escaped slashes', 'a\\/b \\"é\\"$'],
    ['ASCII JSON', 'a/b \\"\\u00e9\\"$'],
    ['JSON escaping everything', 'a\\u002fb\\u0020\\u0022\\u00E9\\u0022\\u0024'],
  ] as const) {
    it(`matches a name as ${how} writes it`, () => {
      assert.equal(logged(`<${spelled}>`, 'a/b "é"$'), `<${REDACTED_NAME}>`);
    });
  }

  it("keeps the error's name, code and stack, but no cause or other property holding the name", () => {
    class StoreError extends Error {
      override name = 'StoreError';
      code = 'ENOENT';
      path = '/run/secrets/db-pass';
    }
    const error = new StoreError("no 'db-pass'", { cause: new Error('refused: db-pass') });
    const shown = telemetry.loggedError(error, 'db-pass') as StoreError;
    assert.notEqual(shown, error);
    assert.equal(shown.name, 'StoreError');
    assert.equal(shown.code, 'ENOENT');
    assert.equal(shown.cause, undefined);
    assert.equal(shown.path, undefined);
    assert.match(shown.stack!, /redact\.test/);
    assert.match(shown.stack!, /\[cause\]: Error: refused: \[redacted\]/);
    assert.doesNotMatch(inspect(shown, { depth: 9, showHidden: true }), /db-pass/);
    assert.equal(error.message, "no 'db-pass'");
  });

  it('is the error itself while sensitive logging is on', () => {
    const error = new Error('db-pass');
    telemetry.enableSensitiveLogging = true;
    try {
      assert.equal(telemetry.loggedError(error, 'db-pass'), error);
    } finally {
      telemetry.enableSensitiveLogging = false;
    }
  });

  it("goes by its own component's flag", () => {
    HkdfGuardTelemetry.cryptoProviderManaged.enableSensitiveLogging = true;
    try {
      assert.equal(logged('db-pass', 'db-pass'), REDACTED_NAME);
    } finally {
      HkdfGuardTelemetry.cryptoProviderManaged.enableSensitiveLogging = false;
    }
  });

  it('never throws, and takes anything', () => {
    assert.equal((telemetry.loggedError('no db-pass', 'db-pass') as Error).message, `no ${REDACTED_NAME}`);
    assert.equal((telemetry.loggedError(new Error('x'), undefined as never) as Error).message, 'x');
    assert.equal((telemetry.loggedError(new Error('x'), '\ud800') as Error).message, 'x');
    const hostile = new Error('db-pass');
    Object.defineProperty(hostile, 'message', { get: () => { throw new Error('db-pass'); } });
    assert.doesNotMatch(inspect(telemetry.loggedError(hostile, 'db-pass')), /db-pass/);
  });
});

describe('withSpan given names', () => {
  it('records the redacted error, sync or async, and throws the original', async () => {
    const recorder = useSpanRecorder();
    try {
      const error = new Error("no 'db-pass'");
      assert.throws(() => telemetry.withSpan('s', () => { throw error; }, () => ['db-pass']), (e) => e === error);
      await assert.rejects(telemetry.withSpan('s', async () => { throw error; }, () => ['db-pass']), (e) => e === error);
      await assert.rejects(telemetry.withSpan('s', async () => { throw error; }, () => { throw new Error('db-pass'); }), (e) => e === error);
      const spans = recorder.spans();
      assert.equal(spans.length, 3);
      for (const span of spans) {
        assert.equal(span.status.code, SpanStatusCode.ERROR);
        assert.doesNotMatch(JSON.stringify([span.status, span.events]), /db-pass/);
      }
    } finally {
      await recorder.dispose();
    }
  });
});

describe('loggedNames', () => {
  it('is the name and whatever each source derives from it, once', () => {
    const prefixing = (prefix: string) => ({ loggedNames: (name: string) => [name, prefix + name] });
    assert.deepEqual(loggedNames('db', prefixing('app/'), {}, undefined, prefixing('team/'), prefixing('app/')), ['db', 'app/db', 'team/db']);
    assert.deepEqual(loggedNames('db'), ['db']);
  });
});
