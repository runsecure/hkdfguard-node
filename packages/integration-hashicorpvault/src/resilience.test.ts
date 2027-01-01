import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { Agent as HttpsAgent, createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { HkdfGuardTelemetry } from '@runsecure/hkdfguard-diagnostics';
import { KeyFileTrust } from '@runsecure/hkdfguard-securefile';
import { capturingLogger, trustedFixtureCopy, windowsCurrentUserSid } from '@runsecure/hkdfguard-test-support';
import { VaultRedirectError, VaultResponseError } from './client-errors.js';
import type { VaultClientOptions } from './client-options.js';
import { VaultClient } from './client.js';
import { DROP, harness, makeProtector, TOKEN, type Harness } from './fake-vault.test-support.js';
import { defaultRetryPolicy, linearJitterBackoff, VaultRateLimiter } from './retry.js';
import { StaticVaultToken, type VaultTokenProvider } from './token.js';

let h: Harness;
beforeEach(async () => {
  h = await harness();
});
afterEach(async () => {
  await h.closeAll();
});

describe('VaultClient retries', () => {
  it('rejects with the last response once the retries run out', async () => {
    h.vault.respond = () => ({ status: 503, body: '{"errors":["sealed"]}' });
    await assert.rejects(h.client().read('a'), (error: VaultResponseError) => error.statusCode === 503 && /sealed/.test(error.message));
    assert.equal(h.vault.requests.length, 3);
  });

  it("retries no answer, and once the retries run out rejects with Node's error", async () => {
    h.vault.respond = () => DROP;
    await assert.rejects(h.client().read('a'), (error: NodeJS.ErrnoException) => typeof error.code === 'string');
    assert.equal(h.vault.requests.length, 3);
  });

  it('succeeds when an answer follows no answer', async () => {
    h.vault.answer(() => DROP).answer(200, '{"data":{"ok":true}}');
    const response = await h.client().read('a');
    assert.equal(response?.data?.ok?.asBoolean(), true);
    assert.equal(h.vault.requests.length, 2);
  });

  it('makes no further attempt once closed while a request fails over (security review L37)', async () => {
    const client = h.client();
    h.vault.respond = () => {
      client.close();
      return DROP;
    };
    await assert.rejects(client.read('a'), (error: Error) => error.name === 'ClosedError' && /closed while the request was being retried/.test(error.message));
    assert.equal(h.vault.requests.length, 1);
  });

  it('stops waiting to retry once closed', async () => {
    const client = h.client({ retry: { retryWaitMinMs: 10_000, retryWaitMaxMs: 10_000 } });
    h.vault.respond = () => {
      setTimeout(() => client.close(), 50);
      return { status: 503 };
    };
    const started = Date.now();
    await assert.rejects(client.read('a'), (error: Error) => error.name === 'ClosedError');
    assert.ok(Date.now() - started < 5_000, 'waited out the backoff');
    assert.equal(h.vault.requests.length, 1);
  });

  it('asks the token provider once per request, not per retry', async () => {
    const token = await StaticVaultToken.protect(h.protector, TOKEN).getToken();
    let calls = 0;
    const provider: VaultTokenProvider = { getToken: () => { calls++; return token; } };
    h.vault.answer(500).answer(500);
    await h.client({ token: provider }).read('a');
    assert.equal(calls, 1);
    assert.equal(h.vault.requests.length, 3);
  });

  it('uses a retry policy and backoff of its own', async () => {
    const seen: [number, number][] = [];
    h.vault.respond = () => ({ status: 409 });
    const client = h.client({ retry: { retryMax: 2, checkRetry: (status) => status === 409, backoff: (_min, _max, attempt, status) => { seen.push([attempt, status]); return 1; } } });
    await assert.rejects(client.read('a'), { statusCode: 409 });
    assert.deepEqual(seen, [[0, 409], [1, 409]]);
  });

  // P-2: a KV path ends in the secret's name.
  it('logs the paths of retries and redirects only while sensitive logging is on', async () => {
    const { logger, entries } = capturingLogger();
    const run = async (): Promise<string[]> => {
      entries.length = 0;
      h.vault.answer(503).answer(307, '', { Location: '/v1/secret/data/moved?x=value' });
      const client = new VaultClient(h.protector, { address: h.vault.address, followRedirects: true, retry: { retryWaitMinMs: 1, retryWaitMaxMs: 1 } }, logger);
      try {
        await client.read('secret/data/db');
      } finally {
        client.close();
      }
      return entries.map((e) => e.message);
    };

    const [retry, redirect] = await run();
    assert.match(retry!, /^Vault request GET \[redacted\] failed \(503 Service Unavailable\); retry 1 of 2/);
    assert.equal(redirect, `Vault redirected GET [redacted] to ${h.vault.address}; following it.`);

    HkdfGuardTelemetry.root.enableSensitiveLogging = true;
    try {
      const [named, moved] = await run();
      assert.match(named!, /^Vault request GET \/v1\/secret\/data\/db failed/);
      assert.equal(moved, `Vault redirected GET /v1/secret/data/db to ${h.vault.address}/v1/secret/data/moved; following it.`);
    } finally {
      HkdfGuardTelemetry.root.enableSensitiveLogging = false;
    }
  });

  it('logs retries without the query', async () => {
    const { logger, entries } = capturingLogger();
    h.vault.answer(503);
    const client = new VaultClient(h.protector, { address: h.vault.address, retry: { retryWaitMinMs: 1, retryWaitMaxMs: 1 } }, logger);
    await client.read('secret/a', { queryParameters: [['secret', 'value']] });
    client.close();
    const retry = entries.find((e) => e.attributes['event.id'] === 1 && e.attributes['event.name'] === 'Retrying');
    assert.ok(retry);
    assert.match(retry.message, /GET \[redacted\] failed \(503 Service Unavailable\); retry 1 of 2/);
    assert.ok(!retry.message.includes('value'));
  });

  it('waits between the minimum and maximum, times the attempts', () => {
    for (let attempt = 0; attempt < 3; attempt++) {
      const wait = linearJitterBackoff(100, 200, attempt, 0);
      assert.ok(wait >= 100 * (attempt + 1) && wait < 200 * (attempt + 1), `${wait}`);
    }
    assert.equal(linearJitterBackoff(300, 100, 1, 0), 600);
  });

  it('retries a read by default when another attempt may be answered differently', () => {
    const get = { method: 'GET', path: '/v1/secret/a', mayHaveReachedVault: true };
    for (const status of [0, 412, 429, 500, 502, 503]) assert.equal(defaultRetryPolicy(status, undefined, get), true, `${status}`);
    for (const status of [200, 400, 403, 404, 501]) assert.equal(defaultRetryPolicy(status, undefined, get), false, `${status}`);
    assert.equal(defaultRetryPolicy(0, Object.assign(new Error('reset'), { code: 'ECONNRESET' }), get), true);
    assert.equal(defaultRetryPolicy(0, Object.assign(new Error('bad cert'), { code: 'SELF_SIGNED_CERT_IN_CHAIN' }), get), false);
    assert.equal(defaultRetryPolicy(0, new Error('outer', { cause: Object.assign(new Error('x'), { code: 'CERT_HAS_EXPIRED' }) }), get), false);
    assert.equal(defaultRetryPolicy(500, undefined, { ...get, method: 'list' }), true);
  });

  it("retries a write by default only when Vault provably didn't act on it", () => {
    const reset = Object.assign(new Error('reset'), { code: 'ECONNRESET' });
    for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
      const write = { method, path: '/v1/auth/token/create', mayHaveReachedVault: true };
      for (const status of [412, 429]) assert.equal(defaultRetryPolicy(status, undefined, write), true, `${method} ${status}`);
      for (const status of [0, 400, 500, 502, 503, 504]) assert.equal(defaultRetryPolicy(status, undefined, write), false, `${method} ${status}`);
      assert.equal(defaultRetryPolicy(0, reset, write), false, method);
      assert.equal(defaultRetryPolicy(0, reset, { ...write, mayHaveReachedVault: false }), true, method);
    }
    // A policy of its own that drops the attempt: every request is a write.
    assert.equal(defaultRetryPolicy(500, undefined), false);
    assert.equal(defaultRetryPolicy(0, reset), false);
    assert.equal(defaultRetryPolicy(503, undefined), false);
    assert.equal(defaultRetryPolicy(429, undefined), true);
  });

  it('never retries an unwrap or rewrap, however its path is spelled, in any namespace', () => {
    const refused = Object.assign(new Error('refused'), { code: 'ECONNREFUSED' });
    for (const path of [
      '/v1/sys/wrapping/unwrap', '/v1/sys//wrapping/unwrap/', '/v1/sys/wrapping/%75nwrap', '/v1/ns1/sys/wrapping/unwrap',
      '/v1/ns1/ns2/sys/wrapping/unwrap/', '/vault/v1/sys/wrapping/unwrap', '/v1/ns1%2Fsys/wrapping/unwrap', '/v1/sys/wrapping/rewrap',
      '/v1/team/sys/wrapping/rewrap?x=1', '/v1/sys/wrapping/%72ewrap',
    ]) {
      const unwrap = { method: 'PUT', path, mayHaveReachedVault: false };
      for (const status of [412, 429, 503]) assert.equal(defaultRetryPolicy(status, undefined, unwrap), false, `${path} ${status}`);
      assert.equal(defaultRetryPolicy(0, refused, unwrap), false, path);
    }
    // Wrapping's other paths, and a path that only contains the words, are writes like any other.
    for (const path of ['/v1/sys/wrapping/lookup', '/v1/sys/wrapping/wrap', '/v1/secret/data/sys/wrapping/unwrapped', '/v1/sys/wrapping/unwrap/x']) {
      assert.equal(defaultRetryPolicy(429, undefined, { method: 'PUT', path, mayHaveReachedVault: true }), true, path);
    }
  });

  // Security review L15: a read that issues a credential leaves a live one nobody holds when replayed.
  it('retries a read that issues a credential as a write, wherever its engine is mounted', () => {
    const reset = Object.assign(new Error('reset'), { code: 'ECONNRESET' });
    for (const path of [
      '/v1/database/creds/app', '/v1/aws/creds/deploy', '/v1/aws/sts/deploy', '/v1/team-db/creds/r', '/v1/ns1/ns2/db/creds/r',
      '/v1/database/%63reds/app', '/v1/database//creds/app/', '/v1/azure/creds/r', '/v1/gcp/roleset/set1/key', '/v1/gcp/roleset/set1/token',
      '/v1/gcp/static-account/sa/key', '/v1/gcp/impersonated-account/ia/token', '/vault/v1/consul/creds/r?x=1',
      // The deprecated GCP reads, leaf first (security review L38), at any mount.
      '/v1/gcp/key/my-rs', '/v1/gcp/token/my-rs', '/v1/team-gcp/key/my-rs/', '/v1/ns1/gcp/%74oken/my-rs',
    ]) {
      const get = { method: 'GET', path, mayHaveReachedVault: true };
      for (const status of [0, 500, 502, 503, 504]) assert.equal(defaultRetryPolicy(status, undefined, get), false, `${path} ${status}`);
      assert.equal(defaultRetryPolicy(0, reset, get), false, path);
      // Still retried when Vault provably didn't act on it, as a write is.
      for (const status of [412, 429]) assert.equal(defaultRetryPolicy(status, undefined, get), true, `${path} ${status}`);
      assert.equal(defaultRetryPolicy(0, reset, { ...get, mayHaveReachedVault: false }), true, path);
    }
    // Reads that issue nothing are retried as before - static credentials included.
    for (const path of ['/v1/secret/data/app', '/v1/database/static-creds/app', '/v1/secret/data/credentials', '/v1/gcp/roleset/set1', '/v1/sys/health']) {
      assert.equal(defaultRetryPolicy(502, undefined, { method: 'GET', path, mayHaveReachedVault: true }), true, path);
    }
  });

  it('never retries the legacy cubbyhole/response read, which uses a wrapping token once', () => {
    for (const path of ['/v1/cubbyhole/response', '/v1/ns1/cubbyhole/response/']) {
      for (const status of [0, 429, 502, 503]) assert.equal(defaultRetryPolicy(status, undefined, { method: 'GET', path, mayHaveReachedVault: true }), false, `${path} ${status}`);
    }
  });

  it("doesn't retry what fails before the request is sent, such as a token the protector can't decrypt", async () => {
    let asked = 0;
    const client = h.client({
      token: { getToken: () => 'not a protected token' },
      retry: { retryMax: 2, retryWaitMinMs: 1000, retryWaitMaxMs: 1000, checkRetry: (status, failure, attempt) => { asked++; return defaultRetryPolicy(status, failure, attempt); } },
    });
    const started = performance.now();
    await assert.rejects(client.read('a'));
    assert.ok(performance.now() - started < 900, 'waited for a retry');
    assert.equal(asked, 0);
    assert.equal(h.vault.requests.length, 0);
  });

  // Security review L16: a line break in a path was retried as a network failure, and logged raw.
  it('refuses a path holding a control character or anything else outside printable ASCII, sending and logging nothing', async () => {
    const { logger, entries } = capturingLogger();
    const client = new VaultClient(h.protector, { address: h.vault.address, retry: { retryWaitMinMs: 1, retryWaitMaxMs: 1 } }, logger);
    client.setToken(TOKEN);
    try {
      for (const path of ['secret/x\n2026-12-23 FORGED LINE', 'secret/x\r', 'secret/a b', 'secret/\u00e9', 'secret/\u2028', 'secret/\x7f']) {
        await assert.rejects(client.read(path), (error: unknown) => error instanceof InvalidArgumentError && !error.message.includes('FORGED'), JSON.stringify(path));
        await assert.rejects(client.write(path, {}), InvalidArgumentError, JSON.stringify(path));
      }
    } finally {
      client.close();
    }
    assert.equal(h.vault.requests.length, 0);
    assert.deepEqual(entries, []);
  });

  it('sends a write whose connection drops once, not three times', async () => {
    h.vault.respond = () => DROP;
    await assert.rejects(h.client().auth.tokenCreate({}), (error: NodeJS.ErrnoException) => typeof error.code === 'string');
    assert.equal(h.vault.requests.length, 1);
  });

  it('sends a write answered 500 or 503 once, and one answered 429 until the retries run out', async () => {
    h.vault.respond = () => ({ status: 500 });
    await assert.rejects(h.client().write('secret/a', { x: 1 }), { statusCode: 500 });
    assert.equal(h.vault.requests.length, 1);
    h.vault.respond = () => ({ status: 503 });
    await assert.rejects(h.client().write('secret/a', { x: 1 }), { statusCode: 503 });
    assert.equal(h.vault.requests.length, 2);
    h.vault.respond = () => ({ status: 429 });
    await assert.rejects(h.client().write('secret/a', { x: 1 }), { statusCode: 429 });
    assert.equal(h.vault.requests.length, 5);
  });

  it('sends an unwrap once, even when Vault answers 503', async () => {
    h.vault.respond = () => ({ status: 503 });
    const client = h.client();
    await assert.rejects(client.unwrap(client.protectToken('hvs.wrapping')), { statusCode: 503 });
    assert.equal(h.vault.requests.length, 1);
  });

  it('retries a write that never reached Vault, telling the policy so', async () => {
    const closed = await harness();
    const address = closed.vault.address;
    await closed.closeAll();
    const seen: boolean[] = [];
    const client = h.client({
      address,
      retry: { retryWaitMinMs: 1, retryWaitMaxMs: 1, checkRetry: (status, failure, attempt) => {
        seen.push(attempt.mayHaveReachedVault);
        return defaultRetryPolicy(status, failure, attempt);
      } },
    });
    await assert.rejects(client.write('secret/a', { x: 1 }), { code: 'ECONNREFUSED' });
    assert.deepEqual(seen, [false, false]);
  });

  it('tells the policy the method, the path without the query, and that an answer reached Vault', async () => {
    const seen: unknown[] = [];
    h.vault.answer(500);
    const client = h.client({ retry: { retryWaitMinMs: 1, retryWaitMaxMs: 1, checkRetry: (status, failure, attempt) => {
      seen.push(attempt);
      return defaultRetryPolicy(status, failure, attempt);
    } } });
    await client.read('secret/a', { queryParameters: [['version', '2']] });
    assert.deepEqual(seen, [{ method: 'GET', path: '/v1/secret/a', mayHaveReachedVault: true }, { method: 'GET', path: '/v1/secret/a', mayHaveReachedVault: true }]);
  });
});

describe('VaultClient redirects', () => {
  it('follows a relative redirect, resolved against the request', async () => {
    h.vault.answer(307, '', { Location: '/v1/elsewhere?x=1' });
    await h.client({ followRedirects: true }).read('a');
    assert.deepEqual(h.vault.requests.map((r) => r.target), ['/v1/a', '/v1/elsewhere?x=1']);
    assert.equal(h.vault.requests[1]!.header('X-Vault-Token'), TOKEN);
  });

  it('refuses a second redirect', async () => {
    h.vault.respond = () => ({ status: 302, headers: { Location: '/v1/again' } });
    await assert.rejects(h.client({ followRedirects: true }).read('a'), { reason: 'at most one redirect is allowed' });
  });

  it('follows an http redirect on loopback', async () => {
    h.vault.answer(301, '', { Location: `http://localhost:${h.vault.port}/v1/b` });
    await h.client({ followRedirects: true, redirectHosts: ['localhost'] }).read('a');
    assert.equal(h.vault.requests[1]!.target, '/v1/b');
  });

  it('sends an http redirect to localhost to 127.0.0.1, still naming localhost', async () => {
    h.vault.answer(301, '', { Location: `http://localhost:${h.vault.port}/v1/b` });
    await h.client({ followRedirects: true, redirectHosts: ['LocalHost'] }).read('a');
    assert.equal(h.vault.requests[1]!.header('Host'), `localhost:${h.vault.port}`);
  });

  for (const status of [300, 303, 308]) {
    it(`refuses a ${status}, which is neither followed nor Vault's answer`, async () => {
      h.vault.answer(status, '', { Location: '/v1/elsewhere' });
      await assert.rejects(h.client({ followRedirects: true }).write('a', { x: 1 }), (error: VaultRedirectError) => {
        assert.ok(error instanceof VaultRedirectError);
        assert.equal(error.statusCode, status);
        assert.equal(error.reason, 'only a 301, 302 or 307 redirect can be followed');
        return true;
      });
      assert.equal(h.vault.requests.length, 1);
    });
  }

  it('refuses a redirect over http off loopback', async () => {
    h.vault.answer(307, '', { Location: 'http://vault.example.com/v1/b' });
    await assert.rejects(h.client({ followRedirects: true }).read('a'), { reason: 'the redirect would send the token over unencrypted http' });
  });

  it("refuses a redirect to a host neither the address nor redirectHosts names, sending it nothing", async () => {
    const reason = 'the redirect is to a host neither the address nor redirectHosts names';
    for (const redirectHosts of [undefined, [], ['vault-2.example.com']]) {
      h.vault.answer(307, '', { Location: `http://localhost:${h.vault.port}/v1/b` });
      await assert.rejects(h.client({ followRedirects: true, ...(redirectHosts ? { redirectHosts } : {}) }).read('a'), { reason });
    }
    assert.ok(h.vault.requests.every((r) => r.target === '/v1/a'), 'the other host was never asked');
    assert.throws(() => h.client({ followRedirects: true, redirectHosts: ['a b'] }), /redirectHosts must be/);
    assert.throws(() => h.client({ followRedirects: true, redirectHosts: 'localhost' as never }), /redirectHosts must be/);
  });

  it("follows a redirect to the address's own host only on its own port, unless redirectHosts lists the host", async () => {
    const reason = "the redirect is to another port of the address's host; list the host in redirectHosts to follow it there";
    const address = new URL(h.vault.address);
    const otherPort = h.vault.port === 65535 ? 65534 : h.vault.port + 1;
    for (const location of [`http://${address.hostname}:${otherPort}/v1/b`, `http://${address.hostname}/v1/b`, `https://${address.hostname}:${otherPort}/v1/b`]) {
      h.vault.answer(307, '', { Location: location });
      await assert.rejects(h.client({ followRedirects: true }).read('a'), (error: unknown) =>
        error instanceof VaultRedirectError && error.reason === reason, location);
    }
    assert.ok(h.vault.requests.every((r) => r.target === '/v1/a'), 'the other port was never asked');

    // The same port, named the way the address names it: followed.
    h.vault.answer(307, '', { Location: `http://${address.hostname}:${h.vault.port}/v1/b` });
    await h.client({ followRedirects: true }).read('a');
    assert.equal(h.vault.requests.at(-1)!.target, '/v1/b');

    // Listed, the host is followed to another port: here, one nothing listens on.
    h.vault.answer(307, '', { Location: `http://${address.hostname}:${otherPort}/v1/b` });
    await assert.rejects(h.client({ followRedirects: true, redirectHosts: [address.hostname] }).read('a'),
      (error: unknown) => !(error instanceof VaultRedirectError));
  });

  it("reads the options once: changing the caller's object later changes nothing", async () => {
    const options: { -readonly [K in keyof VaultClientOptions]: VaultClientOptions[K] } = {
      address: h.vault.address, followRedirects: false, retry: { retryMax: 0 },
    };
    const client = new VaultClient(h.protector, options);
    client.setToken(TOKEN);
    try {
      options.followRedirects = true;
      options.allowUnencryptedHttp = true;
      options.rateLimiter = new VaultRateLimiter(0.001, 1);
      (options.retry as { retryMax: number }).retryMax = 5;
      h.vault.answer(307, '', { Location: '/v1/elsewhere' });
      await assert.rejects(client.read('a'), { reason: 'redirects are disabled' });
      assert.equal(h.vault.requests.length, 1);
      assert.ok(Object.isFrozen(client.options) && Object.isFrozen(client.options.retry));
      assert.equal(client.options.followRedirects, false);
      assert.equal(client.options.rateLimiter, undefined);
      assert.equal(client.options.retry?.retryMax, 0);
      assert.throws(() => { (client.options as { followRedirects: boolean }).followRedirects = true; }, TypeError);
    } finally {
      client.close();
    }
  });

  it('refuses a redirect without a location', async () => {
    h.vault.answer(307);
    await assert.rejects(h.client({ followRedirects: true }).read('a'), (error: VaultRedirectError) => {
      assert.equal(error.reason, 'could not read the redirect location');
      assert.equal(error.redirectLocation, undefined);
      return true;
    });
  });
});

describe('VaultClient timeouts and rate limits', () => {
  it('rejects a request that outlives the timeout with a TimeoutError', async () => {
    h.vault.delayMs = 2_000;
    await assert.rejects(h.client({ requestTimeoutMs: 100 }).read('a', { queryParameters: [['q', '']] }), (error: DOMException) => {
      assert.equal(error.name, 'TimeoutError');
      assert.match(error.message, /GET \/v1\/a within 100 ms/);
      return true;
    });
  });

  it("refuses a timeout or retry wait Node's timers can't hold, which would fire at once", () => {
    const max = 2_147_483_647;
    assert.doesNotThrow(() => h.client({ requestTimeoutMs: max, retry: { retryWaitMinMs: max, retryWaitMaxMs: max } }));
    for (const options of [{ requestTimeoutMs: max + 1 }, { requestTimeoutMs: Number.POSITIVE_INFINITY }, { requestTimeoutMs: -1 },
      { retry: { retryWaitMinMs: max + 1 } }, { retry: { retryWaitMaxMs: 30 * 24 * 60 * 60 * 1000 } }]) {
      assert.throws(() => h.client(options), /0 \(none\) to 2147483647 ms|0 to 2147483647 ms/, JSON.stringify(options));
    }
  });

  it('counts a slow token provider against the timeout', async () => {
    const slow: VaultTokenProvider = { getToken: () => new Promise((resolve) => setTimeout(() => resolve('x'), 2_000)) };
    await assert.rejects(h.client({ requestTimeoutMs: 100, token: slow }).read('a'), { name: 'TimeoutError' });
    assert.equal(h.vault.requests.length, 0);
  });

  it('has no timeout for zero', async () => {
    h.vault.delayMs = 50;
    await h.client({ requestTimeoutMs: 0 }).read('a');
    assert.equal(h.vault.requests.length, 1);
  });

  it('spaces requests out once the burst is spent', async () => {
    const client = h.client({ rateLimiter: new VaultRateLimiter(20, 1) });
    const start = performance.now();
    await client.read('a');
    await client.read('a');
    await client.read('a');
    assert.ok(performance.now() - start >= 80, `${performance.now() - start}`);
  });

  it('fails a rate-limited request that would outlive the timeout at once', async () => {
    const limiter = new VaultRateLimiter(0.1, 1);
    const client = h.client({ rateLimiter: limiter, requestTimeoutMs: 200 });
    await client.read('a');
    const start = performance.now();
    await assert.rejects(client.read('a'), { name: 'TimeoutError' });
    assert.ok(performance.now() - start < 150);
  });

  it('gives back the turn of a rate-limited wait that is aborted', async () => {
    const limiter = new VaultRateLimiter(10, 1);
    assert.equal(await limiter.acquire(1000), true);
    const controller = new AbortController();
    const waiting = limiter.acquire(1000, controller.signal);
    controller.abort(new Error('gone'));
    await assert.rejects(waiting, { message: 'gone' });
    const start = performance.now();
    assert.equal(await limiter.acquire(1000), true);
    assert.ok(performance.now() - start < 150);
  });

  it("refuses a rate that isn't one", () => {
    for (const [rate, burst] of [[0, 1], [-1, 1], [Number.NaN, 1], [Infinity, 1], [1, 0], [1, 1.5]] as const) {
      assert.throws(() => new VaultRateLimiter(rate, burst), RangeError);
    }
  });
});

describe('VaultClient read-your-writes', () => {
  const state = (local: number) => Buffer.from(`v1:cluster:${local}:${local}:`).toString('base64');

  it("sends the states seen, and a copy's change independently", async () => {
    h.vault.answer(200, '{"data":{}}', { 'X-Vault-Index': state(1) });
    const client = h.client({ enforceReadYourWritesConsistency: true });
    await client.write('a', {});
    const copy = client.copy();
    h.vault.answer(200, '{"data":{}}', { 'X-Vault-Index': state(2) });
    await copy.read('a');
    await client.read('a');
    assert.deepEqual(h.vault.requests.map((r) => r.header('X-Vault-Index')), [undefined, state(1), state(1)]);
    await copy.read('a');
    assert.equal(h.vault.requests[3]!.header('X-Vault-Index'), state(2));
  });

  it("echoes no state that isn't one, nor one from an error or a redirect's target", async () => {
    const client = h.client({ enforceReadYourWritesConsistency: true, followRedirects: true, redirectHosts: ['localhost'] });
    h.vault.answer(200, '{"data":{}}', { 'X-Vault-Index': 'bogus-state-from-server' });
    await client.read('a');
    h.vault.answer(403, '{"errors":["denied"]}', { 'X-Vault-Index': state(5) });
    await assert.rejects(client.read('a'), { statusCode: 403 });
    h.vault.answer(307, '', { Location: `http://localhost:${h.vault.port}/v1/b` });
    h.vault.answer(200, '{"data":{}}', { 'X-Vault-Index': state(6) });
    await client.read('a');
    await client.read('a');
    assert.deepEqual(h.vault.requests.map((r) => r.header('X-Vault-Index')), [undefined, undefined, undefined, undefined, undefined]);
  });

  it('drops the states seen once a request is still answered 412 after its retries', async () => {
    const { logger, entries } = capturingLogger();
    const client = new VaultClient(h.protector, {
      address: h.vault.address, enforceReadYourWritesConsistency: true, retry: { retryWaitMinMs: 1, retryWaitMaxMs: 1 },
    }, logger);
    client.setToken(TOKEN);
    try {
      // A far-future index no node will reach.
      h.vault.answer(200, '{"data":{}}', { 'X-Vault-Index': state(999_999_999) });
      await client.write('a', {});
      h.vault.answer(412).answer(412).answer(412);
      await assert.rejects(client.read('a'), { statusCode: 412 });
      await client.read('a');
      assert.deepEqual(h.vault.requests.map((r) => r.header('X-Vault-Index')),
        [undefined, state(999_999_999), state(999_999_999), state(999_999_999), undefined]);
      const dropped = entries.find((e) => e.attributes['event.name'] === 'VaultReplicationStatesDropped' && e.attributes['event.id'] === 4);
      assert.ok(dropped);
      assert.match(dropped.message, /GET \[redacted\] 412 after every retry/);
    } finally {
      client.close();
    }
  });

  it('sends no states without read-your-writes', async () => {
    h.vault.answer(200, '{"data":{}}', { 'X-Vault-Index': state(1) });
    const client = h.client();
    await client.read('a');
    await client.read('a');
    assert.equal(h.vault.requests[1]!.header('X-Vault-Index'), undefined);
  });
});

describe('VaultClient TLS', () => {
  // A private copy: the checkout's folder may not pass the trusted-file checks (see trustedFixtureCopy).
  const fixtures = trustedFixtureCopy(join(__dirname, '..', 'test-fixtures'));
  const fixture = (name: string) => join(fixtures, name);

  async function tlsServer(): Promise<{ port: number; close(): void }> {
    const server = createServer({ key: readFileSync(fixture('server.key')), cert: readFileSync(fixture('server.pem')) }, (_request, response) => {
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.end('{"data":{"tls":true}}');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return { port: (server.address() as AddressInfo).port, close: () => { server.closeAllConnections(); server.close(); } };
  }

  it("trusts Vault's CA given in the TLS options", async () => {
    const server = await tlsServer();
    let client: VaultClient | undefined;
    try {
      // Inside the try: should the client refuse its options, the server still closes and the
      // test fails, rather than the server holding the test process open.
      client = new VaultClient(makeProtector(), {
        address: `https://127.0.0.1:${server.port}`,
        // The fixture belongs to the account running the tests: trusted here, besides administrators.
        tls: { serverCertificateFile: fixture('ca.pem'), serverName: 'vault.test', fileTrust: process.platform === 'win32'
          ? new KeyFileTrust({ windowsPrincipals: [windowsCurrentUserSid()] })
          : new KeyFileTrust({ unixUserIds: [process.geteuid!()], unixGroupIds: [process.getegid!()] }) },
      });
      assert.equal((await client.read('a'))?.data?.tls?.asBoolean(), true);
    } finally {
      client?.close();
      server.close();
    }
  });

  it('refuses an untrusted certificate without retrying', async () => {
    const server = await tlsServer();
    let attempts = 0;
    let client: VaultClient | undefined;
    try {
      client = new VaultClient(makeProtector(), {
        address: `https://127.0.0.1:${server.port}`, requestTimeoutMs: 10_000,
        retry: { retryWaitMinMs: 1, retryWaitMaxMs: 1, checkRetry: (status, failure) => { attempts++; return defaultRetryPolicy(status, failure); } },
      });
      await assert.rejects(client.read('a'), (error: NodeJS.ErrnoException) => typeof error.code === 'string');
      assert.equal(attempts, 1);
    } finally {
      client?.close();
      server.close();
    }
  });

  it("refuses a caller's agent that doesn't itself require Vault's certificate to verify", () => {
    for (const agent of [new HttpsAgent({ ca: readFileSync(fixture('ca.pem')) }), new HttpsAgent({ rejectUnauthorized: false })]) {
      try {
        assert.throws(() => new VaultClient(makeProtector(), { address: 'https://vault.test', agent }), /rejectUnauthorized/);
      } finally {
        agent.destroy();
      }
    }
  });

  it("verifies Vault's certificate through a caller's agent even with NODE_TLS_REJECT_UNAUTHORIZED=0", async () => {
    const server = await tlsServer();
    const saved = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    const untrusting = new HttpsAgent({ rejectUnauthorized: true });
    const trusting = new HttpsAgent({ rejectUnauthorized: true, ca: readFileSync(fixture('ca.pem')), servername: 'vault.test' });
    const clients: VaultClient[] = [];
    try {
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
      const client = (agent: HttpsAgent) => {
        const made = new VaultClient(makeProtector(), { address: `https://127.0.0.1:${server.port}`, agent, retry: { retryMax: 0 } });
        clients.push(made);
        return made;
      };
      // Signed by the test CA, which Node's trust store doesn't hold: refused, whatever the variable says.
      await assert.rejects(client(untrusting).read('a'), (error: NodeJS.ErrnoException) => /CERT|SIGNATURE|ISSUER/.test(String(error.code)));
      assert.equal((await client(trusting).read('a'))?.data?.tls?.asBoolean(), true);
    } finally {
      if (saved === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = saved;
      for (const made of clients) made.close();
      untrusting.destroy();
      trusting.destroy();
      server.close();
    }
  });

  it("checks a caller's agent again before each request, and doesn't retry its refusal", async () => {
    const server = await tlsServer();
    const agent = new HttpsAgent({ rejectUnauthorized: true, ca: readFileSync(fixture('ca.pem')), servername: 'vault.test' });
    let client: VaultClient | undefined;
    let attempts = 0;
    try {
      client = new VaultClient(makeProtector(), {
        address: `https://127.0.0.1:${server.port}`, agent,
        retry: { retryMax: 3, retryWaitMinMs: 1, retryWaitMaxMs: 1, checkRetry: (status, failure, attempt) => { attempts++; return defaultRetryPolicy(status, failure, attempt); } },
      });
      assert.equal((await client.read('a'))?.data?.tls?.asBoolean(), true);
      attempts = 0; // the policy is asked about a success too
      (agent as HttpsAgent & { options: Record<string, unknown> }).options.rejectUnauthorized = false;
      await assert.rejects(client.read('a'), /rejectUnauthorized: false/);
      assert.equal(attempts, 0);
    } finally {
      client?.close();
      agent.destroy();
      server.close();
    }
  });

  it('refuses TLS options and an agent together', () => {
    assert.throws(() => new VaultClient(makeProtector(), { agent: new HttpsAgent(), tls: {} }), /not both/);
  });
});

describe('VaultClient concurrency', () => {
  it('sends many requests at once through one client', async () => {
    const client = h.client();
    await Promise.all(Array.from({ length: 20 }, (_, i) => client.read(`a/${i}`)));
    assert.equal(h.vault.requests.length, 20);
  });
});
