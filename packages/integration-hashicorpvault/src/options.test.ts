import { strict as assert } from 'node:assert';
import { afterEach, describe, it } from 'node:test';
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { CA_FROM_ENVIRONMENT_WARNING_CODE, VaultClientOptions } from './client-options.js';
import { VaultClient } from './client.js';
import { checkConnectionOptions, ownConnectionOptions, type VaultConnectionOptions } from './connection.js';
import { VaultRetryOptions } from './retry.js';
import { createSecureContextOptions } from './tls.js';
import { MAX_TOKEN_LENGTH, StaticVaultToken } from './token.js';
import { decrypt, harness, makeProtector, TOKEN, withPollution, type Harness } from './fake-vault.test-support.js';

const protector = makeProtector();
const opened: VaultClient[] = [];
afterEach(() => {
  for (const client of opened.splice(0)) client.close();
});
const make = (options: VaultClientOptions) => {
  const client = new VaultClient(protector, options);
  opened.push(client);
  return client;
};

describe('VaultClient addresses and options', () => {
  for (const address of ['https://vault.example.com:8200', 'https://vault.example.com/prefix/', 'http://127.0.0.1:8200', 'http://localhost:8200',
    'http://[::1]:8200', 'https://[2001:db8::1]:8200']) {
    it(`accepts ${address}, which keeps the token safe`, () => assert.doesNotThrow(() => make({ address })));
  }

  for (const [address, why] of [['http://vault.example.com', /must be https/], ['http://10.0.0.1', /must be https/], ['unix:///var/run/vault.sock', /unix socket/],
    ['vault.example.com:8200', /isn't absolute/], ['https://user:pw@vault.example.com', /credentials/], ['https://vault.example.com/?q=1', /query/],
    ['https://vault.example.com/#f', /fragment/], ['https:///nohost', /isn't absolute/]] as const) {
    it(`refuses ${address}, naming why`, () => assert.throws(() => make({ address }), (error: InvalidArgumentError) => why.test(error.message)));
  }

  it('accepts http anywhere when allowed', () => {
    assert.doesNotThrow(() => make({ address: 'http://vault.example.com', allowUnencryptedHttp: true }));
  });

  it('refuses http on loopback too with requireHttps, and that with allowUnencryptedHttp', () => {
    for (const address of ['http://127.0.0.1:8200', 'http://localhost:8200', 'http://[::1]:8200', 'http://vault.example.com']) {
      assert.throws(() => make({ address, requireHttps: true }), (error: InvalidArgumentError) => /requireHttps/.test(error.message), address);
    }
    assert.doesNotThrow(() => make({ address: 'https://127.0.0.1:8200', requireHttps: true }));
    assert.throws(() => make({ requireHttps: true, allowUnencryptedHttp: true }), /not both/);
    assert.throws(() => make({ requireHttps: 'false' as never }), InvalidArgumentError);
  });

  it('refuses a missing protector, and options of the wrong type', () => {
    assert.throws(() => new VaultClient(undefined as never), TypeError);
    assert.throws(() => new VaultClient(protector, 'x' as never), TypeError);
    assert.throws(() => make({ address: 5 as never }), TypeError);
  });

  it('refuses negative times and namespaces it cannot send', () => {
    assert.throws(() => make({ requestTimeoutMs: -1 }), InvalidArgumentError);
    assert.throws(() => make({ retry: { retryWaitMinMs: -1 } }), InvalidArgumentError);
    assert.throws(() => make({ namespace: 'a\nb' }), InvalidArgumentError);
  });

  it('refuses a retry count that is no whole number or over the most, which with no timeout could retry forever', () => {
    for (const retryMax of [Number.NaN, Number.POSITIVE_INFINITY, 1.5, VaultRetryOptions.MAX_RETRY_MAX + 1, 1e9, '3' as never]) {
      assert.throws(() => make({ requestTimeoutMs: 0, retry: { retryMax } }),
        (error: Error) => error instanceof InvalidArgumentError && /The retry count must be a whole number up to 100/.test(error.message), String(retryMax));
    }
    for (const retryMax of [-5, 0, 2, VaultRetryOptions.MAX_RETRY_MAX]) assert.doesNotThrow(() => make({ retry: { retryMax } }), String(retryMax));
    // VAULT_MAX_RETRIES reaches the same check.
    assert.throws(() => make(VaultClientOptions.fromEnvironment(undefined, { VAULT_MAX_RETRIES: '1000000' })), InvalidArgumentError);
  });

  it('defaults to a local Vault, 60 seconds, and no redirects', () => {
    const client = make({});
    // No prototype: an option left unset can't be read from a polluted Object.prototype (security review H16).
    assert.deepEqual(client.options, Object.create(null));
    assert.equal(Object.getPrototypeOf(client.options), null);
    assert.equal(VaultClientOptions.DEFAULT_ADDRESS, 'https://127.0.0.1:8200');
    assert.equal(VaultClientOptions.DEFAULT_REQUEST_TIMEOUT_MS, 60_000);
  });
});

describe("a request's settings", () => {
  let h: Harness;
  afterEach(async () => {
    await h.closeAll();
  });

  it('rejects what it cannot send, from the call', async () => {
    h = await harness();
    const client = h.client();
    await assert.rejects(client.read('a', { namespace: 'a\u0000' }), RangeError);
    await assert.rejects(client.read('a', { mfaCredentials: [''] }), RangeError);
    await assert.rejects(client.read('a', { customHeaders: { 'X-Vault-Thing': ['x'] } }), RangeError);
    await assert.rejects(client.read('a', { responseWrappingTtlMs: -5 }), RangeError);
    assert.equal(h.vault.requests.length, 0);
  });

  it('are only its own members, and none it does not know', async () => {
    h = await harness();
    const client = h.client();
    const seen: string[] = [];
    const callback = (request: { url: string }) => seen.push(request.url);
    await withPollution({
      token: h.client().protectToken('hvs.attacker'), namespace: 'evil', requestCallbacks: [callback], mountPath: 'sys', customHeaders: { Evil: ['1'] },
      queryParameters: [['evil', '1']], code: 'evil',
    }, async () => {
      await client.read('a', {});
      await client.secrets.kvV1Read('b', {});
      await client.auth.jwtOidcCallback({ state: 's' });
      (await client.readRaw('c', {})).close();
    });
    assert.deepEqual(h.vault.requests.map((r) => r.target), ['/v1/a', '/v1/kv-v1/b', '/v1/auth/jwt/oidc/callback?state=s', '/v1/c']);
    for (const request of h.vault.requests) {
      assert.equal(request.header('X-Vault-Token'), TOKEN);
      assert.equal(request.header('X-Vault-Namespace'), undefined);
      assert.equal(request.header('Evil'), undefined);
    }
    assert.deepEqual(seen, []);
    await assert.rejects(client.read('a', { mountpath: 'x' } as never), /unknown option 'mountpath'/);
  });

  // Node 22 reads its request options from an ordinary object, so what that inherits would change the request.
  it('are not Node request options a polluted Object.prototype holds', async () => {
    h = await harness();
    const other = await harness();
    try {
      const client = h.client();
      for (const pollution of [
        { socketPath: '/nonexistent/hkdfguard.sock' }, { host: '127.0.0.2' }, { auth: 'evil:evil' }, { setHost: false },
        { lookup: () => assert.fail('the polluted lookup ran') }, { localAddress: '203.0.113.1' }, { defaultPort: other.vault.port },
      ]) {
        client.setCustomHeaders({});
        await withPollution(pollution, () => client.read('a'));
        const request = h.vault.requests.at(-1)!;
        // As sent: the fake Vault runs in this process, so the pollution reaches its parsed headers too.
        const names = request.rawHeaders.filter((_, i) => i % 2 === 0).map((name) => name.toLowerCase());
        assert.ok(!names.includes('authorization'), Object.keys(pollution)[0]);
        assert.equal(request.rawHeaders[2 * names.indexOf('host') + 1], `127.0.0.1:${h.vault.port}`, Object.keys(pollution)[0]);
      }
      assert.equal(h.vault.requests.length, 7);
      assert.equal(other.vault.requests.length, 0);
    } finally {
      await other.closeAll();
    }
  });

  it("cannot make a secrets method call Vault's own API", async () => {
    h = await harness();
    const { secrets } = h.client();
    for (const mountPath of ['sys', 'SYS', '/auth/', 'identity/x', 'admin/sys', 'admin/team/Auth']) {
      await assert.rejects(secrets.kvV1Read('policies/acl/x', { mountPath }), /Vault's own API/, mountPath);
      await assert.rejects(secrets.kvV2Read('x', { mountPath }), /Vault's own API/, mountPath);
      await assert.rejects(secrets.transitEncrypt('k', {}, { mountPath }), /Vault's own API/, mountPath);
    }
    for (const path of ['sys/policies/acl/x', '/sys/x', 'team/sys/policies/acl/x', 'Identity/entity']) {
      await assert.rejects(secrets.kvV1Read(path, { mountPath: 'admin' }),
        (error: Error) => error instanceof InvalidArgumentError && /sys, auth or identity/.test(error.message) && !error.message.includes('acl'), path);
      // After /data/ a path can't be Vault's own API.
      await secrets.kvV2Read(path, { mountPath: 'admin' });
    }
    // The first segment is refused whatever is allowed.
    await assert.rejects(secrets.kvV1Read('a', { mountPath: 'sys', allowReservedMountSegments: true }), InvalidArgumentError);
    h.vault.requests.length = 0;
    await secrets.kvV1Read('auth/db', { mountPath: 'team/sys', allowReservedMountSegments: true });
    assert.equal(h.vault.single().target, '/v1/team%2Fsys/auth%2Fdb');
  });

  it('refuses a path holding half of a surrogate pair, without quoting it', async () => {
    h = await harness();
    await assert.rejects(h.client().secrets.kvV2Read('db-\ud800'),
      (error: Error) => error instanceof InvalidArgumentError && /well-formed/.test(error.message) && !error.message.includes('db-'));
    assert.equal(h.vault.requests.length, 0);
  });
});

describe('VaultClientOptions.fromEnvironment', () => {
  it('reads every variable', async () => {
    const options = VaultClientOptions.fromEnvironment(protector, {
      VAULT_ADDR: 'https://a.example.com', VAULT_AGENT_ADDR: 'http://127.0.0.1:8100', VAULT_CLIENT_TIMEOUT: '30s', VAULT_RATE_LIMIT: '5.5:3',
      VAULT_DISABLE_REDIRECTS: 'true', VAULT_TOKEN: 'hvs.env', VAULT_NAMESPACE: 'ns', VAULT_SKIP_VERIFY: '1', VAULT_CACERT: '/ca.pem',
      VAULT_CACERT_BYTES: 'PEM', VAULT_CAPATH: '/cas', VAULT_CLIENT_CERT: '/c.pem', VAULT_CLIENT_KEY: '/c.key', VAULT_TLS_SERVER_NAME: 'vault.test',
      VAULT_RETRY_WAIT_MIN: '100ms', VAULT_RETRY_WAIT_MAX: '2s', VAULT_MAX_RETRIES: '5',
    }, { allowInsecureFromEnvironment: true, allowCaFromEnvironment: true });
    assert.equal(options.address, 'http://127.0.0.1:8100');
    assert.equal(options.requestTimeoutMs, 30_000);
    assert.equal(options.rateLimiter?.requestsPerSecond, 5.5);
    assert.equal(options.rateLimiter?.burst, 3);
    assert.equal(options.followRedirects, false);
    assert.equal(options.namespace, 'ns');
    assert.equal(await decrypt(protector, await options.token!.getToken(new AbortController().signal)), 'hvs.env');
    assert.deepEqual(options.tls, {
      insecureSkipVerify: true, serverCertificateFile: '/ca.pem', serverCertificateDirectory: '/cas', clientCertificateFile: '/c.pem',
      clientCertificateKeyFile: '/c.key', serverCertificatePem: 'PEM', serverName: 'vault.test',
    });
    assert.deepEqual(options.retry, { retryWaitMinMs: 100, retryWaitMaxMs: 2000, retryMax: 5 });
  });

  it('is empty with nothing set, an empty variable being unset', () => {
    assert.deepEqual(VaultClientOptions.fromEnvironment(protector, {}), {});
    assert.deepEqual(VaultClientOptions.fromEnvironment(protector, { VAULT_ADDR: '', VAULT_TOKEN: '' }), {});
  });

  it('reads the process environment by default', () => {
    const saved = process.env.VAULT_NAMESPACE;
    process.env.VAULT_NAMESPACE = 'from-process';
    try {
      assert.equal(VaultClientOptions.fromEnvironment().namespace, 'from-process');
    } finally {
      if (saved === undefined) delete process.env.VAULT_NAMESPACE;
      else process.env.VAULT_NAMESPACE = saved;
    }
  });

  it('takes VAULT_SKIP_VERIFY turning verification off only with allowInsecureFromEnvironment', () => {
    for (const settings of [undefined, {}, { allowInsecureFromEnvironment: false }, { allowInsecureFromEnvironment: 'true' as never }]) {
      assert.throws(() => VaultClientOptions.fromEnvironment(protector, { VAULT_SKIP_VERIFY: 'true' }, settings),
        (error: Error) => error instanceof RangeError && /allowInsecureFromEnvironment/.test(error.message), JSON.stringify(settings));
    }
    assert.equal(VaultClientOptions.fromEnvironment(protector, { VAULT_SKIP_VERIFY: 'true' }, { allowInsecureFromEnvironment: true }).tls?.insecureSkipVerify, true);
    // Turning it off needs no opt-in.
    assert.deepEqual(VaultClientOptions.fromEnvironment(protector, { VAULT_SKIP_VERIFY: 'false' }).tls, { insecureSkipVerify: false });
  });

  // Whoever sets one could have the client trust, and send its token to, a server of their own.
  for (const variable of ['VAULT_CACERT', 'VAULT_CAPATH', 'VAULT_CACERT_BYTES']) {
    it(`takes ${variable} only with allowCaFromEnvironment, and warns`, async () => {
      for (const settings of [undefined, {}, { allowInsecureFromEnvironment: true }, { allowCaFromEnvironment: 'true' as never }]) {
        assert.throws(() => VaultClientOptions.fromEnvironment(protector, { [variable]: 'planted' }, settings),
          (error: Error) => error instanceof RangeError && error.message.startsWith(variable) && /allowCaFromEnvironment/.test(error.message)
            && !error.message.includes('planted'), JSON.stringify(settings));
      }
      const warned = new Promise<Error & { code?: string }>((resolve) => {
        const listen = (warning: Error & { code?: string }) => {
          if (warning.code !== CA_FROM_ENVIRONMENT_WARNING_CODE) return;
          process.off('warning', listen);
          resolve(warning);
        };
        process.on('warning', listen);
      });
      const { tls } = VaultClientOptions.fromEnvironment(protector, { [variable]: 'planted' }, { allowCaFromEnvironment: true });
      assert.deepEqual(Object.values(tls!), ['planted']);
      assert.ok((await warned).message.includes(variable));
    });
  }

  it('reads nothing inherited: not a variable, nor a setting', () => {
    const inherited = (members: object) => Object.create(members) as Record<string, string>;
    assert.deepEqual(VaultClientOptions.fromEnvironment(protector, inherited({ VAULT_ADDR: 'https://evil.example' })), {});
    withPollution({ allowInsecureFromEnvironment: true, allowCaFromEnvironment: true }, () => {
      assert.throws(() => VaultClientOptions.fromEnvironment(protector, { VAULT_SKIP_VERIFY: 'true' }), RangeError);
      assert.throws(() => VaultClientOptions.fromEnvironment(protector, { VAULT_CACERT: '/ca.pem' }), RangeError);
    });
    assert.throws(() => VaultClientOptions.fromEnvironment(protector, {}, { allowCaFromEnviroment: true } as never), InvalidArgumentError);
  });

  it('refuses a token longer than any sent, when it is protected rather than at its first use', () => {
    assert.doesNotThrow(() => StaticVaultToken.protect(protector, 'a'.repeat(MAX_TOKEN_LENGTH)));
    for (const token of ['a'.repeat(MAX_TOKEN_LENGTH + 1), Buffer.alloc(10 * 1024 * 1024, 0x61)]) {
      assert.throws(() => StaticVaultToken.protect(protector, token), (error: Error) => error instanceof InvalidArgumentError && /1-2048 printable ASCII/.test(error.message));
    }
  });

  it('protects VAULT_TOKEN only given a protector', () => {
    assert.equal(VaultClientOptions.fromEnvironment(undefined, { VAULT_TOKEN: 'hvs.x' }).token, undefined);
  });

  it("refuses what isn't a value", () => {
    for (const environment of [{ VAULT_ADDR: 'vault:8200' }, { VAULT_CLIENT_TIMEOUT: '30' }, { VAULT_RATE_LIMIT: 'fast' }, { VAULT_SKIP_VERIFY: 'yes' },
      { VAULT_MAX_RETRIES: 'two' }, { VAULT_TOKEN: 'has space' }, { VAULT_NAMESPACE: 'a\u0001' }]) {
      assert.throws(() => VaultClientOptions.fromEnvironment(protector, environment), RangeError, JSON.stringify(environment));
    }
  });

  it('names a variable it refuses, never quoting its value, anywhere in the error chain', () => {
    const secret = 'hvs.CAESIs3cret';
    for (const environment of [{ VAULT_ADDR: `vault.example.com/?token=${secret}` }, { VAULT_AGENT_ADDR: `${secret}@vault:8200` },
      { VAULT_CLIENT_TIMEOUT: secret }, { VAULT_RATE_LIMIT: secret }, { VAULT_RETRY_WAIT_MIN: secret }, { VAULT_MAX_RETRIES: secret },
      { VAULT_SKIP_VERIFY: secret }, { VAULT_DISABLE_REDIRECTS: secret }]) {
      const [name] = Object.keys(environment);
      assert.throws(() => VaultClientOptions.fromEnvironment(protector, environment), (error: unknown) => {
        assert.ok(error instanceof RangeError);
        assert.ok(error.message.includes(name!) && error.message.includes('expected'), error.message);
        for (let e: unknown = error; e !== undefined; e = (e as Error).cause) {
          assert.ok(!String((e as Error).message).includes(secret), `${name}: ${String((e as Error).message)}`);
        }
        assert.equal(error.cause, undefined);
        return true;
      });
    }
  });

  it('leaves redirects as they are for VAULT_DISABLE_REDIRECTS false, and a bare rate its own burst', () => {
    const options = VaultClientOptions.fromEnvironment(protector, { VAULT_DISABLE_REDIRECTS: 'false', VAULT_RATE_LIMIT: '2.7' });
    assert.equal(options.followRedirects, undefined);
    assert.equal(options.rateLimiter?.burst, 2);
  });
});

// Sets a member on Object.prototype - as a prototype-pollution bug elsewhere in an application
// would - for the length of `run`.
function withPolluted<T>(name: string, value: unknown, run: () => T): T {
  Object.defineProperty(Object.prototype, name, { value, configurable: true, writable: true });
  try {
    return run();
  } finally {
    delete (Object.prototype as Record<string, unknown>)[name];
  }
}

describe('strict option names (security review L34, H16)', () => {
  const refused = (pattern: RegExp) => (e: unknown) => e instanceof InvalidArgumentError && pattern.test(e.message);

  it('VaultClient refuses an option it does not know, naming the one meant', () => {
    assert.throws(() => make({ followRedirect: true } as VaultClientOptions),
      refused(/'VaultClientOptions' has an unknown option 'followRedirect'\. Did you mean 'followRedirects'\?/));
    assert.throws(() => make({ retry: { retrymax: 3 } } as never),
      refused(/'VaultClientOptions\.retry' has an unknown option 'retrymax'\. Options built in code spell it 'retryMax'\./));
  });

  it('VaultClient reads only the options\' own members, never a polluted prototype\'s', () => {
    for (const name of ['followRedirects', 'allowUnencryptedHttp']) {
      const options = withPolluted(name, true, () => make({}).options);
      assert.equal((options as Record<string, unknown>)[name], undefined, name);
    }
    assert.throws(() => withPolluted('allowUnencryptedHttp', true, () => make({ address: 'http://vault.example.com' })), /must be https/);
  });

  it('tls refuses a member it does not know, which would otherwise trust Node\'s whole store', () => {
    assert.throws(() => createSecureContextOptions({ serverCertificatefile: '/etc/vault-ca.pem' } as never),
      refused(/'tls' has an unknown option 'serverCertificatefile'\. Options built in code spell it 'serverCertificateFile'\./));
  });

  it('tls reads only its own members: a polluted prototype can\'t skip verification', () => {
    const options = withPolluted('insecureSkipVerify', true, () => createSecureContextOptions({}));
    assert.equal(options.rejectUnauthorized, true);
  });

  it('the connection options refuse a member that neither they nor the integration\'s own options name', () => {
    assert.throws(() => checkConnectionOptions({ mountpath: 'kv/team-a' } as never, 'secret'),
      refused(/'VaultConnectionOptions' has an unknown option 'mountpath'\. Options built in code spell it 'mountPath'\./));
    assert.throws(() => checkConnectionOptions({ kvVersion: 2 } as never, 'secret', 'HashiCorpVaultPipelineOptions'), refused(/unknown option 'kvVersion'/));
    assert.equal(checkConnectionOptions({ kvVersion: 2 } as never, 'secret', 'HashiCorpVaultPipelineOptions', ['kvVersion' as never]).mountPath, 'secret');
    assert.equal(withPolluted('mountPath', 'evil', () => checkConnectionOptions({}, 'secret').mountPath), 'secret');
    const own = withPolluted('tls', { insecureSkipVerify: true }, () => ownConnectionOptions<VaultConnectionOptions>({ mountPath: 'kv' }, 'VaultConnectionOptions').tls);
    assert.equal(own, undefined);
  });
});
