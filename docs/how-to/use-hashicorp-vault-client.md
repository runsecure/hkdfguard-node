# Call Vault's API with the HashiCorp Vault client

This page uses `VaultClient`, from `@runsecure/hkdfguard-integration-hashicorpvault`, to call
HashiCorp Vault's HTTP API from Node.js. It covers logging in, managing tokens, the KV and cubbyhole
secrets engines and the transit engine. Generic methods reach anything else Vault exposes.

`VaultClient` is a port of HashiCorp's
[vault-client-go](https://github.com/hashicorp/vault-client-go). It's generated from the same
OpenAPI spec, but only for the endpoints HkdfGuard needs. It's the Node counterpart of .NET's
`HkdfGuard.Integration.HashiCorpVault`, Java's and Python's `hkdfguard-integration-hashicorpvault`.
Like the rest of HkdfGuard, it holds Vault tokens only in protected form.

To read secrets into memory your application uses, prefer `HashiCorpVaultSecretCache`
(`@runsecure/hkdfguard-cache-hashicorpvault`). It reads each secret straight into a buffer of its
own and keeps it encrypted. `VaultClient` returns response data as ordinary strings and
`JsonValue`s, like any other API client.

## 1. Install the package

```bash
npm install @runsecure/hkdfguard-integration-hashicorpvault
```

It needs Node.js 22 or later, and has no third-party dependency: requests go through `node:http`
and `node:https`.

## 2. Create a client

A client needs a token protector: a protector on your application's key ring, created for
`VaultClient.TOKEN_PURPOSE`. Every token the client holds is encrypted with it.

```ts
import { VaultClient } from '@runsecure/hkdfguard-integration-hashicorpvault';

// keyRing is your application's KeyRing.
const tokenProtector = keyRing.createProtector(VaultClient.TOKEN_PURPOSE);
const vault = new VaultClient(tokenProtector, { address: 'https://vault.example.com:8200' });
```

Or read the options from the `VAULT_*` environment variables vault-client-go reads - `VAULT_ADDR`,
`VAULT_TOKEN` (protected with the protector you pass), `VAULT_NAMESPACE`, `VAULT_CLIENT_TIMEOUT`,
`VAULT_CACERT` and the other TLS variables, `VAULT_RATE_LIMIT`, the retry variables. TLS files are
read only from where administrators, or the `KeyFileTrust` you set as `tls.fileTrust`, could have
written them. `VAULT_SKIP_VERIFY=true` is refused unless you pass
`{ allowInsecureFromEnvironment: true }` as `fromEnvironment`'s third argument - for development
only - and then warns the process (code `HKDFGUARD_VAULT_TLS_UNVERIFIED`) each time it turns
certificate checks off. `VAULT_CACERT`, `VAULT_CAPATH` and `VAULT_CACERT_BYTES` are refused in the
same way unless you pass `{ allowCaFromEnvironment: true }`, and then warn with
`HKDFGUARD_VAULT_CA_FROM_ENVIRONMENT`: whoever can set one, together with `VAULT_ADDR`, could have the
client trust a server of their own. Set the CA in `tls` instead where you can:

```ts
const vault = new VaultClient(tokenProtector, VaultClientOptions.fromEnvironment(tokenProtector));
```

The address must be https, except on loopback (a local agent or dev server), unless you set
`allowUnencryptedHttp`. Set `requireHttps` to refuse http on loopback as well; the two can't be
combined. `http://localhost` connects to
127.0.0.1, never to whichever address a resolver gives the name; a Vault listening only on IPv6
loopback is `http://[::1]:8200`. Loopback http trusts the machine: with nothing listening on the
port (the agent stopped, say), any local account can listen there and be sent the token. Vault's certificate is verified whatever
`NODE_TLS_REJECT_UNAUTHORIZED` says: only `insecureSkipVerify` (`VAULT_SKIP_VERIFY`) turns that off.
Close the client when you're done: `vault.close()` releases its connections.

### TLS

`tls` takes `VaultTlsOptions`: PEM CA certificates and client certificate, or password-protected
PKCS#12 stores whose passwords are protected by the key ring - see the package README. Or pass an
`https.Agent` of your own as `agent`; the two can't be combined.

An `agent` of your own must set `rejectUnauthorized: true`, or it is refused. Left out, whether
Vault's certificate is verified would fall to Node's default, which `NODE_TLS_REJECT_UNAUTHORIZED=0`
turns off for the whole process; and the agent's options outrank anything the client could set per
request. One with a `checkServerIdentity` of its own is refused too, as it replaces the check that the
certificate is for Vault's host name. To skip verification on purpose, use `tls` with `insecureSkipVerify`, which logs a warning.

```ts
const agent = new https.Agent({ ca: readFileSync('vault-ca.pem'), rejectUnauthorized: true, minVersion: 'TLSv1.2' });
```

The client speaks TLS 1.2 or later, whatever `--tls-min-v1.0` or `tls.DEFAULT_MIN_VERSION` says. An
`agent` of your own that may allow anything older is refused: a `minVersion` below `TLSv1.2`, a
`secureProtocol` other than `TLSv1_2_method` or `TLSv1_2_client_method` (`TLS_method` has no
minimum, and can't be combined with `minVersion`), or the process default when it sets neither.
Set `minVersion: 'TLSv1.2'` on it.

The agent is checked when the client is made and again before every request, so changing its
options afterwards makes requests fail rather than quietly weakening them.

## 3. Log in, and use the token

A login's token is protected as the response is read; hand it to `setToken`:

```ts
vault.clearToken();
const login = await vault.auth.appRoleLogin({ roleId, secretId });
vault.setToken(login!.auth!.clientToken!);
```

A token you already hold is protected by `setToken(string)` or `protectToken(string)`. Pass a
`VaultTokenProvider` to `setToken` to log in, renew and replace tokens however you like; it's asked
once per request. A request can make itself with another token: `{ token: provider }` in its options.

## 4. Read and write secrets

```ts
await vault.secrets.kvV2Write('myapp/db', { data: { password: Buffer.from(password) } }, { mountPath: 'secret' });
const read = await vault.secrets.kvV2Read('myapp/db', { mountPath: 'secret' });
const version = read?.data?.metadata?.version?.asNumber();
```

A `Uint8Array` in a request body is written as a UTF-8 string without becoming one. The generic
methods reach any path, with or without its `/v1/`:

```ts
const health = await vault.read('sys/health');
await vault.write('cubbyhole/note', { text: 'hello' });
const keys = await vault.list('secret/metadata/myapp');
```

`readRaw` returns the response as it is - its status, headers and body stream - unparsed and not
bound by the request timeout or `maxResponseBytes`. Its body is a stream of its own, never Node's
response, which would lead back to the request and its token.

## 5. Transit

```ts
const encrypted = await vault.secrets.transitEncrypt('myapp-key', { plaintext: Buffer.from(data).toString('base64') });
const ciphertext = encrypted?.data?.ciphertext?.asString();
```

## 6. Per-request settings

Every method takes `VaultRequestOptions` last: `token`, `namespace`, `mfaCredentials`,
`responseWrappingTtlMs`, `customHeaders`, `requestCallbacks` and `responseCallbacks`, `mountPath`
for a generated method, `queryParameters`, `replicationForwardingMode`, and `signal` to abort the
request. A generic method's path is sent as it is, so it may hold no `?` or `#` - put query
parameters in `queryParameters`, where they are escaped - and no `.` or `..` segment, even
percent-encoded; a generated method's path parameters may hold no such segment either. Vault
would answer one with a redirect to another path.

A generated method's parameter that names one item - a transit key, a role, a user name - may
hold no `/` (nor `%2F`): Vault decodes `%2F` back to `/` before routing, so the key name
`victim/rotate` would otherwise rotate the key `victim`. Such a name is refused with
`InvalidArgumentError`, and nothing is sent. Only a KV or cubbyhole secret's `path`, and
`mountPath` (a mount may be nested, as `team/kv`), keep their `/`s. Still validate any name that
comes from outside your application before passing it to the client.

The client's own settings - `setNamespace`, `setMfaCredentials`, `setResponseWrapping`,
`setCustomHeaders`, the callbacks - apply to every request started afterwards; `copy()` gives a
client whose settings change independently.

## 7. Response wrapping

```ts
const wrapped = await vault.secrets.kvV2Read('myapp/db', { responseWrappingTtlMs: 300_000 });
const unwrapped = await vault.unwrap(wrapped!.wrapInfo!.token!, KvV2ReadResponse.read);
```

## 8. Errors, retries and timeouts

- `VaultResponseError`: Vault refused the request - its `statusCode`, the `errors` it listed.
  Its message quotes at most 512 characters of them, control characters replaced by spaces; `errors`
  has them whole.
  Any other answer - a JSON one listing no errors, a proxy's error page - is reported by its status
  alone, since it may hold a secret; the body (its first 64 KiB) is in `rawResponseBytes`. That
  property isn't enumerable, and `JSON.stringify(error)` leaves it out, so a logger that writes out
  an error's properties doesn't write the body. `requestUrl` has no query, fragment or user info. `VaultClient.isErrorStatus(error, 404)` finds it among an error's
  causes.
- `VaultRedirectError`: a redirect the client wouldn't follow. Redirects are off unless
  `followRedirects` is set, since they'd carry the token wherever they point; even then a redirect
  is followed only to the address's own host and port, or to a host `redirectHosts` names on any
  port (a cluster's other nodes, as their `api_addr` names them). A 3xx other than 301,
  302 or 307 is never followed, and never read as Vault's answer. `redirectLocation` and
  `requestUrl` have no query, fragment or user info.
- `VaultClientOptions.fromEnvironment` refuses a variable it can't read with a `RangeError` that
  names the variable and what it expected, never its value: `VAULT_ADDR`, say, can hold a credential.
- `VaultJsonError`: the answer isn't the JSON expected, or holds more than a million values
  (`MAX_JSON_VALUES`), which a body under `maxResponseBytes` can still do.
- Node's network error when Vault can't be reached, a DOMException named `TimeoutError` past
  `requestTimeoutMs` (60 seconds by default, its token, retries and redirect included; at most
  2,147,483,647 ms, the longest a Node timer holds, as are the retry waits), and the
  signal's reason when the request is aborted. A body longer than `maxResponseBytes` (32 MiB by
  default) fails the request with a `VaultRequestError` before more of it is read.

Failures are retried twice by default, waiting 1-1.5 seconds times the attempt. Which ones depends
on the method:

- A read (GET, HEAD, LIST) is retried as vault-client-go retries it: no answer (unless Vault's
  certificate was refused), 412, 429, and any 5xx but 501.
- A write (PUT, POST, DELETE) is retried only when Vault provably didn't act on it: the connection
  was never made, or Vault answered 412 or 429. A write whose answer was lost, or answered any 5xx
  (a proxy answers 502, 503 or 504 when it loses Vault's answer), may have been made, and a replay could create a second token or secret ID, write
  a second KV version, or rotate a key twice. This differs from vault-client-go, which replays it.
- `sys/wrapping/unwrap` and `sys/wrapping/rewrap` are never retried, under a namespace or a path
  prefix too: a wrapping token can be used once, and a replay after a lost answer fails as if the
  token had been stolen.

Change that with `retry` (`retryMax`, `retryWaitMinMs`, `retryWaitMaxMs`, `checkRetry`, `backoff`).
`checkRetry` is given the status, the failure, and the attempt's `method`, `path` and
`mayHaveReachedVault`. A policy that retries, say, transit encryption (a POST that changes nothing)
on a 502 can return true for that path and hand everything else to `defaultRetryPolicy`, passing
all three arguments along. Limit the request rate with
`rateLimiter: new VaultRateLimiter(rate, burst)`.

The client reads its options once, when it's created. `client.options` is a frozen copy, and
changing the object you passed (turning `followRedirects` on, say) changes nothing.

With `enforceReadYourWritesConsistency`, the client records the `X-Vault-Index` of a 2xx answer from
its own address, and only if it's a replication state. An error's, or a redirect target's, is
ignored. A request still answered 412 after its retries drops the states recorded (logged as event
4, `VaultReplicationStatesDropped`), so a state no node reaches can't fail every later request.

## 9. Regenerate the typed API

The typed methods and models in `src/generated/` are generated from the package's `openapi.json`,
for the operations its `generator.json` names. After changing `generator.json`, or after pulling a
newer spec from the Vault version you target (`vault read -format=json sys/internal/specs/openapi`),
regenerate from hkdfguard-node:

```bash
node scripts/generate-vault-client.mjs
```

It rewrites only the files that change, and the package's tests fail if the generated code is stale.
