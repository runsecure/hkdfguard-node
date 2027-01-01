// What every HkdfGuard Vault integration - the client, the KV secret cache and the pipeline
// writer - checks about Vault's address, the paths under it and how it is reached.
import { Agent as HttpAgent } from 'node:http';
import { isIPv4 } from 'node:net';
import * as tlsDefaults from 'node:tls';
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { ownOptions, optionalSwitch } from '@runsecure/hkdfguard-abstractions/internal';
import type { VaultTlsOptions } from './tls.js';

const PATH_SEGMENT = /^[A-Za-z0-9._-]+$/;

// What Vault itself serves directly under /v1/, and under each namespace's path: never where a
// secrets engine is mounted.
const RESERVED_SEGMENTS = new Set(['sys', 'auth', 'identity']);

/** The header every request carries its token in. */
export const TOKEN_HEADER = 'X-Vault-Token';

/** The header naming the Vault Enterprise namespace a request is made in, as VAULT_NAMESPACE does. */
export const NAMESPACE_HEADER = 'X-Vault-Namespace';

/**
 * The header every request carries, `X-Vault-Request: true`, as Vault's own clients send it: a
 * browser can't send it cross-origin without a preflight Vault refuses.
 */
export const REQUEST_HEADER = 'X-Vault-Request';

/** The fewest retries of a request that failed transiently an integration allows. */
export const MIN_RETRY_COUNT = 3;

/** The most retries of a request that failed transiently an integration allows. */
export const MAX_RETRY_COUNT = 10;

/** The longest wait between retries, in milliseconds, before the random 0-100 ms each adds. */
export const MAX_RETRY_DELAY_MS = 10_000;

/** The longest timeout, in milliseconds: the longest delay a Node timer keeps. */
export const MAX_TIMEOUT_MS = 2_147_483_647;

/** The timeout an integration uses when none is given: 30 seconds. */
export const DEFAULT_TIMEOUT_MS = 30_000;

/** The wait before the first retry an integration uses when none is given: 200 ms. */
export const DEFAULT_RETRY_DELAY_MS = 200;

/**
 * Where Vault's API is: whether over https, its host and port, the address's path with no trailing
 * '/' (Vault behind a reverse proxy; "" for none), and the path of /v1/ under it.
 */
export interface VaultApiBase {
  readonly https: boolean;
  readonly hostname: string;
  readonly port: number | undefined;
  readonly prefix: string;
  readonly base: string;
}

/**
 * Vault's API under `address`, refusing a unix socket, an address that would send what every
 * request `carries` in the clear (http anywhere but loopback, unless `options.allowUnencryptedHttp`)
 * or one that holds credentials, a query or a fragment.
 * @param options allowUnencryptedHttp (VaultClient's) allows http anywhere; without it, http is
 *   allowed only on loopback. requireHttps refuses http on loopback too, and can't be combined with it.
 * @throws InvalidArgumentError ERR_HKDFGUARD_INVALID_VAULT_ADDRESS; or both options are set
 */
export function apiBase(address: string, carries: string, options?: { allowUnencryptedHttp?: boolean; requireHttps?: boolean }): VaultApiBase {
  const allowHttp = optionalSwitch(options?.allowUnencryptedHttp, 'allowUnencryptedHttp');
  const requireHttps = optionalSwitch(options?.requireHttps, 'requireHttps');
  if (allowHttp && requireHttps) throw new InvalidArgumentError('Set allowUnencryptedHttp or requireHttps, not both: each contradicts the other.');
  // The message reaches logs, so quotes nothing of the address that may be a credential.
  const invalid = (problem: string) => new InvalidArgumentError(`Vault's address ${shownAddress(address)} ${problem}`, 'ERR_HKDFGUARD_INVALID_VAULT_ADDRESS');
  if (/^unix:/i.test(address)) {
    throw invalid("is a unix socket, which can't be connected to here: reach Vault (or its agent) over https, or http on loopback.");
  }

  // A scheme and a host, checked on the text: the URL parser would read "https:///host" as "https://host".
  let url: URL | undefined;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#\\]/.test(address)) {
    try {
      url = new URL(address);
    } catch {
      url = undefined;
    }
  }
  if (url === undefined || url.hostname === '') throw invalid("isn't absolute, e.g. https://vault.example.com:8200.");

  if (requireHttps && url.protocol !== 'https:') {
    throw invalid(`must be https, on loopback too: requireHttps is set, and every request carries ${carries}.`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && (isLoopback(url.hostname) || allowHttp))) {
    const allowed = options?.allowUnencryptedHttp === undefined ? '' : ', or with allowUnencryptedHttp';
    throw invalid(`must be https; http is allowed only on a loopback address (a local Vault Agent or dev server)${allowed}, `
      + `since every request carries ${carries}.`);
  }
  const authority = address.slice(address.indexOf('//') + 2).split(/[/?#]/, 1)[0]!;
  if (authority.includes('@') || url.username !== '' || url.password !== '' || address.includes('?') || address.includes('#')) {
    throw invalid('must not hold credentials, a query or a fragment.');
  }

  let prefix = url.pathname;
  while (prefix.endsWith('/')) prefix = prefix.slice(0, -1);
  return {
    https: url.protocol === 'https:',
    hostname: url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname,
    port: url.port === '' ? undefined : Number(url.port),
    prefix,
    base: `${prefix}/v1/`,
  };
}

// A caller's address as a message may quote it. One with an '@' isn't quoted at all: a password's
// own '#', '?' or '/' ends the authority early, so "https://admin:S3cr#tpw@vault" reads as the host
// "admin" and any part of it kept could be the start of the password (as .NET's VaultHttp.Redacted).
function shownAddress(address: string): string {
  return address.includes('@') ? "(not shown: it holds an '@', so part of it may be credentials)" : `'${withoutSecrets(address)}'`;
}

// A request's or redirect's URL as an error may keep it: without a query or fragment, and without whatever precedes
// the last '@' after its scheme - user info, however malformed. A password or a token put in an
// address by mistake is refused, but never repeated.
export function withoutSecrets(address: string): string {
  let shown = address.split(/[?#]/, 1)[0]!;
  const authority = shown.indexOf('//') + 2;
  const at = shown.lastIndexOf('@');
  if (authority >= 2 && at >= authority) shown = shown.slice(0, authority) + shown.slice(at + 1);
  else if (at >= 0) shown = shown.slice(at + 1);
  return shown;
}

/** '/'-separated segments, none empty, "." or "..": a path that stays where it's put. */
export function isValidPath(path: unknown): boolean {
  return typeof path === 'string' && path.split('/').every(isValidSegment);
}

/** One segment of a path: ASCII letters, digits, '-', '_' and '.', and not "." or "..". */
export function isValidSegment(segment: string): boolean {
  return PATH_SEGMENT.test(segment) && segment !== '.' && segment !== '..';
}

// The first of `path`'s '/'-separated segments that is Vault's own API, ignoring ASCII case.
function reservedSegment(path: string): string | undefined {
  return path.split('/').find((segment) => RESERVED_SEGMENTS.has(segment.toLowerCase()));
}

/**
 * Refuses a secrets engine's mount path that holds sys, auth or identity as one of its segments,
 * ignoring case. Those are Vault's own APIs - at the top level, and under every namespace, since
 * Vault Enterprise and HCP Vault take a namespace as a path prefix: a KV read with the mount path
 * "admin/sys" calls namespace admin's sys API. A mount path often comes from configuration; this
 * keeps what it can reach to secrets engines.
 * @param allowReservedMountSegments allows them after the first segment, for an engine that
 *   really is mounted at such a path ("team/sys"); the first is refused regardless
 * @throws InvalidArgumentError the mount path holds one of them where it may not
 */
export function checkSecretsMountPath(mountPath: string, allowReservedMountSegments = false): void {
  const segments = mountPath.split('/').filter((segment) => segment !== '');
  const first = reservedSegment(segments[0] ?? '');
  const nested = first ?? (allowReservedMountSegments ? undefined : reservedSegment(segments.slice(1).join('/')));
  if (nested === undefined) return;
  throw new InvalidArgumentError(`The mount path has the segment '${nested}', which is Vault's own API${first === undefined ? ' under a namespace' : ''} and never `
    + `where a secrets engine is mounted${first === undefined ? '; set allowReservedMountSegments if an engine really is mounted there.' : '.'}`);
}

/**
 * Whether `path` - a secret's path that goes straight after a secrets engine's mount path, as a KV
 * version 1 path does - may be sent: not if any of its segments is sys, auth or identity, ignoring
 * case, unless allowReservedMountSegments. When the mount path is really a namespace, the
 * mount path "admin" with the path "sys/policies/acl/x" - or "team/sys/policies/acl/x", in the
 * namespace admin/team - calls Vault's own API, whatever {@link checkSecretsMountPath} made of "admin".
 */
export function isAllowedSecretPathAfterMount(path: string, allowReservedMountSegments = false): boolean {
  return allowReservedMountSegments || reservedSegment(path) === undefined;
}

/**
 * The wait before retry number `retry` (0 for the first), in milliseconds: `baseDelayMs`, doubled
 * for each retry before it, at most {@link MAX_RETRY_DELAY_MS} - plus `jitterMs`.
 */
export function retryDelay(baseDelayMs: number, retry: number, jitterMs: number): number {
  const backoff = retry >= 30 ? MAX_RETRY_DELAY_MS : baseDelayMs * 2 ** retry;
  return Math.min(backoff, MAX_RETRY_DELAY_MS) + jitterMs;
}

/** How an integration reaches Vault, as its options name it, with every default applied. */
export interface VaultConnectionSettings {
  readonly mountPath: string;
  readonly namespace: string | undefined;
  readonly timeoutMs: number;
  readonly retryCount: number;
  readonly retryDelayMs: number;
}

/**
 * How the KV secret cache and the pipeline writer reach Vault: what their options share, checked
 * by {@link checkConnectionOptions}. Every member is optional.
 */
export interface VaultConnectionOptions {
  /** Where the secrets engine is mounted, e.g. "transit" or "kv/team-a"; each integration has its own default. */
  readonly mountPath?: string;

  /**
   * Allows sys, auth and identity as a segment of {@link mountPath} after its first, and of a KV
   * version 1 secret's path: only for an engine that really is mounted at such a path or holds such
   * secrets. Off (the default): Vault serves its own APIs at those names, under every namespace, so
   * a mount path that is really a namespace would reach them. A mount path whose first segment is
   * sys, auth or identity is refused whatever this says.
   */
  readonly allowReservedMountSegments?: boolean;

  /**
   * Refuses an http address even on loopback, where it is otherwise allowed for a local Vault Agent
   * or dev server: any process on the host may take that port while Vault isn't listening, and be
   * sent the token. Off by default.
   */
  readonly requireHttps?: boolean;

  /**
   * The Vault Enterprise namespace every request is made in, e.g. "team-a/prod"; undefined (the
   * default) for the root namespace. Sent as X-Vault-Namespace, as VAULT_NAMESPACE is.
   */
  readonly namespace?: string;

  /**
   * How long one attempt may take, in milliseconds: getting the token, or one request and Vault's
   * whole response. Default {@link DEFAULT_TIMEOUT_MS} (30 seconds); at most {@link MAX_TIMEOUT_MS}.
   * A call that keeps failing transiently makes up to {@link retryCount} + 1 attempts, with the waits
   * between them.
   */
  readonly timeoutMs?: number;

  /**
   * How many times a request that failed transiently is retried: one that got no answer (connection
   * refused or reset, DNS), lost its connection mid-response, timed out, or was answered 429 or a 5xx
   * other than 501 (Vault answers 503 while sealed or electing a leader). Anything else - 403, 400, a
   * token source's or provider's failure, the caller's abort - isn't retried.
   * {@link MIN_RETRY_COUNT}-{@link MAX_RETRY_COUNT}; default MIN_RETRY_COUNT.
   */
  readonly retryCount?: number;

  /**
   * The wait before the first retry, in milliseconds, doubling before each retry after it, up to
   * {@link MAX_RETRY_DELAY_MS}. Every wait also adds a random 0-100 ms, so many clients reconnecting
   * at once - after a network outage, say - don't all retry together. Zero to MAX_RETRY_DELAY_MS;
   * default {@link DEFAULT_RETRY_DELAY_MS}.
   */
  readonly retryDelayMs?: number;

  /**
   * The agent every https request is sent through, e.g.
   * `new https.Agent({ ca: readFileSync('vault-ca.pem'), rejectUnauthorized: true })` trusting a
   * private CA, or one presenting a client certificate (cert and key). It must set
   * `rejectUnauthorized: true`, allow only TLS 1.2 or later and have no `checkServerIdentity` of its
   * own; it is checked when the integration is made and again before every request (see checkCallerAgent). Not destroyed by
   * the integration. Undefined (the default) for the integration's own keep-alive agent: built from
   * {@link tls}, or verifying Vault's certificate and host name against Node's trust store (plus
   * NODE_EXTRA_CA_CERTS). Unused for an http address. Node never follows a redirect, whatever the
   * agent; one that is a proxy sends the token, and everything else a request carries, through it.
   * Refused together with tls.
   */
  readonly agent?: HttpAgent;

  /**
   * The CA certificates Vault's must chain to and the client certificate presented - PEM, or
   * password-protected PKCS#12 key stores whose passwords are protected by the key ring - read once,
   * when the integration is created, into the keep-alive agent it builds. Refused together with
   * {@link agent}. Unused for an http address.
   */
  readonly tls?: VaultTlsOptions;
}

const CONNECTION_FIELDS: (keyof VaultConnectionOptions)[] = [
  'mountPath', 'allowReservedMountSegments', 'requireHttps', 'namespace', 'timeoutMs', 'retryCount', 'retryDelayMs', 'agent', 'tls',
];

/**
 * A copy of `given` holding only its own members, refusing any that is neither a
 * VaultConnectionOptions member nor one `ownFields` names. An integration reads every option from
 * this copy, never from the caller's object: that one also inherits whatever a polluted
 * Object.prototype holds, such as a `tls` that turns certificate verification off.
 * @param where names the options in messages, e.g. "HashiCorpVaultSecretCacheOptions"
 * @throws InvalidArgumentError `given` isn't a plain object, or a member is unknown
 */
export function ownConnectionOptions<T extends VaultConnectionOptions>(
  given: T, where: string, ownFields: readonly Exclude<keyof T & string, keyof VaultConnectionOptions>[] = [],
): T {
  return ownOptions(given, [...CONNECTION_FIELDS, ...ownFields] as (keyof T & string)[], where);
}

/**
 * `given`'s connection settings, every default applied (the mount path `defaultMountPath`) and
 * checked: the agent and tls ({@link checkTlsOptions}), the types, then the values
 * ({@link checkConnectionSettings}). Only an undefined member takes its default: null is a value of
 * the wrong type. `given` may extend VaultConnectionOptions with the members `ownFields` names; any
 * other member is refused, and only its own members are read.
 * @param where names the options in messages, e.g. "HashiCorpVaultSecretCacheOptions"
 * @throws InvalidArgumentError a member is unknown, of the wrong type, or isn't a valid value
 */
export function checkConnectionOptions<T extends VaultConnectionOptions>(
  given: T, defaultMountPath: string, where = 'VaultConnectionOptions', ownFields: readonly Exclude<keyof T & string, keyof VaultConnectionOptions>[] = [],
): VaultConnectionSettings {
  // Only the options' own members, and none they don't know (security review L34, H16).
  const options = ownConnectionOptions(given, where, ownFields);
  const or = <T>(value: T | undefined, fallback: T): T => (value === undefined ? fallback : value);
  const settings: VaultConnectionSettings = {
    mountPath: or(options.mountPath, defaultMountPath),
    namespace: options.namespace,
    timeoutMs: or(options.timeoutMs, DEFAULT_TIMEOUT_MS),
    retryCount: or(options.retryCount, MIN_RETRY_COUNT),
    retryDelayMs: or(options.retryDelayMs, DEFAULT_RETRY_DELAY_MS),
  };
  if (typeof settings.mountPath !== 'string') throw new InvalidArgumentError('mountPath must be a string.');
  if (settings.namespace !== undefined && typeof settings.namespace !== 'string') throw new InvalidArgumentError('namespace must be a string.');
  for (const [name, value] of [['timeoutMs', settings.timeoutMs], ['retryCount', settings.retryCount], ['retryDelayMs', settings.retryDelayMs]] as const) {
    if (typeof value !== 'number') throw new InvalidArgumentError(`${name} must be a number.`);
  }
  checkTlsOptions(options.agent, options.tls);
  optionalSwitch(options.requireHttps, 'requireHttps');
  checkConnectionSettings(settings);
  checkSecretsMountPath(settings.mountPath, optionalSwitch(options.allowReservedMountSegments, 'allowReservedMountSegments'));
  return settings;
}

/**
 * Refuses `agent` and `tls` both set - each says how to connect - and checks their types, then a
 * caller's agent ({@link checkCallerAgent}).
 * @throws InvalidArgumentError agent isn't an http(s).Agent, tls isn't an object, both are set, or
 *   the agent doesn't verify Vault's certificate or may allow TLS older than 1.2
 */
export function checkTlsOptions(agent: unknown, tls: unknown): void {
  if (agent !== undefined && !(agent instanceof HttpAgent)) throw new InvalidArgumentError('agent must be an https.Agent.');
  if (tls !== undefined && (typeof tls !== 'object' || tls === null)) throw new InvalidArgumentError('tls must be a VaultTlsOptions object.');
  if (agent !== undefined && tls !== undefined) {
    throw new InvalidArgumentError('Set agent or tls, not both: an agent already says how to connect, and would ignore tls.');
  }
  if (agent !== undefined) checkCallerAgent(agent);
}

// The minimum versions and the legacy secureProtocol methods that allow only TLS 1.2 or later. No
// method pins TLS 1.3, and Node refuses a secureProtocol together with minVersion, so TLS_method,
// TLS_client_method and SSLv23_method (no minimum but OpenSSL's) can't be narrowed: they're refused.
const MODERN_MIN_VERSIONS = new Set(['TLSv1.2', 'TLSv1.3']);
const MODERN_PROTOCOL_METHODS = new Set(['TLSv1_2_method', 'TLSv1_2_client_method']);

type AgentTlsOptions = { rejectUnauthorized?: unknown; minVersion?: unknown; secureProtocol?: unknown; secureContext?: unknown; checkServerIdentity?: unknown };

/**
 * Refuses a caller's agent that doesn't verify Vault's certificate itself, or may allow TLS older
 * than 1.2. Checked when the integration is created, and again before each request: the agent's
 * options are read by Node when it connects, and a caller can change them in between.
 *
 * - `rejectUnauthorized` must be `true` on the agent. Left out, Node's default applies, which
 *   NODE_TLS_REJECT_UNAUTHORIZED=0 turns off for the whole process (and with no warning logged);
 *   and the agent's own options outrank a request's, so the integration can't set it per request.
 *   Skipping verification is {@link VaultTlsOptions.insecureSkipVerify}'s, which warns.
 * - `checkServerIdentity` must be left out (or be Node's own): it replaces the check that the
 *   certificate names Vault's host, so one that accepts everything would let any certificate a
 *   trusted CA issued, to anyone, stand for Vault. A name other than the address's is `servername`'s.
 * - The minimum TLS version: the agent's minVersion, or a secureProtocol, must allow only TLS 1.2 or
 *   later. When it sets neither, nor a secure context of its own, Node's default applies, which
 *   --tls-min-v1.0 and --tls-min-v1.1 lower. A secure context the agent brings carries its own
 *   versions, which can't be read back, and is left to its maker.
 * @throws InvalidArgumentError the agent fails either check
 */
export function checkCallerAgent(agent: HttpAgent): void {
  const options: AgentTlsOptions = (agent as HttpAgent & { options?: AgentTlsOptions }).options ?? {};
  if (options.rejectUnauthorized !== true) {
    throw new InvalidArgumentError(options.rejectUnauthorized === false
      ? "The agent doesn't verify Vault's certificate (rejectUnauthorized: false). Set rejectUnauthorized: true on it; to skip verification "
        + 'on purpose, use tls with insecureSkipVerify instead of an agent.'
      : "The agent doesn't set rejectUnauthorized: true, so whether Vault's certificate is verified would be left to Node's default, which "
        + 'NODE_TLS_REJECT_UNAUTHORIZED=0 turns off for the whole process. Set rejectUnauthorized: true on it.');
  }
  if (options.checkServerIdentity !== undefined && options.checkServerIdentity !== tlsDefaults.checkServerIdentity) {
    throw new InvalidArgumentError("The agent has a checkServerIdentity of its own, which replaces the check that the certificate names Vault's host. "
      + "Leave it out; if Vault's certificate names another host, set servername on the agent, or serverName in tls.");
  }
  const { secureProtocol } = options;
  if (secureProtocol !== undefined) {
    if (typeof secureProtocol === 'string' && MODERN_PROTOCOL_METHODS.has(secureProtocol)) return;
    throw new InvalidArgumentError(`The agent's secureProtocol (${String(secureProtocol)}) may allow TLS older than 1.2; Vault's tokens and secrets `
      + "travel only over TLS 1.2 or later. Set minVersion: 'TLSv1.2' on it in place of secureProtocol.");
  }
  const minimum = options.minVersion ?? (options.secureContext === undefined ? tlsDefaults.DEFAULT_MIN_VERSION : undefined);
  if (minimum !== undefined && !(typeof minimum === 'string' && MODERN_MIN_VERSIONS.has(minimum))) {
    throw new InvalidArgumentError(`The agent allows TLS older than 1.2 (${String(minimum)}); Vault's tokens and secrets travel only over TLS 1.2 or `
      + "later. Set minVersion: 'TLSv1.2' on it.");
  }
}

/**
 * Checks the values an integration's options share - already known to be of the right types.
 * @throws InvalidArgumentError the mount path or namespace isn't a Vault path, the timeout isn't
 *   positive or is over MAX_TIMEOUT_MS, the retry count isn't MIN_RETRY_COUNT-MAX_RETRY_COUNT or the
 *   retry delay isn't zero to MAX_RETRY_DELAY_MS
 */
export function checkConnectionSettings(settings: VaultConnectionSettings): void {
  if (!isValidPath(settings.mountPath)) throw new InvalidArgumentError(`The mount path '${settings.mountPath}' isn't a Vault path.`);
  if (settings.namespace !== undefined && !isValidPath(settings.namespace)) {
    throw new InvalidArgumentError(`The namespace '${settings.namespace}' isn't a Vault path.`);
  }
  if (!(settings.timeoutMs > 0 && settings.timeoutMs <= MAX_TIMEOUT_MS)) {
    throw new InvalidArgumentError(`The timeout must be positive, at most ${MAX_TIMEOUT_MS} ms; it is ${settings.timeoutMs}.`);
  }
  if (!Number.isInteger(settings.retryCount) || settings.retryCount < MIN_RETRY_COUNT || settings.retryCount > MAX_RETRY_COUNT) {
    throw new InvalidArgumentError(`The retry count must be ${MIN_RETRY_COUNT}-${MAX_RETRY_COUNT}; it is ${settings.retryCount}.`);
  }
  if (!(settings.retryDelayMs >= 0 && settings.retryDelayMs <= MAX_RETRY_DELAY_MS)) {
    throw new InvalidArgumentError(`The retry delay must be zero to ${MAX_RETRY_DELAY_MS} ms; it is ${settings.retryDelayMs}.`);
  }
}

/**
 * Whether `hostname` - as the URL parser normalized it, IPv6 with or without its brackets - is
 * localhost or an IP literal on the loopback network. No name is resolved here, nor when the request
 * is sent: see {@link connectTo}.
 */
export function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || (isIPv4(hostname) && hostname.startsWith('127.')) || hostname === '[::1]' || hostname === '::1';
}

/** Where a request connects, and the Host header it must then carry (undefined for Node's own). */
export interface VaultConnectTarget {
  readonly hostname: string;
  readonly host: string | undefined;
}

/**
 * Where a request to `hostname` and `port` connects. Over http the name localhost is never given to
 * the resolver: it connects to 127.0.0.1, still naming localhost in its Host header. A resolver
 * answers localhost with ::1 as well as 127.0.0.1, and Node tries each; with Vault (or its agent)
 * listening on only one, any local account could listen on the other, on the same port, and be sent
 * the token - http has nothing to tell it from Vault. Over https the certificate does, so the name is
 * resolved as any other. A Vault listening only on ::1 is reached as http://[::1]:port.
 */
export function connectTo(https: boolean, hostname: string, port: number | undefined): VaultConnectTarget {
  if (https || hostname.toLowerCase() !== 'localhost') return { hostname, host: undefined };
  return { hostname: '127.0.0.1', host: port === undefined ? 'localhost' : `localhost:${port}` };
}
