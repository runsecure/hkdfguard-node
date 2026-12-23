// What the generated API calls: the client's one way of sending a request, and how paths and
// queries are built. Its own module, so the generated classes and the client don't import each other.
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import type { VaultRequestOptions } from './client-options.js';
import type { JsonValue, JsonWriter } from './json.js';
import type { VaultResponse } from './response.js';

/** A request's query parameters, in the order they were added. */
export type Query = [string, string][];

/** The key of the method a {@link VaultSender} sends with: not a name, so it stays off the client's public surface. */
export const SEND: unique symbol = Symbol('VaultSender.send');

/** Sends requests for the generated API: a VaultClient. */
export interface VaultSender {
  /**
   * Sends a request - with the body `body` writes, if any - and reads Vault's response into a
   * {@link VaultResponse}, its data read with `reader`; undefined if it has no body.
   */
  [SEND]<T>(
    method: string, path: string, body: ((writer: JsonWriter) => void) | undefined, query: Query, options: VaultRequestOptions | undefined,
    reader: (json: JsonValue) => T | undefined,
  ): Promise<VaultResponse<T> | undefined>;
}

const UNRESERVED = /[A-Za-z0-9\-_.~]/;
const encoder = new TextEncoder();

// Whether a path, as Vault will read it (percent-decoded), holds a "." or ".." segment. Vault's
// router answers a path holding one with a redirect to the path with it resolved - another
// mount's, "secret/data/../../sys/..." - which a client following redirects would take, token and all.
function hasDotSegment(path: string): boolean {
  return path.split('/').some((segment) => segment === '.' || segment === '..');
}

/** `options`' mount path, leading and trailing '/' trimmed, or `defaultMountPath`. */
export function mountPathOr(options: VaultRequestOptions | undefined, defaultMountPath: string): string {
  const mountPath = options?.mountPath;
  if (mountPath === undefined || mountPath === null) return defaultMountPath;
  if (typeof mountPath !== 'string') throw new TypeError('mountPath must be a string.');
  let start = 0;
  let end = mountPath.length;
  while (start < end && mountPath[start] === '/') start++;
  while (end > start && mountPath[end - 1] === '/') end--;
  return mountPath.slice(start, end) || defaultMountPath;
}

/**
 * `value` escaped for a path placeholder that may span segments - a KV or cubbyhole secret's `path`,
 * or a mount path, which may be nested: everything but A-Z, a-z, 0-9, '-', '_', '.' and '~'
 * percent-encoded as UTF-8, '/' included. Vault decodes a '%2F' back to '/', so the value's own
 * '/'s still separate segments there; a '.' or '..' segment is refused.
 * @throws TypeError value isn't a string, number or boolean
 */
export function escapePathSegment(value: string | number | boolean): string {
  if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') throw new TypeError('A path parameter must be a string.');
  // Escaped, a '/' is %2F - which Vault decodes back, so "../sys" would still climb out of the mount.
  // Not quoted: a path or name passed in may be a credential, and the message reaches logs.
  if (hasDotSegment(String(value))) throw new InvalidArgumentError(`A path parameter (${String(value).length} characters) holds a '.' or '..' segment.`);
  let escaped = '';
  for (const b of encoder.encode(String(value))) {
    const c = String.fromCharCode(b);
    escaped += b < 0x80 && UNRESERVED.test(c) ? c : `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
  }
  return escaped;
}

/**
 * `value` escaped for a path placeholder that names one item - a transit key, a role, a user name -
 * as {@link escapePathSegment} escapes it, refusing a '/' (or an already escaped '%2F') in it. Vault
 * decodes '%2F' back to '/' before routing, so a name holding one would reach a sibling endpoint:
 * the key name `victim/rotate` would rotate the key `victim`. The value isn't quoted in the error.
 * @param parameter the placeholder's name, for the error
 * @throws TypeError value isn't a string, number or boolean
 * An empty value is refused too: it would leave an empty segment (`transit/keys//rotate`), which Go's
 * router redirects to the cleaned path - a sibling endpoint (`transit/keys/rotate`).
 * @throws InvalidArgumentError value is empty, holds '/' or '%2F', or is a '.' or '..' segment
 */
export function escapeSingleSegment(value: string | number | boolean, parameter: string): string {
  if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') throw new TypeError('A path parameter must be a string.');
  const text = String(value);
  if (text === '') throw new InvalidArgumentError(`The path parameter ${parameter} names one item, so it may not be empty.`);
  if (text.includes('/') || /%2f/i.test(text)) {
    throw new InvalidArgumentError(`The path parameter ${parameter} names one item, so it may not hold a '/' (or '%2F'); validate names before passing them to the client.`);
  }
  return escapePathSegment(value);
}

/** `options`' query parameters, in a fresh array to add the endpoint's own to. */
export function queryParameters(options: VaultRequestOptions | undefined): Query {
  const parameters = options?.queryParameters;
  if (parameters === undefined || parameters === null) return [];
  if (!Array.isArray(parameters)) throw new TypeError('queryParameters must be an array of [name, value] pairs.');
  return parameters.map(([name, value]) => [String(name), String(value)]);
}

/** `value` as a query parameter: a boolean as true or false. */
export function formatQueryValue(value: string | number | boolean): string {
  return String(value);
}

/** `query`, sorted by name (values of one name keep their order) as Go's url.Values.Encode sorts it; "" for none. */
export function queryString(query: Query | undefined): string {
  if (query === undefined || query.length === 0) return '';
  const ordered = [...query].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return `?${ordered.map(([name, value]) => `${escapePathSegment(name)}=${escapePathSegment(value)}`).join('&')}`;
}

/**
 * `path` under /v1/, whether or not it starts with "/", "v1/" or "/v1/" already. It is sent as it is,
 * so it may hold no '?' or '#' - query parameters go in VaultRequestOptions.queryParameters, where
 * they are escaped - and, decoded as Vault decodes it, no "." or ".." segment.
 * Nor anything outside printable ASCII - a space, a control character such as a line break, or a
 * non-ASCII letter - which Node either refuses only as the request is made or sends as Latin-1, and
 * which would otherwise reach logs as it is: percent-encode it.
 * @throws TypeError path isn't a string
 * @throws InvalidArgumentError path holds '?', '#', a dot segment, or a character outside '!'-'~'
 */
export function v1Path(path: string): string {
  if (typeof path !== 'string') throw new TypeError('path must be a string.');
  const unprintable = path.search(/[^\x21-\x7e]/);
  if (unprintable >= 0) {
    throw new InvalidArgumentError(`The path (${path.length} characters) holds a character that isn't printable ASCII, at position ${unprintable}: `
      + 'percent-encode it.');
  }
  if (path.includes('?') || path.includes('#')) {
    throw new InvalidArgumentError(`The path (${path.length} characters) holds a '?' or '#': give query parameters as VaultRequestOptions.queryParameters.`);
  }
  if (hasDotSegment(path.replace(/%2e/gi, '.').replace(/%2f/gi, '/'))) {
    throw new InvalidArgumentError(`The path (${path.length} characters) holds a '.' or '..' segment.`);
  }
  if (path.startsWith('/v1/')) return path;
  if (path.startsWith('v1/')) return `/${path}`;
  if (path.startsWith('/')) return `/v1${path}`;
  return `/v1/${path}`;
}
