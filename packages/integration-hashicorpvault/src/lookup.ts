// Finding, in a response's own bytes, a token Vault sends back as plain data: auth/token/lookup and
// lookup-self answer with the token itself, as data.id.
import { wipe, type DataProtector } from '@runsecure/hkdfguard-abstractions';
import { JsonReader, JsonToken, MalformedJsonError } from '@runsecure/hkdfguard-abstractions/internal';
import { decryptToken } from './http.js';

export const ASTERISK = 0x2a;

/** Where a string's raw value - between its quotes, still escaped - lies in a body. */
export interface DataId {
  readonly start: number;
  readonly end: number;
}

/**
 * Whether `url` is one of the two endpoints that answer with a token, under any namespace prefix.
 * Judged by the URL the request was finally sent to, unescaped as Vault unescapes it: a path sent as
 * one escaped segment ("auth%2Ftoken") reaches the same endpoint.
 */
export function isTokenLookup(url: string): boolean {
  let path = new URL(url).pathname;
  try {
    path = decodeURIComponent(path);
  } catch {
    // An escape that isn't UTF-8 isn't in either endpoint's path; unescape the rest.
    path = path.replace(/%[0-7][0-9a-f]/gi, (escape) => decodeURIComponent(escape));
  }
  return /\/auth\/token\/lookup(?:-self)?\/*$/.test(path);
}

/**
 * Where each data.id string lies in `body`: a top-level "data" object's "id" members that are
 * strings, nothing nested deeper. A body that isn't JSON has those before the fault; reading it
 * refuses it next.
 */
export function findDataIds(body: Uint8Array): DataId[] {
  const ids: DataId[] = [];
  try {
    const reader = new JsonReader(body);
    if (!reader.read() || reader.token() !== JsonToken.StartObject) return ids;
    while (reader.read() && reader.token() === JsonToken.PropertyName) {
      const isData = reader.valueTextEquals('data');
      reader.read();
      if (!isData || reader.token() !== JsonToken.StartObject) {
        reader.skip();
        continue;
      }
      while (reader.read() && reader.token() === JsonToken.PropertyName) {
        const isId = reader.valueTextEquals('id');
        reader.read();
        if (isId && reader.token() === JsonToken.String) ids.push({ start: reader.tokenStart + 1, end: reader.bytesConsumed - 1 });
        else reader.skip();
      }
    }
  } catch (error) {
    if (!(error instanceof MalformedJsonError)) throw error;
  }
  return ids;
}

/**
 * Overwrites each of `ids` in `body` equal to the token `protectedToken` holds, decrypted into a
 * buffer zeroed after. One that doesn't decrypt is no token the client could have sent: ignored.
 */
export function redactIdsEqualTo(body: Uint8Array, ids: readonly DataId[], protector: DataProtector, protectedToken: string): void {
  let token: { buffer: Uint8Array; length: number };
  try {
    token = decryptToken(protector, protectedToken, 'the token protector');
  } catch {
    return;
  }
  try {
    const expected = token.buffer.subarray(0, token.length);
    for (const { start, end } of ids) {
      if (stringEquals(body.subarray(start - 1, end + 1), expected)) body.fill(ASTERISK, start, end);
    }
  } finally {
    wipe(token.buffer);
  }
}

// Whether the JSON string json holds, quotes included, is `expected` once unescaped.
function stringEquals(json: Uint8Array, expected: Uint8Array): boolean {
  const value = new Uint8Array(json.length);
  try {
    const reader = new JsonReader(json);
    reader.read();
    const length = reader.copyString(value);
    return Buffer.compare(value.subarray(0, length), expected) === 0;
  } finally {
    wipe(value);
  }
}
