import { aeadValueLength, InvalidArgumentError, wipe } from '@runsecure/hkdfguard-abstractions';
import { OVERHEAD, type AeadSession } from './session.js';

/*
 * The value form: the canonical, padded standard base64 of [nonce | ciphertext | tag], as ASCII
 * bytes. The raw sealed message lives only in scratch buffers, zeroed after each call; nothing here
 * goes through a string.
 */

/** The ASCII code of the standard-base64 digit for `v` (0-63), computed without branches or a table indexed by secret bits. */
function base64Digit(v: number): number {
  let c = v + 65; //              0-25 -> 'A'-'Z'
  c += ((25 - v) >> 8) & 6; //    26-51 -> 'a'-'z'
  c -= ((51 - v) >> 8) & 75; //   52-61 -> '0'-'9'
  c -= ((61 - v) >> 8) & 15; //   62 -> '+'
  c += ((62 - v) >> 8) & 3; //    63 -> '/'
  return c;
}

/**
 * `data` as padded standard base64, written straight into a new byte buffer - never through a
 * string - in time that depends only on its length. @internal Exported for tests.
 */
export function base64Bytes(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(Math.ceil(data.length / 3) * 4);
  let o = 0;
  let i = 0;
  for (; i + 3 <= data.length; i += 3) {
    const n = (data[i]! << 16) | (data[i + 1]! << 8) | data[i + 2]!;
    out[o++] = base64Digit((n >> 18) & 63);
    out[o++] = base64Digit((n >> 12) & 63);
    out[o++] = base64Digit((n >> 6) & 63);
    out[o++] = base64Digit(n & 63);
  }
  const remaining = data.length - i;
  if (remaining > 0) {
    const n = (data[i]! << 16) | (remaining === 2 ? data[i + 1]! << 8 : 0);
    out[o++] = base64Digit((n >> 18) & 63);
    out[o++] = base64Digit((n >> 12) & 63);
    out[o++] = remaining === 2 ? base64Digit((n >> 6) & 63) : 0x3d;
    out[o++] = 0x3d;
  }
  return out;
}

/** The 6-bit value of a standard-base64 digit, or -1 for any other byte. */
function digitValue(c: number): number {
  if (c >= 0x41 && c <= 0x5a) return c - 0x41;
  if (c >= 0x61 && c <= 0x7a) return c - 0x61 + 26;
  if (c >= 0x30 && c <= 0x39) return c - 0x30 + 52;
  if (c === 0x2b) return 62;
  if (c === 0x2f) return 63;
  return -1;
}

/**
 * Decodes `value` - canonical, padded standard base64 only: no whitespace, no URL-safe digits, no
 * missing or misplaced padding, and no stray bits in the last digit - into a new buffer, or returns
 * undefined for anything else. @internal Exported for tests.
 */
export function decodeValue(value: Uint8Array): Uint8Array | undefined {
  const length = value.length;
  if (length === 0 || length % 4 !== 0) return undefined;
  const padding = value[length - 1] === 0x3d ? (value[length - 2] === 0x3d ? 2 : 1) : 0;
  const out = new Uint8Array((length / 4) * 3 - padding);
  let o = 0;
  for (let i = 0; i < length; i += 4) {
    const last = i + 4 === length;
    const a = digitValue(value[i]!);
    const b = digitValue(value[i + 1]!);
    const c = last && padding === 2 ? 0 : digitValue(value[i + 2]!);
    const d = last && padding >= 1 ? 0 : digitValue(value[i + 3]!);
    // Canonical: the bits a padded group leaves unused must be zero.
    const stray = last && ((padding === 2 && (b & 0x0f) !== 0) || (padding === 1 && (c & 0x03) !== 0));
    if ((a | b | c | d) < 0 || stray) {
      wipe(out);
      return undefined;
    }
    const n = (a << 18) | (b << 12) | (c << 6) | d;
    out[o++] = (n >> 16) & 0xff;
    if (o < out.length) out[o++] = (n >> 8) & 0xff;
    if (o < out.length) out[o++] = n & 0xff;
  }
  return out;
}

/**
 * Seals `plaintext` with `session` and writes its value into `value`, returning the value's length.
 * `plaintext` is zeroed on success and on every failure.
 * @throws InvalidArgumentError value is smaller than aeadValueLength(plaintext.length)
 */
export function sealValue(session: AeadSession, plaintext: Uint8Array, value: Uint8Array, aad?: Uint8Array): number {
  const length = aeadValueLength(plaintext.length);
  if (value.length < length) {
    wipe(plaintext);
    throw new InvalidArgumentError(`The value buffer holds ${value.length} bytes; encrypting ${plaintext.length} bytes needs ${length}.`);
  }
  const sealed = new Uint8Array(plaintext.length + OVERHEAD);
  let encoded: Uint8Array | undefined;
  try {
    session.encrypt(plaintext, sealed, aad);
    encoded = base64Bytes(sealed);
    value.set(encoded);
    return encoded.length;
  } finally {
    wipe(sealed);
    wipe(encoded);
  }
}

/**
 * Decodes `value` strictly and opens it with `session` into `result`, returning the plaintext's length.
 * @throws InvalidArgumentError value isn't a canonical value of at least the nonce and tag, or result is too small
 * @throws AuthenticationFailedError the value was altered, its AAD differs, or it was encrypted under another algorithm or key
 */
export function openValue(session: AeadSession, value: Uint8Array, result: Uint8Array, aad?: Uint8Array): number {
  const sealed = decodeValue(value);
  if (sealed === undefined || sealed.length < OVERHEAD) {
    wipe(sealed);
    throw new InvalidArgumentError('The value is not canonical, padded, standard base64 of at least a nonce and tag.');
  }
  try {
    if (result.length < sealed.length - OVERHEAD) {
      throw new InvalidArgumentError(`The result buffer holds ${result.length} bytes; this value decrypts to ${sealed.length - OVERHEAD}.`);
    }
    return session.decrypt(sealed, result, aad);
  } finally {
    wipe(sealed);
  }
}
