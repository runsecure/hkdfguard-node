// The errors a VaultClient reports Vault's refusals, and answers that aren't what was expected, as.
import { HkdfGuardError } from '@runsecure/hkdfguard-abstractions';
import { quotedErrors } from './body.js';
import { withoutSecrets } from './connection.js';
import { VaultRequestError } from './errors.js';

/**
 * Vault answered a {@link VaultClient} request with a status outside 200-399 - vault-client-go's
 * ResponseError. A request that gets no answer (Vault unreachable, say) rejects with Node's own
 * network error instead.
 */
export class VaultResponseError extends VaultRequestError {
  /**
   * The most of a response body kept in {@link rawResponseBytes}: 64 KiB, enough for any error page
   * or metadata Vault answers with.
   */
  static readonly MAX_RAW_RESPONSE_BYTES = 64 * 1024;

  /** The errors Vault listed in its response; empty if it listed none. */
  readonly errors: readonly string[];
  /**
   * The response body, when it held no errors to list - its first {@link MAX_RAW_RESPONSE_BYTES}
   * bytes; undefined otherwise. It may hold a secret, so it isn't enumerable: a logger that writes
   * out an error's own properties, or `JSON.stringify`, leaves it out. Zero it once read.
   */
  declare readonly rawResponseBytes: Uint8Array | undefined;
  /** The method of the request Vault refused. */
  readonly requestMethod: string;
  /**
   * The URL of the request Vault refused, without its query, fragment or user info - which may hold
   * a secret - and without its token (which is never in a URL).
   */
  readonly requestUrl: string;

  constructor(message: string, statusCode: number, errors: readonly string[], rawResponseBytes: Uint8Array | undefined, requestMethod: string,
    requestUrl: string) {
    super(message, { statusCode });
    this.errors = Object.freeze([...errors]);
    // A copy - Buffer's slice would be a view - of a body that is zeroed once read.
    const kept = rawResponseBytes === undefined ? undefined : Uint8Array.from(rawResponseBytes.subarray(0, VaultResponseError.MAX_RAW_RESPONSE_BYTES));
    Object.defineProperty(this, 'rawResponseBytes', { value: kept, enumerable: false, writable: false, configurable: false });
    this.requestMethod = requestMethod;
    this.requestUrl = withoutSecrets(requestUrl);
  }

  /**
   * What `JSON.stringify` writes: the name, code, message, status, method and URL, and the errors
   * as the message quotes them (control characters replaced, the text cut short) - never
   * {@link rawResponseBytes}.
   */
  toJSON(): Record<string, unknown> {
    return {
      name: this.name, code: this.code, message: this.message, statusCode: this.statusCode,
      requestMethod: this.requestMethod, requestUrl: this.requestUrl,
      errors: this.errors.length === 0 ? [] : [quotedErrors(this.errors, ', ')],
    };
  }
}

/**
 * Vault answered a {@link VaultClient} request with a redirect the client wouldn't follow: redirects
 * are off ({@link VaultClientOptions.followRedirects}), it was the request's second, it would go from
 * https to http, its location couldn't be read, or it was a 3xx other than 301, 302 or 307 (never
 * followed, and never read as Vault's answer) - vault-client-go's RedirectError.
 */
export class VaultRedirectError extends VaultRequestError {
  /** Why the redirect wasn't followed. */
  readonly reason: string;
  /** Where the redirect pointed, without its query, fragment or user info, if that could be read; undefined otherwise. */
  readonly redirectLocation: string | undefined;
  /** The method of the redirected request. */
  readonly requestMethod: string;
  /** The URL of the redirected request, without its query, fragment or user info. */
  readonly requestUrl: string;

  constructor(statusCode: number, reason: string, redirectLocation: string | undefined, requestMethod: string, requestUrl: string) {
    super(`${statusCode}: redirect error: ${reason}`, { statusCode });
    this.reason = reason;
    this.redirectLocation = redirectLocation === undefined ? undefined : withoutSecrets(redirectLocation);
    this.requestMethod = requestMethod;
    this.requestUrl = withoutSecrets(requestUrl);
  }
}

/**
 * A response Vault returned isn't the JSON a {@link VaultClient} method reads: malformed, or a value
 * of another type where a model expects an object, a number or a date-time. Its message never quotes
 * the response, which may hold a secret.
 */
export class VaultJsonError extends HkdfGuardError {
  constructor(message: string) {
    super('ERR_HKDFGUARD_VAULT_JSON', message);
  }
}
