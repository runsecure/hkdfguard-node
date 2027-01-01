import { InvalidArgumentError, wipe, type DataProtector, type KeyRing } from '@runsecure/hkdfguard-abstractions';

/** The longest token a {@link VaultTokenSource} may supply, in bytes (ASCII characters). */
export const MAX_TOKEN_LENGTH = 2048;

/**
 * The purpose to create the Vault client's token protector with -
 * `keyRing.createProtector(TOKEN_PURPOSE)` - so a token protected for the client can't be decrypted
 * as anything else, nor anything else as it. (The secret cache has a purpose of its own,
 * HashiCorpVaultSecretCache.TOKEN_PURPOSE.)
 */
export const TOKEN_PURPOSE = 'HkdfGuard.Integration.HashiCorpVault.Token';

/**
 * Supplies the Vault token every request of an integration that runs before there is a key ring -
 * the pipeline writer - is made with. Getting that token - logging in with AppRole, Kubernetes or
 * a certificate, renewing it, replacing it before it expires - is the source's job, not the
 * integration's, so any auth method can sit behind it. {@link StaticVaultTokenSource} is a token you
 * already hold.
 *
 * The token is copied, as ASCII bytes, into a buffer the integration owns and zeroes once the call is
 * done, rather than returned as a string, which JavaScript can't erase. ({@link VaultTokenProvider}
 * hands its token over protected by the key ring instead, for an integration that has one.)
 *
 * Asked once per call - not per retry. A token that is empty, over {@link MAX_TOKEN_LENGTH} or isn't
 * printable ASCII without spaces fails the call with an HkdfGuardError
 * (ERR_HKDFGUARD_INVALID_VAULT_TOKEN), quoting nothing. The integration waits at most its timeoutMs
 * for the source; one that takes longer fails the call with a TimeoutError. A source's failure fails
 * the call as it is, and isn't retried: retrying a login is the source's own business.
 */
export interface VaultTokenSource {
  /**
   * Copies the token to make the next request with into `destination`, as ASCII bytes, and returns
   * how many it wrote.
   * @param destination where to write the token: {@link MAX_TOKEN_LENGTH} bytes
   * @param signal aborted once the integration's timeout has passed, or the call that asked is
   *   aborted: pass it on to any call the source makes, and write nothing once it is aborted - the
   *   caller has stopped waiting. (A write after that lands in a buffer of the integration's own,
   *   zeroed once the source finishes, never in one the caller has let go.)
   */
  copyToken(destination: Uint8Array, signal: AbortSignal): Promise<number> | number;
}

/**
 * A token issued elsewhere - VAULT_TOKEN, say - held in a buffer of its own and zeroed on
 * {@link close}. Nothing renews or replaces it, so once it expires or is revoked every request fails
 * with 403.
 */
export class StaticVaultTokenSource implements VaultTokenSource {
  // Buffer.alloc, never the shared pool allocUnsafe draws from, so zeroing it reaches every copy this class made.
  readonly #token: Buffer;

  /**
   * @param token the token, copied. A string can't be erased: read it from the environment once,
   *   here, and keep no other reference to it - or hand over its bytes, and zero them once this returns.
   * @throws InvalidArgumentError token isn't a string or a Uint8Array, is empty, is over
   *   MAX_TOKEN_LENGTH, or isn't printable ASCII without spaces
   */
  constructor(token: string | Uint8Array) {
    if (typeof token !== 'string' && !(token instanceof Uint8Array)) throw new InvalidArgumentError('token must be a string or a Uint8Array.');
    if (!isValidToken(token) || token.length > MAX_TOKEN_LENGTH) {
      throw new InvalidArgumentError(`A Vault token is 1-${MAX_TOKEN_LENGTH} printable ASCII characters, with no spaces.`);
    }
    this.#token = Buffer.alloc(token.length);
    // Checked above - printable ASCII - so latin1 is the token exactly.
    if (typeof token === 'string') this.#token.write(token, 'latin1');
    else this.#token.set(token);
  }

  /** @throws InvalidArgumentError destination is too small for the token */
  copyToken(destination: Uint8Array): number {
    if (!(destination instanceof Uint8Array) || destination.length < this.#token.length) {
      throw new InvalidArgumentError(`The token is ${this.#token.length} characters; destination holds ${destination?.length}.`);
    }
    destination.set(this.#token);
    return this.#token.length;
  }

  /** Zeroes the token. A request made afterwards fails, its token no longer one. Safe to call more than once. */
  close(): void {
    wipe(this.#token);
  }
}

/**
 * Supplies the Vault token every request of an integration with a key ring - the Vault client, the
 * secret cache - is made with, protected: as that integration's token protector encrypted it
 * (`tokenProtector.encrypt(token)`), never the token itself. Getting that token - logging in with
 * AppRole, Kubernetes or a certificate, renewing it, replacing it before it expires - is the
 * provider's job, so any auth method can sit behind it. {@link StaticVaultToken} is a token you
 * already hold.
 *
 * Asked once per call - for the cache, once per fetch; the integration never keeps the token, and
 * decrypts it only to put it in that call's requests. A token that isn't protected so fails the
 * call. The integration waits at most its timeoutMs for the provider; one that takes longer fails the
 * call with a TimeoutError. A provider's failure fails the call as it is, and isn't retried: retrying
 * a login is the provider's own business.
 */
export interface VaultTokenProvider {
  /**
   * The token to make the next request with, protected by the integration's token protector.
   * @param signal aborted once the integration's timeout has passed, or the call that asked is
   *   aborted: pass it on to any call the provider makes
   */
  getToken(signal: AbortSignal): Promise<string> | string;
}

/**
 * A token issued elsewhere - VAULT_TOKEN, say - held only in protected form. Nothing renews or
 * replaces it, so once it expires or is revoked every request fails with 403.
 *
 * The protected form is encrypted under the ring's key of the moment. A ring that rotates and
 * retires keys (one with an ephemeral key) would leave it undecryptable once that version retires,
 * failing every request until restart; {@link keepCurrent}, or giving {@link protect} the ring, has
 * it encrypted again under each new key while the old one still decrypts. HashiCorpVaultSecretCache
 * does that for a StaticVaultToken it is given; a VaultClient has no ring, so for one, do it yourself.
 */
export class StaticVaultToken implements VaultTokenProvider {
  #protectedToken: string;
  // The ring holds its rotation callback weakly: this keeps it alive exactly as long as the token.
  #onRotated: (() => void) | undefined;

  /**
   * @param protectedToken the token as the integration's token protector protected it
   *   (`tokenProtector.encrypt(token)`), never the token itself; see {@link protect}
   * @throws TypeError protectedToken isn't a string
   * @throws InvalidArgumentError protectedToken is empty or whitespace
   */
  constructor(protectedToken: string) {
    if (typeof protectedToken !== 'string') throw new TypeError('protectedToken must be a string.');
    if (protectedToken.trim() === '') throw new InvalidArgumentError('The protected token must not be empty or whitespace.');
    this.#protectedToken = protectedToken;
  }

  /**
   * Protects `token` with `tokenProtector` - the protector the integration is given - and holds only
   * the result. A string can't be erased: read the token from the environment once, here, and keep
   * no other reference to it - or hand over its bytes, and zero them once this returns.
   * @param keyRing the ring tokenProtector is on, to keep the token encrypted under its current key
   *   as it rotates ({@link keepCurrent}); give it for any ring that retires keys
   * @throws TypeError tokenProtector or token is missing, or keyRing is null
   * @throws InvalidArgumentError token is empty, longer than MAX_TOKEN_LENGTH, or isn't printable ASCII without spaces
   */
  static protect(tokenProtector: DataProtector, token: string | Uint8Array, keyRing?: KeyRing): StaticVaultToken {
    if (tokenProtector === undefined || tokenProtector === null) throw new TypeError('tokenProtector must not be undefined.');
    if (typeof token !== 'string' && !(token instanceof Uint8Array)) throw new TypeError('token must be a string or a Uint8Array.');
    // Capped as every token sent is (copyTokenWithin), so one too long is refused here, not at its first use.
    if (token.length > MAX_TOKEN_LENGTH || !isValidToken(token)) {
      throw new InvalidArgumentError(`A Vault token is 1-${MAX_TOKEN_LENGTH} printable ASCII characters, with no spaces.`);
    }
    const result = new StaticVaultToken(tokenProtector.encrypt(token));
    return keyRing === undefined ? result : result.keepCurrent(tokenProtector, keyRing);
  }

  /**
   * Has `keyRing` re-encrypt this token with `tokenProtector`, a protector on that ring, each time a
   * new key version becomes current - before the version it superseded can retire - so the token keeps
   * decrypting for as long as the ring does. Call it as soon as the token is protected (for a login's
   * {@link VaultResponseAuth.clientToken}, on the response): a rotation before the call isn't seen. A
   * later call replaces an earlier one. A re-encryption that fails (the token isn't protected by
   * tokenProtector) leaves the token as it was, so the request that uses it fails as it would have. A
   * ring without addRotationCallback gives no notice, so the token isn't kept current.
   * @returns this token
   * @throws TypeError tokenProtector or keyRing is missing
   */
  keepCurrent(tokenProtector: DataProtector, keyRing: KeyRing): this {
    if (tokenProtector === undefined || tokenProtector === null) throw new TypeError('tokenProtector must not be undefined.');
    if (keyRing === undefined || keyRing === null) throw new TypeError('keyRing must not be undefined.');
    this.#onRotated = () => this.#reEncrypt(tokenProtector);
    keyRing.addRotationCallback?.(this.#onRotated);
    return this;
  }

  // Decrypts into a buffer, encrypts under the current key, swaps, zeroes. Quietly: a request still
  // reports a token that won't decrypt.
  #reEncrypt(tokenProtector: DataProtector): void {
    let token: Uint8Array | undefined;
    try {
      token = new Uint8Array(tokenProtector.maxDecryptedLength(this.#protectedToken));
      const length = tokenProtector.decrypt(this.#protectedToken, token);
      this.#protectedToken = tokenProtector.encrypt(token.subarray(0, length));
    } catch {
      // Left as it was: see above.
    } finally {
      wipe(token);
    }
  }

  getToken(): Promise<string> {
    return Promise.resolve(this.#protectedToken);
  }
}

/** Whether `token` can go in a header: non-empty printable ASCII, with no spaces. */
export function isValidToken(token: string | Uint8Array): boolean {
  if (token.length === 0) return false;
  for (let i = 0; i < token.length; i++) {
    const code = typeof token === 'string' ? token.charCodeAt(i) : token[i]!;
    if (code < 0x21 || code > 0x7e) return false;
  }
  return true;
}
