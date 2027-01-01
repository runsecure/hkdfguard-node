import {
  cacheMatchKey, InvalidArgumentError, UnsupportedPlatformError, validateServiceName, wipe, type ProtectedReadOnlyCache,
} from '@runsecure/hkdfguard-abstractions';
import {
  NativeCapabilities, NativeContractError, SECRET_MAX_LENGTH, SECRET_NAME_MAX_LENGTH, SECRET_WRAPPED_MAX_LENGTH, Status,
} from '@runsecure/hkdfguard-native-interop';
import { mapSecretStatus, NativeKeyIdentity } from './errors.js';
import { isFullyQualified } from './factory.js';
import { installedNative, type NativeAead } from './nativeaead.js';

/** The protected-secret files a NativeSecretSource reads: each secret's name and its file's full path. */
export type ProtectedSecretFiles = Readonly<Record<string, string>> | ReadonlyMap<string, string>;

const SECRET_NAME = /^[a-z0-9._-]+$/;

/**
 * Whether `name` is a secret name the native library accepts: 1 to 64 bytes of lowercase ASCII
 * letters, digits, '.', '_' and '-'. Uppercase is refused, not folded, because the library binds the
 * exact name into the secret's wrapping key.
 */
export function isValidSecretName(name: string | undefined | null): boolean {
  return typeof name === 'string' && name.length >= 1 && name.length <= SECRET_NAME_MAX_LENGTH && SECRET_NAME.test(name);
}

/**
 * Why a library without the secrets group can't be used: on Linux, an old or broken install;
 * elsewhere, protected secrets don't exist, and the certificate belongs in the OS store.
 */
export function noSecretsMessage(isLinux: boolean): string {
  return isLinux
    ? 'The installed native HkdfGuard library does not support protected secrets: it is older than 0.9.4, or broken. Install hkdfguard 0.9.4 or later.'
    : 'Protected-secret files are Linux only. On macOS, load the certificate from the keychain (CertificateOptions macOS, "MacOS" in configuration); '
      + 'on Windows, from the certificate store (CertificateOptions windows, "Windows"). Neither needs a password.';
}

interface Internals {
  native?: NativeAead;
  platform?: NodeJS.Platform;
  /** Receives each decrypt's secret buffer once it has been zeroed. */
  secretReleased?: (secret: Uint8Array) => void;
}

let pending: Internals | undefined;

/** Tests only: a source over a stand-in for the library. Never exported from the package index. */
export function secretSourceForTests(serviceName: string, files: ProtectedSecretFiles, internals: Internals): NativeSecretSource {
  pending = internals;
  try {
    return new NativeSecretSource(serviceName, files);
  } finally {
    pending = undefined;
  }
}

/**
 * A ProtectedReadOnlyCache over protected-secret files - passwords written by `hkdfguard protect`,
 * each wrapped under a service's KEK and bound to its secret name - for the certificate loader's
 * password source, say (spec §10). Only the native library reads the files, with its ownership,
 * permission and key file root checks: this process handles each path as a string.
 *
 * Linux only: a certificate file there needs its password kept somewhere. On macOS a certificate
 * comes from the keychain, and on Windows from the certificate store; neither needs a password, so
 * those libraries don't protect secrets and this class can't be constructed there.
 *
 * ```sh
 * printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \
 *     -sid tls-pfx-password --secret-stdin \
 *     -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders
 * ```
 *
 * ```ts
 * const passwords = new NativeSecretSource('com.company.orders', {
 *   'tls-pfx-password': '/etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret',
 * });
 * const loader = new CertificateOptionsLoader({ passwords }); // @runsecure/hkdfguard-options-certificate
 * ```
 *
 * Nothing is cached: every lookup reads the file and unwraps the secret again, into a buffer zeroed
 * as soon as it has been copied out, so a password protected again is picked up at the next load.
 * decrypt writes the secret's bytes as they were protected, with no decoding. Names are compared
 * ignoring ASCII case, as every ProtectedReadOnlyCache compares them; the native library binds the
 * exact lowercase name, which is the one given here. A name not in the map is reported missing:
 * decrypt resolves to 0 and maxDecryptedLength to undefined. The native calls are local and
 * synchronous; the promises are already settled when returned.
 */
export class NativeSecretSource implements ProtectedReadOnlyCache {
  readonly #native: NativeAead;
  readonly #serviceName: string;
  readonly #platform: NodeJS.Platform;
  readonly #secretReleased: ((secret: Uint8Array) => void) | undefined;
  // cacheMatchKey(name) -> the exact name and its file.
  readonly #files = new Map<string, { name: string; path: string }>();

  /**
   * @param serviceName the service whose KEK protected the secrets
   * @param protectedSecretFiles each secret's name, as given to `hkdfguard protect -sid`, and the fully
   *   qualified path of the file it wrote. Copied: a later change to it isn't seen.
   * @throws InvalidServiceNameError serviceName breaks a service name rule
   * @throws InvalidArgumentError protectedSecretFiles is missing; a secret name isn't 1-64 bytes of
   *   lowercase ASCII letters, digits, '.', '_' and '-'; or a path is empty, contains NUL, or isn't fully qualified
   * @throws UnsupportedPlatformError this isn't Linux, or the installed library can't unwrap secrets
   * @throws NotInstalledError (from @runsecure/hkdfguard-native-interop) the native library is not installed
   */
  constructor(serviceName: string, protectedSecretFiles: ProtectedSecretFiles) {
    const internals = pending ?? {};
    pending = undefined;
    validateServiceName(serviceName);
    if (protectedSecretFiles === undefined || protectedSecretFiles === null || typeof protectedSecretFiles !== 'object') {
      throw new InvalidArgumentError('protectedSecretFiles is required: each secret name and its protected-secret file.');
    }
    const platform = internals.platform ?? process.platform;
    const entries = protectedSecretFiles instanceof Map
      ? [...(protectedSecretFiles as ReadonlyMap<string, string>).entries()]
      : Object.entries(protectedSecretFiles);
    for (const [name, path] of entries) {
      // Neither a name nor a path is quoted when refused: a map from names to the secrets
      // themselves, instead of to their files, would otherwise put a secret in the message.
      if (!isValidSecretName(name)) {
        throw new InvalidArgumentError(
          `${capitalized(describe(name))} isn't a secret name: 1 to ${SECRET_NAME_MAX_LENGTH} lowercase ASCII letters, digits, '.', '_' and '-', exactly as given to hkdfguard protect -sid.`);
      }
      if (typeof path !== 'string' || path.length === 0 || path.includes('\0') || !isFullyQualified(path, platform)) {
        throw new InvalidArgumentError(`The protected-secret file for '${name}' must be a fully qualified path, not ${describe(path)}.`);
      }
      this.#files.set(cacheMatchKey(name), { name, path });
    }

    const native = internals.native ?? installedNative;
    const hasSecrets = (native.capabilities & NativeCapabilities.secrets) === NativeCapabilities.secrets;
    if (!hasSecrets) {
      throw new UnsupportedPlatformError(noSecretsMessage(platform === 'linux'));
    }
    this.#native = native;
    this.#serviceName = serviceName;
    this.#platform = platform;
    this.#secretReleased = internals.secretReleased;
  }

  /**
   * Reads and unwraps the secret `name` into `result`, as the bytes that were protected, resolving to
   * their count, or to 0 for a name not in the map.
   * @rejects InvalidArgumentError result is smaller than the secret; it is zeroed
   * @rejects KeyFileRefusedError the file is missing (ENOENT); unreadable, untrusted or outside the
   *   policy's key file roots (EACCES); not a protected-secret file (ERR_HKDFGUARD_INVALID_KEY_FILE); or unreadable (EIO)
   * @rejects NativeKeyError wrong service or secret name, the file was altered, or any other refusal (spec §11)
   */
  async decrypt(name: string, result: Uint8Array, signal?: AbortSignal): Promise<number> {
    signal?.throwIfAborted();
    const entry = this.#files.get(cacheMatchKey(name));
    if (entry === undefined) return 0;
    const identity = NativeKeyIdentity.forSecret(this.#serviceName, entry.path, entry.name);

    // The wrapped payload is ciphertext, not the secret; the secret goes only into `secret`.
    const wrapped = new Uint8Array(SECRET_WRAPPED_MAX_LENGTH);
    const secret = new Uint8Array(SECRET_MAX_LENGTH);
    try {
      const [openStatus, wrappedLength] = this.#native.openSecretFile(entry.path, wrapped);
      if (openStatus !== Status.ok) throw mapSecretStatus(openStatus, identity, this.#native, this.#platform);
      if (wrappedLength <= 0 || wrappedLength > wrapped.length) {
        throw new NativeContractError(`${identity}: the native library reported a payload of ${wrappedLength} bytes.`);
      }

      const [status, length] = this.#native.unwrapSecret(this.#serviceName, entry.name, wrapped.subarray(0, wrappedLength), secret);
      if (status !== Status.ok) throw mapSecretStatus(status, identity, this.#native, this.#platform);
      if (length <= 0 || length > secret.length) {
        throw new NativeContractError(`${identity}: the native library reported a secret of ${length} bytes.`);
      }

      if (length > result.length) {
        wipe(result);
        throw new InvalidArgumentError(`The secret is ${length} bytes; result holds ${result.length}.`);
      }
      result.set(secret.subarray(0, length));
      return length;
    } finally {
      wipe(secret);
      wipe(wrapped);
      this.#secretReleased?.(secret);
    }
  }

  /**
   * For a name in the map, the longest secret the library protects (256 bytes): never less than the
   * secret's length. The file isn't read. Undefined for any other name.
   */
  async maxDecryptedLength(name: string, signal?: AbortSignal): Promise<number | undefined> {
    signal?.throwIfAborted();
    return this.#files.has(cacheMatchKey(name)) ? SECRET_MAX_LENGTH : undefined;
  }
}

// A value described by its type and length, never quoted: "a string of 12 characters".
function describe(value: unknown): string {
  if (typeof value === 'string') return value.length === 0 ? 'an empty string' : `a string of ${value.length} character${value.length === 1 ? '' : 's'}`;
  if (value === null) return 'null';
  return typeof value === 'object' ? 'an object' : typeof value === 'undefined' ? 'undefined' : `a ${typeof value}`;
}

function capitalized(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}
