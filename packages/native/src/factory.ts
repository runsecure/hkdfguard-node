import { isAbsolute, posix, win32 } from 'node:path';
import {
  aeadAlgorithmName, InvalidArgumentError, UnsupportedPlatformError, validateServiceName, wipe,
  type AeadAlgorithm, type CryptoProvider, type CryptoProviderFactory,
} from '@runsecure/hkdfguard-abstractions';
import { InMemoryCryptoProvider } from '@runsecure/hkdfguard-cryptoprovider-managed';
import type { Logger } from '@runsecure/hkdfguard-diagnostics';
import { NativeCapabilities, NativeContractError, Status, WRAPPED_MAX_LENGTH } from '@runsecure/hkdfguard-native-interop';
import { mapNativeStatus, NativeKeyIdentity } from './errors.js';
import { installedNative, type NativeAead } from './nativeaead.js';
import { keyFileProvider, openProvider, wrappedKeyProvider, type NativeCryptoProvider } from './provider.js';

// (service, key file path) -> the algorithm it was first opened with, for the life of the process:
// one DEK, one algorithm (spec §7.2). Compared ignoring case on Windows only.
const algorithmByKeyFile = new Map<string, AeadAlgorithm>();

// Normalised - "C:\keys\.\a.key", "C:/keys/a.key" and "/keys//a.key" are the files they name - so
// that another spelling of one key file can't open it under the other algorithm.
function mapKey(serviceName: string, keyFilePath: string, platform: NodeJS.Platform): string {
  const key = `${serviceName}\0${platform === 'win32' ? win32.normalize(keyFilePath) : posix.normalize(keyFilePath)}`;
  return platform === 'win32' ? key.toUpperCase() : key;
}

/**
 * Whether `path` is fully qualified: absolute, and on Windows also naming its drive or share - so
 * neither `\keys\a.key` (relative to the current drive) nor `C:keys\a.key` (relative to that
 * drive's current folder) is. A Windows device path (`\\?\C:\keys\a.key`, `\\.\C:\...`) isn't
 * taken either: it is another spelling of a file a drive path names, which would get past the
 * one-algorithm-per-key-file check.
 */
export function isFullyQualified(path: string, platform: NodeJS.Platform = process.platform): boolean {
  if (platform !== 'win32') return isAbsolute(path);
  if (/^[\\/]{2}[?.][\\/]/.test(path)) return false;
  return /^[A-Za-z]:[\\/]/.test(path) || /^[\\/]{2}[^\\/]/.test(path);
}

let pendingNative: NativeAead | undefined;

/**
 * Tests only: a factory over a stand-in for the native library. Exported from this module for the
 * package's own tests, never from the package index.
 */
export function factoryForTests(native: NativeAead, logger?: Logger): NativeCryptoProviderFactory {
  pendingNative = native;
  try {
    return new NativeCryptoProviderFactory(logger);
  } finally {
    pendingNative = undefined;
  }
}

/**
 * The CryptoProviderFactory for a host with the native HkdfGuard library installed: key files and
 * native ephemeral keys open in the library's protected memory, and managed ephemeral keys come
 * from @runsecure/hkdfguard-cryptoprovider-managed. Pass it to buildKeyRing as
 * `cryptoProviderFactory`.
 *
 * Only the native library reads key files (spec D13): this class hands it the path and never
 * touches the file. Each key is opened with a probe, off the event loop, that runs every check a
 * first call would, so a bad key fails the ring's build rather than its first encrypt.
 *
 * One DEK has one algorithm (spec §7.2). Within a process, this factory remembers the algorithm
 * each (service, key file) was first opened with, for the life of the process, and refuses to open
 * it under the other. The guard is for configuration mistakes, and compares the key file path as
 * given (ignoring case on Windows only). It never looks at the file, so it can't tell that two
 * paths name one file: a hard link, a copy, or on macOS a spelling in other case. Symbolic links,
 * junctions and short names are the native library's to refuse, and it does. Opening one DEK under
 * both algorithms is no cryptographic break: each algorithm's key is derived from the DEK separately.
 */
export class NativeCryptoProviderFactory implements CryptoProviderFactory {
  readonly #native: NativeAead;
  readonly #platform: NodeJS.Platform = process.platform;

  /**
   * @param logger receives each native key's state changes (suspended, resumed, at its limits) and
   * managed ephemeral keys' budget warnings
   */
  constructor(private readonly logger?: Logger) {
    this.#native = pendingNative ?? installedNative;
    pendingNative = undefined;
  }

  /**
   * Opens the key file's native session (with the §6.2 probe) and returns a provider bound to it.
   * @param serviceName the service whose KEK the key file is wrapped under
   * @param keyFilePath the key file's full path; never read here
   * @param algorithm the key's one algorithm
   * @param signal checked before the native call, which can't be cancelled
   * @throws InvalidServiceNameError (rejecting) serviceName breaks a service name rule
   * @throws InvalidArgumentError (rejecting) algorithm is not an AeadAlgorithm (ERR_HKDFGUARD_INVALID_ALGORITHM);
   *   keyFilePath is empty, contains NUL or is not fully qualified; or this key file was opened in this
   *   process under the other algorithm (ERR_HKDFGUARD_ALGORITHM_CONFLICT)
   * @throws UnsupportedPlatformError (rejecting) the library lacks encrypt and decrypt, or can't use the algorithm
   * @throws KeyFileRefusedError (rejecting) the key file is missing (ENOENT); unreadable, untrusted or
   *   outside the policy's key file roots (EACCES); not a valid key file (ERR_HKDFGUARD_INVALID_KEY_FILE); or unreadable (EIO)
   * @throws NativeKeyError (rejecting) any other refusal (spec §11)
   */
  async openKeyFile(serviceName: string, keyFilePath: string, algorithm: AeadAlgorithm, signal?: AbortSignal): Promise<CryptoProvider> {
    validateServiceName(serviceName);
    aeadAlgorithmName(algorithm);
    if (typeof keyFilePath !== 'string' || keyFilePath.length === 0) {
      throw new InvalidArgumentError('The key file path is empty.');
    }
    if (keyFilePath.includes('\0')) throw new InvalidArgumentError('The key file path contains NUL.');
    if (!isFullyQualified(keyFilePath, this.#platform)) {
      throw new InvalidArgumentError(`The key file path '${keyFilePath}' is not fully qualified.`);
    }

    this.#requireCapability(NativeCapabilities.aead, 'encrypt and decrypt');

    const key = mapKey(serviceName, keyFilePath, this.#platform);
    const existing = algorithmByKeyFile.get(key);
    if (existing !== undefined && existing !== algorithm) throw mixedAlgorithms(serviceName, keyFilePath, existing, algorithm);

    signal?.throwIfAborted();
    const provider = keyFileProvider(this.#native, serviceName, keyFilePath, algorithm, this.logger);
    await openProvider(provider);

    const first = algorithmByKeyFile.get(key);
    if (first === undefined) {
      algorithmByKeyFile.set(key, algorithm);
    } else if (first !== algorithm) {
      await provider.close();
      throw mixedAlgorithms(serviceName, keyFilePath, first, algorithm);
    }
    return provider;
  }

  /**
   * A new native ephemeral key (spec §8.5): a DEK the library generates and wraps under the
   * service's KEK, off the event loop, held as its payload in this process's memory only, and
   * probed as a key file is. Its session is released, and the payload zeroed, when the provider is
   * closed.
   * @throws InvalidServiceNameError (rejecting) serviceName breaks a service name rule
   * @throws InvalidArgumentError (rejecting) algorithm is not an AeadAlgorithm
   * @throws UnsupportedPlatformError (rejecting) the library lacks wrapped keys, or can't use the algorithm
   * @throws NativeKeyError (rejecting) no KEK for the service, one this identity can't use, the
   *   policy's max_wrapped_sessions reached, or any other refusal (spec §11)
   */
  async createNativeEphemeral(serviceName: string, algorithm: AeadAlgorithm, signal?: AbortSignal): Promise<CryptoProvider> {
    validateServiceName(serviceName);
    aeadAlgorithmName(algorithm);
    this.#requireCapability(NativeCapabilities.wrapped, 'native ephemeral keys (wrapped keys)');
    signal?.throwIfAborted();

    const identity = new NativeKeyIdentity(serviceName, undefined, algorithm);
    const buffer = new Uint8Array(WRAPPED_MAX_LENGTH);
    let payload: Uint8Array;
    try {
      const [status, written] = await this.#native.generateAndWrapDek(serviceName, buffer);
      if (status !== Status.ok) throw mapNativeStatus(status, 'open', identity, this.#native, this.#platform);
      if (written <= 0 || written > buffer.length) {
        throw new NativeContractError(`${identity}: the native library reported a payload of ${written} bytes.`);
      }
      payload = buffer.slice(0, written);
    } finally {
      wipe(buffer);
    }

    const provider: NativeCryptoProvider = wrappedKeyProvider(this.#native, serviceName, payload, algorithm, this.logger);
    try {
      await openProvider(provider);
      return provider;
    } catch (error) {
      // Releases the session the probe may have opened, and zeroes the payload.
      await provider.close();
      throw error;
    }
  }

  /** A managed in-memory key (@runsecure/hkdfguard-cryptoprovider-managed): needs no native library. */
  createEphemeral(algorithm: AeadAlgorithm): CryptoProvider {
    return InMemoryCryptoProvider.create(algorithm, this.logger);
  }

  #requireCapability(capability: number, what: string): void {
    if ((this.#native.capabilities & capability) !== capability) {
      throw new UnsupportedPlatformError(
        `The installed native HkdfGuard library does not support ${what}: it is older than 0.9.4, or broken. Install hkdfguard 0.9.4 or later.`);
    }
  }
}

function mixedAlgorithms(serviceName: string, keyFilePath: string, first: AeadAlgorithm, second: AeadAlgorithm): InvalidArgumentError {
  return new InvalidArgumentError(
    `Key file '${keyFilePath}' of service '${serviceName}' was opened in this process with ${aeadAlgorithmName(first)}, and can't be opened with ${aeadAlgorithmName(second)}: a DEK has one algorithm for its whole life.`,
    'ERR_HKDFGUARD_ALGORITHM_CONFLICT');
}
