import { isAbsolute as isPosixAbsolute } from 'node:path/posix';
import { isAbsolute as isWindowsAbsolute } from 'node:path/win32';
import { ownOptions } from '@runsecure/hkdfguard-abstractions/internal';
import { DistinguishedName } from './dn.js';
import { InvalidCertificateOptionsError } from './errors.js';
import { normalizeThumbprint } from './x509.js';
import {
  CertificateFileFormat, DEFAULTS, StoreLocation, StoreName, type CertificateFileOptions, type CertificateOptions, type CertificateStoreOptions,
  type LinuxOpenSslProviderOptions,
} from './options.js';

/** The platform a validator judges for: 'windows', 'macos', 'linux', or another `process.platform`, which has no native source. */
export type CertificatePlatform = 'windows' | 'macos' | 'linux' | (string & {});

/** The platform the process runs on, as the validator names it. */
export function currentPlatform(): CertificatePlatform {
  return process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : process.platform;
}

function describePlatform(platform: CertificatePlatform): string {
  return platform === 'windows' ? 'Windows' : platform === 'macos' ? 'macOS' : platform === 'linux' ? 'Linux' : platform;
}

const LOCATIONS: readonly string[] = Object.values(StoreLocation);
const NAMES: readonly string[] = Object.values(StoreName);
const FORMATS: readonly string[] = Object.values(CertificateFileFormat);

/**
 * Checks a {@link CertificateOptions} before anything is opened: exactly one source set, and one this
 * operating system has - the Windows store on Windows, a keychain on macOS, an OpenSSL provider on
 * Linux, a file anywhere - with a store, subject, provider, key or path that is one. A file holding a
 * private key must be protected by a password, named by its secret, unless an unprotected key is
 * explicitly allowed.
 *
 * Beyond .NET's rules, it refuses what this port can't open on the platform it runs on, where the
 * source is otherwise usable: a macOS store other than My, and a Linux provider key that is neither a
 * `pkcs11:` URI nor the absolute path of a key file (a `handle:` TPM handle).
 */
export class CertificateOptionsValidator {
  /** @param platform the platform to judge for, for tests; the one the process runs on by default */
  constructor(readonly platform: CertificatePlatform = currentPlatform()) {}

  /** Every failure, or an empty array if `options` is valid. */
  validate(given: CertificateOptions): string[] {
    if (given === null || typeof given !== 'object') throw new TypeError('options must be CertificateOptions.');
    const own = ownCertificateOptions(given);
    if (!('options' in own)) return [own.failure];
    const options = own.options;
    const failures: string[] = [];
    const sources: [string, unknown, CertificatePlatform | undefined][] = [
      ['Windows', options.windows, 'windows'], ['MacOS', options.macOS, 'macos'], ['Linux', options.linux, 'linux'], ['File', options.file, undefined],
    ];
    const chosen = sources.filter(([, value]) => value !== undefined && value !== null).map(([name]) => name);
    if (chosen.length === 0) failures.push('One certificate source is required: Windows, MacOS, Linux or File.');
    else if (chosen.length > 1) failures.push(`Only one certificate source can be set, but ${chosen.join(', ')} are.`);
    for (const [name, value, platform] of sources) {
      if (value !== undefined && value !== null && platform !== undefined && platform !== this.platform) {
        failures.push(`The ${name} certificate source can only be used on ${name}; this is ${describePlatform(this.platform)}.`);
      }
    }
    if (options.requirePrivateKey !== undefined && typeof options.requirePrivateKey !== 'boolean') failures.push('RequirePrivateKey must be true or false.');
    const requirePrivateKey = options.requirePrivateKey !== false;
    const thumbprint = options.thumbprint !== undefined && options.thumbprint !== null;
    if (thumbprint && normalizeThumbprint(options.thumbprint) === undefined) {
      failures.push("Thumbprint must be a certificate's SHA-1 (40 hex digits) or SHA-256 (64 hex digits) thumbprint, "
        + `not ${typeof options.thumbprint === 'string' && options.thumbprint.length <= 256 ? `'${options.thumbprint}'` : `a value of ${describeLength(options.thumbprint)}`}.`);
    }

    if (options.windows) validateStore('Windows', options.windows, thumbprint, failures);
    if (options.macOS) {
      validateStore('MacOS', options.macOS, thumbprint, failures);
      // Only where the source is otherwise usable: elsewhere the platform failure says enough.
      const name = options.macOS.storeName ?? DEFAULTS.storeName;
      if (this.platform === 'macos' && NAMES.includes(name) && name !== StoreName.my) {
        failures.push(`MacOS.StoreName must be My - the keychain itself, the only store this port reads on macOS - not ${name}.`);
      }
    }
    if (options.linux) this.#validateLinux(options.linux, requirePrivateKey, failures);
    if (options.file) this.#validateFile(options.file, requirePrivateKey, failures);
    return failures;
  }

  /**
   * `options`, if valid.
   * @param name the options' name, for named options; only reported in the error
   * @throws InvalidCertificateOptionsError any rule is broken; it lists every failure
   */
  requireValid(options: CertificateOptions, name?: string): CertificateOptions {
    const failures = this.validate(options);
    if (failures.length > 0) throw new InvalidCertificateOptionsError(failures, name);
    return options;
  }

  #validateLinux(linux: LinuxOpenSslProviderOptions, requirePrivateKey: boolean, failures: string[]): void {
    const provider = linux.provider ?? DEFAULTS.provider;
    if (typeof provider !== 'string' || !/^[A-Za-z0-9_-]+$/.test(provider)) {
      failures.push(`Linux.Provider must be an OpenSSL provider's name - "tpm2" or "pkcs11" - not '${String(provider)}'.`);
    }
    if (requirePrivateKey) {
      if (typeof linux.keyUri !== 'string' || linux.keyUri.trim() === '') {
        failures.push('Linux.KeyUri is required: the key as the provider names it, e.g. "pkcs11:token=...;object=..." or a TSS2 key file\'s path.');
      } else {
        // The PIN is refused on every host: it's in the configuration wherever that is read.
        const problem = this.platform === 'linux' ? providerKeyProblem(linux.keyUri)
          : linux.keyUri.slice(0, 'pkcs11:'.length).toLowerCase() === 'pkcs11:' ? pkcs11UriProblem(linux.keyUri) : undefined;
        if (problem !== undefined) failures.push(problem);
      }
    }
    validatePath('Linux.CertificateFile', linux.certificateFile, failures);
  }

  #validateFile(file: CertificateFileOptions, requirePrivateKey: boolean, failures: string[]): void {
    validatePath('File.Path', file.path, failures);
    const format = file.format ?? DEFAULTS.format;
    if (!FORMATS.includes(format)) failures.push(`File.Format must be Pkcs12 or Pem, not ${format}.`);
    else if (format === CertificateFileFormat.pem && requirePrivateKey) validatePath('File.KeyPath', file.keyPath, failures);

    if (file.allowUnprotectedPrivateKey !== undefined && typeof file.allowUnprotectedPrivateKey !== 'boolean') {
      failures.push('File.AllowUnprotectedPrivateKey must be true or false.');
    }
    if (file.passwordSecretName !== undefined && (typeof file.passwordSecretName !== 'string' || file.passwordSecretName.trim() === '')) {
      failures.push("File.PasswordSecretName can't be empty: name the secret holding the key's password, or leave it unset.");
    } else if (requirePrivateKey && file.passwordSecretName === undefined && file.allowUnprotectedPrivateKey !== true) {
      failures.push('File.PasswordSecretName is required: a private key file must be protected by a password, read from a protected secret. '
        + 'Set File.AllowUnprotectedPrivateKey to accept a plaintext key, for development only.');
    }
  }
}

const OPTION_FIELDS: (keyof CertificateOptions)[] = ['windows', 'macOS', 'linux', 'file', 'requirePrivateKey', 'thumbprint'];
const STORE_FIELDS: (keyof CertificateStoreOptions)[] = ['storeLocation', 'storeName', 'subject', 'issuer'];
const LINUX_FIELDS: (keyof LinuxOpenSslProviderOptions)[] = ['provider', 'keyUri', 'certificateFile'];
const FILE_FIELDS: (keyof CertificateFileOptions)[] = ['path', 'format', 'keyPath', 'passwordSecretName', 'allowUnprotectedPrivateKey'];

/**
 * A copy of options built in code holding only their own members, at every level, or why it can't be
 * made: a member these options don't have - "Thumbprint" or "Issuer", as configuration spells them,
 * would otherwise leave the pin unset - or a level that isn't a plain object. Nothing read from the
 * copy comes from a polluted Object.prototype (security review L34, H16).
 * @internal Shared with the loader.
 */
export function ownCertificateOptions(given: CertificateOptions): { options: CertificateOptions } | { failure: string } {
  try {
    const options = ownOptions(given, OPTION_FIELDS, 'CertificateOptions');
    const level = <T extends object>(value: T | undefined, fields: (keyof T & string)[], where: string): T | undefined =>
      (value === undefined || value === null ? value : ownOptions(value, fields, where));
    const copy: CertificateOptions = Object.assign(Object.create(null) as CertificateOptions, options);
    if ('windows' in options) copy.windows = level(options.windows, STORE_FIELDS, 'CertificateOptions.windows');
    if ('macOS' in options) copy.macOS = level(options.macOS, STORE_FIELDS, 'CertificateOptions.macOS');
    if ('linux' in options) copy.linux = level(options.linux, LINUX_FIELDS, 'CertificateOptions.linux');
    if ('file' in options) copy.file = level(options.file, FILE_FIELDS, 'CertificateOptions.file');
    return { options: copy };
  } catch (error) {
    return { failure: (error as Error).message };
  }
}

/** Every failure in `options` for the platform the process runs on; empty when they are valid. */
export function validateCertificateOptions(options: CertificateOptions): string[] {
  return new CertificateOptionsValidator().validate(options);
}

function describeLength(value: unknown): string {
  return typeof value === 'string' ? `${value.length} characters` : `type ${value === null ? 'null' : typeof value}`;
}

function validateStore(source: string, store: CertificateStoreOptions, thumbprint: boolean, failures: string[]): void {
  const location = store.storeLocation ?? DEFAULTS.storeLocation;
  const name = store.storeName ?? DEFAULTS.storeName;
  if (!LOCATIONS.includes(location)) failures.push(`${source}.StoreLocation must be CurrentUser or LocalMachine, not ${location}.`);
  if (!NAMES.includes(name)) failures.push(`${source}.StoreName must be a store's name - My, Root, CertificateAuthority, TrustedPeople... - not ${name}.`);
  if (store.issuer !== undefined && store.issuer !== null) validateName(`${source}.Issuer`, store.issuer, failures);
  if (store.subject === undefined || store.subject === null || (typeof store.subject === 'string' && store.subject.trim() === '')) {
    if (!thumbprint) {
      failures.push(`${source}.Subject is required unless Thumbprint is set: the certificate's subject distinguished name, e.g. "CN=api.example.com".`);
    }
    return;
  }
  validateName(`${source}.Subject`, store.subject, failures);
}

function validateName(what: string, name: unknown, failures: string[]): void {
  try {
    if (typeof name !== 'string' || name.trim() === '') throw new TypeError();
    DistinguishedName.parse(name);
  } catch {
    failures.push(`${what} must be a distinguished name, e.g. "CN=api.example.com, O=Contoso", not '${String(name)}'.`);
  }
}

/**
 * Why a Linux KeyUri can't be given to Node's OpenSSL through a provider's decoder; undefined for one
 * that can: a `pkcs11:` URI without a `pin-value`, or an absolute path (optionally `file:`-prefixed),
 * by the host's rules. No message repeats the URI, which may hold the token's PIN however it's spelt.
 */
export function providerKeyProblem(keyUri: string): string | undefined {
  if (keyUri.startsWith('pkcs11:')) return pkcs11UriProblem(keyUri);
  if (keyUri.startsWith('handle:')) {
    return `Linux.KeyUri '${keyUri}' is a persistent TPM handle, which Node can't open: node:crypto and node:tls read a key only from PEM, `
      + "through the provider's decoder, and have no OSSL_STORE API. Give the path of the key's TSS2 PRIVATE KEY PEM file instead "
      + "(tpm2-openssl writes one with 'openssl genpkey -provider tpm2 ... -out key.pem').";
  }
  const path = keyUri.startsWith('file:') ? keyUri.slice('file:'.length) : keyUri;
  if (!isHostAbsolute(path)) {
    // Not quoted: a pkcs11: URI spelt in another case, or after a space, comes here, and may carry a pin-value.
    return 'Linux.KeyUri must be a "pkcs11:" URI (in lower case, with nothing before it) or the absolute path of a key file the provider '
      + 'decodes (a TSS2 PRIVATE KEY PEM, for tpm2).';
  }
  return undefined;
}

/**
 * Why a `pkcs11:` URI can't be configured; undefined if it can. RFC 7512 splits path attributes on
 * ';' and query attributes on '&', after a '?', and any name may be percent-encoded: every attribute
 * is decoded before its name is compared, so "pin%2Dvalue" or "?PIN-VALUE=" is found too.
 */
function pkcs11UriProblem(keyUri: string): string | undefined {
  for (const attribute of keyUri.slice('pkcs11:'.length).split(/[;?&]/)) {
    const raw = attribute.split('=', 1)[0]!;
    let name: string;
    try {
      name = decodeURIComponent(raw);
    } catch {
      name = raw;
    }
    if (name.trim().toLowerCase() === 'pin-value') {
      return "Linux.KeyUri holds the token's PIN (pin-value), which doesn't belong in configuration. Name a file only the service can "
        + "read with pin-source=file:/path/to/pin instead, or set the PIN in the provider's own configuration.";
    }
  }
  return undefined;
}

// A path is judged by the rules of the host it will be opened on, as .NET's Path.IsPathFullyQualified is.
function validatePath(what: string, path: unknown, failures: string[]): void {
  if (typeof path !== 'string' || path.trim() === '') {
    failures.push(`${what} is required.`);
  } else if (!isHostAbsolute(path)) {
    failures.push(`${what} must be an absolute path, not '${path}'.`);
  }
}

function isHostAbsolute(path: string): boolean {
  return process.platform === 'win32' ? isFullyQualifiedWindowsPath(path) : isPosixAbsolute(path);
}

// .NET's Path.IsPathFullyQualified: a drive and a root ("C:\x"), or a UNC or device path ("\\server\share", "\\?\C:\x") - not "\x" or "C:x",
// which path.win32.isAbsolute accepts for the first.
function isFullyQualifiedWindowsPath(path: string): boolean {
  if (/^[A-Za-z]:[\\/]/.test(path)) return true;
  return /^[\\/]{2}/.test(path) && isWindowsAbsolute(path);
}
