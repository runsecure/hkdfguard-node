import type { Writable } from 'node:stream';
import type { AeadAlgorithm } from './rules.js';

/**
 * One data encryption key (DEK) and the AEAD it is used with: encrypts and decrypts in the value
 * form. A value is the canonical, padded standard base64 of nonce(12) ‖ ciphertext ‖ tag(16), as
 * ASCII bytes with no NUL and no whitespace - exactly the text after `enc::v<n>::` in a stored value
 * - so formatting and parsing a value only copy it. For n bytes of plaintext it is
 * aeadValueLength(n) bytes. Every member takes or gives this form; none takes raw ciphertext.
 *
 * Where the DEK lives is the provider's: in the native library's protected memory, for a key file or
 * a native ephemeral key, or in this process's memory, for a managed ephemeral key.
 *
 * Implementations must zero `plaintext` in every encrypt, before returning and on every failure
 * path - including when the call fails before any encryption happens. decrypt never modifies
 * `value`, and zeroes `result` when it fails. An omitted `aad` means none.
 */
export interface CryptoProvider {
  /** The one algorithm this provider's key is used with; fixed when it is created. */
  readonly algorithm: AeadAlgorithm;

  /**
   * Encrypts `plaintext` bound to `aad` and writes its value into `value`, returning the value's
   * length, aeadValueLength(plaintext.length). `value` must hold at least
   * {@link valueBufferLength}(plaintext.length) bytes. `plaintext` must not share memory with
   * `value`: it is zeroed afterwards.
   */
  encrypt(plaintext: Uint8Array, value: Uint8Array, aad?: Uint8Array): number;

  /**
   * Authenticates and decrypts `value`, encrypted with the same `aad`, into `result`, returning the
   * plaintext's length. `result` must hold at least {@link maxPlaintextLength}(value.length) bytes.
   */
  decrypt(value: Uint8Array, result: Uint8Array, aad?: Uint8Array): number;

  /** The buffer encrypt needs for a plaintext of `plaintextLength` bytes: aeadValueLength(n) plus any working room the provider needs. */
  valueBufferLength(plaintextLength: number): number;

  /** An upper bound on the plaintext in a value of `valueLength` bytes: aeadMaxPlaintextLength(m). */
  maxPlaintextLength(valueLength: number): number;

  /** Releases the key - zeroing it, for a managed key. Later calls throw ClosedError. Safe to call more than once. */
  close(): Promise<void>;
}

/**
 * Mints crypto providers for a key ring. A key file is opened by the native library alone - this
 * process handles its path as a string and nothing more - so only a factory with a native library
 * opens one; the managed factory refuses with UnsupportedPlatformError.
 */
export interface CryptoProviderFactory {
  /**
   * A provider over the key file at `keyFilePath` (fully qualified), wrapped under `serviceName`'s
   * KEK, used with `algorithm`. Opening it runs every check a first call would, so a missing,
   * untrusted or unusable key file fails here.
   */
  openKeyFile(serviceName: string, keyFilePath: string, algorithm: AeadAlgorithm, signal?: AbortSignal): Promise<CryptoProvider>;

  /**
   * A native ephemeral key: a DEK the native library generates and wraps under `serviceName`'s KEK
   * and keeps in its protected memory; the provider holds only the wrapped payload, in memory.
   */
  createNativeEphemeral(serviceName: string, algorithm: AeadAlgorithm, signal?: AbortSignal): Promise<CryptoProvider>;

  /** A managed ephemeral key: a random DEK in this process's memory, used with `algorithm`. */
  createEphemeral(algorithm: AeadAlgorithm): CryptoProvider;
}

/**
 * One data encryption key: AEAD-encrypts and decrypts under it, bound to optional AAD, in the value
 * form (see {@link CryptoProvider}). encrypt consumes its plaintext - the buffer is zeroed before
 * encrypt returns or throws, so callers that still need the value must pass a copy.
 */
export interface DataEncryptionKey {
  /** The one algorithm this key is used with. */
  readonly algorithm: AeadAlgorithm;

  /** Encrypts `plaintext` bound to `aad`, returning its value, sized exactly. `plaintext` is zeroed. */
  encrypt(plaintext: Uint8Array, aad?: Uint8Array): Uint8Array;

  /**
   * Encrypts `plaintext` bound to `aad` into `value`, returning the value's length - for callers that
   * format from a buffer of their own. Size `value` with {@link valueBufferLength}. `plaintext` is zeroed.
   */
  encryptInto(plaintext: Uint8Array, value: Uint8Array, aad?: Uint8Array): number;

  /** The buffer {@link encryptInto} needs for a plaintext of `plaintextLength` bytes. */
  valueBufferLength(plaintextLength: number): number;

  /** Decrypts `value`, encrypted with the same `aad`, into `result`, returning the number of bytes written. */
  decrypt(value: Uint8Array, result: Uint8Array, aad?: Uint8Array): number;
}

/**
 * Data encryption keys tracked by version, one of which is current. Encrypting asks for the current
 * key on every operation, so it follows rotation; decrypting asks for the exact version a value
 * names, so values encrypted before a rotation still decrypt.
 */
export interface KeyRing {
  /** The version new values are encrypted under - the highest registered. @throws NoCurrentKeyError */
  readonly currentVersion: number;

  /** The current version together with its key, read atomically. @throws NoCurrentKeyError */
  getCurrent(): { version: number; key: DataEncryptionKey };

  /** The key registered for `version`. @throws KeyNotFoundError */
  get(version: number): DataEncryptionKey;

  /** The key registered for `version`, or undefined. */
  tryGet(version: number): DataEncryptionKey | undefined;

  /**
   * Calls `onRotated` with the new version each time an added version supersedes the current one,
   * while the superseded key is still registered - so a cache can re-encrypt what it holds under
   * the new key before the old one is retired. Callbacks are held weakly (the ring never keeps
   * their owner alive: hold the function as long as it should be called) and run synchronously,
   * after the add; one that throws is ignored. Optional: a ring that doesn't implement it gives
   * no notice, and values under a retired key are then gone.
   */
  addRotationCallback?(onRotated: (version: number) => void): void;
}

/**
 * An encrypted value together with the key version it was encrypted under. `value` is the value form
 * (see {@link CryptoProvider}): canonical base64 of nonce ‖ ciphertext ‖ tag, as ASCII bytes.
 */
export interface KeyTrackingValue {
  keyVersion: number;
  value: Uint8Array;
}

/** Converts between a key version and value, and the string they are stored as. */
export interface EncryptedFormatProvider {
  /** The stored string for `value` (the value form) under `keyVersion`. */
  format(keyVersion: number, value: Uint8Array): string;
  /** The key version and value a stored string holds; refuses anything not in the canonical form. */
  parse(encrypted: string): KeyTrackingValue;
  /** An upper bound on the decrypted plaintext's length, from the stored string's length alone. */
  maxDecryptedLength(encrypted: string): number;
}

/**
 * A named, string-level protector: its name is the AAD of every value it protects, binding each
 * value to its purpose. Keys come from a key ring.
 */
export interface DataProtector {
  /** Encrypts `plaintext` (a string is taken as UTF-8) and formats the result. The caller's plaintext is not zeroed. */
  encrypt(plaintext: Uint8Array | string): string;

  /** Parses and decrypts `encrypted` into `result`, returning the number of bytes written. Size `result` with maxDecryptedLength. */
  decrypt(encrypted: string, result: Uint8Array): number;

  /** An upper bound on how many bytes decrypt writes for `encrypted`. */
  maxDecryptedLength(encrypted: string): number;
}

/**
 * What a {@link SecretPipelineWriter} encrypts secrets with: a {@link PipelineDataProtector}, whose DEK is
 * in this process, or @runsecure/hkdfguard-cryptoprovider-pipelineagent's PipelineAgent, whose DEK never is.
 */
export interface PipelineValueEncryptor {
  /**
   * Encrypts `plaintext` bound to `secretIdentifier`, via configurationAad, and formats the result. The
   * caller's plaintext is not zeroed.
   * @throws InvalidArgumentError plaintext is a string holding half of a surrogate pair, which has no UTF-8
   */
  encrypt(plaintext: Uint8Array | string, secretIdentifier: string): string;
}

/**
 * A short-lived protector for a pipeline that must encrypt secrets before a durable KEK exists. Each
 * value is bound to its secret identifier - the configuration key it will be stored under - via
 * configurationAad, so once this key is wrapped and registered at keyVersion, encrypted
 * configuration reveals it. close() zeroes the key.
 */
export interface PipelineDataProtector extends PipelineValueEncryptor {
  /** The version stamped on every value. */
  readonly keyVersion: number;

  /** Decrypts a value encrypted for `secretIdentifier` into `result`, returning the number of bytes written. */
  decrypt(encrypted: string, secretIdentifier: string, result: Uint8Array): number;

  /** An upper bound on how many bytes decrypt writes for `encrypted`. */
  maxDecryptedLength(encrypted: string): number;

  /**
   * Writes the key to `destination` exactly as the wrap tool's `--dek-stdin` reads it - its base64
   * form as ASCII, with no line ending - resolving once the stream has accepted it: the stdin of
   * `hkdfguard wrap ... --dek-stdin`, or of `ssh -T host sudo -n hkdfguard wrap ... --dek-stdin`.
   * The bytes are written from a buffer of their own, zeroed once the stream is done with it (its
   * write called back, or it closed); no string is ever made of them. `destination` is left open:
   * end it afterwards, so the tool sees the end of its input. The stream must be done with the bytes
   * when its write calls back, as a process's stdin, a socket or a file stream is: a Transform (a
   * PassThrough among them) hands the same buffer on, and is refused.
   * @param destination where to write the key: a process's standard input
   * @param signal cancels the write: the destination is destroyed, so no more of the key is written
   * @throws TypeError (rejecting) destination isn't a Writable, or is a Transform
   * @throws ClosedError (rejecting) the protector has been closed
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) destination has already ended or been destroyed
   */
  writeDek(destination: Writable, signal?: AbortSignal): Promise<void>;

  close(): void;
}

/** How {@link SecretPipelineWriter.writeProtectedSecretFiles} treats files already in the folder. */
export interface WriteProtectedSecretFilesOptions {
  /**
   * Whether a file already in the folder by a secret's file name is replaced - true, the default, as
   * before this option existed - or refused. With false, nothing is written if any of the files is
   * already there, as a file, folder, link or anything else, compared ignoring ASCII case; and each
   * file's final step refuses to replace anything that appeared at its name since. Pass false for a
   * folder more than one run or writer writes into: "a/b" (the secret at a/b) and "a#b" (key b of the
   * secret a) both write a__b.
   */
  readonly replaceExisting?: boolean;
}

/**
 * The end of a provisioning pipeline that delivers secrets from a secret store as one encrypted file
 * per secret - the folder layout FilePerSecretCache reads at runtime - before a durable KEK exists.
 * An implementation is given the secrets to pull and a {@link PipelineValueEncryptor} when it is
 * created; {@link pullSecrets} reads each secret and encrypts it at once, bound to its file name,
 * keeping only the encrypted value; {@link writeProtectedSecretFiles} then writes one file per
 * secret, or {@link writeJsonSecrets} one JSON file of them all - each also to a stream
 * ({@link writeProtectedSecretFilesTo}, {@link writeJsonSecretsTo}), for a remote command's stdin. No key ring is involved: the protector's key is the only one, and it is handed to the
 * native platform's wrap process once the files are written.
 *
 * The protector belongs to the caller and is never closed by the writer. Closing the writer
 * releases its connection to the secret store.
 */
export interface SecretPipelineWriter {
  /**
   * Every secret pulled, by file name: its value encrypted by the protector and formatted, as its
   * file will hold it. Empty until {@link pullSecrets} completes.
   */
  readonly protectedSecrets: ReadonlyMap<string, string>;

  /**
   * Reads every secret the writer was created with and encrypts each value, keeping it in
   * {@link protectedSecrets} - replacing whatever an earlier pull kept.
   * @param signal cancels the reads
   * @throws SecretsNotFoundError (rejecting; ERR_HKDFGUARD_SECRETS_NOT_FOUND) a secret has no value;
   *   every other secret is kept, but the incomplete set can be written only if the writer was made
   *   to allow that
   */
  pullSecrets(signal?: AbortSignal): Promise<void>;

  /**
   * Writes every secret in {@link protectedSecrets} as a file in `folderPath`, creating the folder if
   * it doesn't exist: the file named for it, holding its encrypted, formatted value as UTF-8. A file
   * already there by that name is replaced, unless `options.replaceExisting` is false: then nothing is
   * written if any of them is there (in any ASCII case), so runs sharing a folder can't replace each
   * other's values.
   * @param folderPath the folder to write to, absolute or relative to the working directory
   * @param options `replaceExisting`: whether a file already there by a secret's name is replaced
   *   (true, the default) or refused
   * @throws TypeError (rejecting) folderPath isn't a string, or options isn't an object or its
   *   replaceExisting isn't a boolean
   * @throws InvalidArgumentError (rejecting) folderPath is empty
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) no pull has completed, or the last found secrets missing
   * @throws Error (rejecting; code EEXIST) replaceExisting is false and a file is already there
   */
  writeProtectedSecretFiles(folderPath: string, options?: WriteProtectedSecretFilesOptions): Promise<void>;

  /**
   * Writes every secret in {@link protectedSecrets} to one JSON file at `filePath`, creating its
   * folder if it doesn't exist: a single object with a member per secret, its file name mapped to
   * its encrypted, formatted value. A file already there is replaced.
   * @param filePath the file to write, absolute or relative to the working directory
   * @throws TypeError (rejecting) filePath isn't a string
   * @throws InvalidArgumentError (rejecting) filePath is empty
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) no pull has completed, or the last found secrets missing
   */
  writeJsonSecrets(filePath: string): Promise<void>;

  /**
   * Writes every secret in {@link protectedSecrets} to `destination` as a tar archive of the files
   * {@link writeProtectedSecretFiles} would write - for a remote tar to unpack, e.g. the stdin of
   * `ssh -T host sudo -n tar -x --no-same-owner -f - -C folder` - resolving once the stream has
   * accepted all of it. `destination` is left open: end it afterwards, so tar sees the end of its input.
   * The remote tar replaces any file already there, as {@link writeProtectedSecretFiles} does by
   * default: where runs share a folder, unpack into one just emptied, or add GNU tar's
   * --keep-old-files, which refuses a file already there.
   * @param destination where to write the archive: a process's standard input
   * @param signal cancels the write: the destination, which may hold part of an archive, is destroyed
   * @throws TypeError (rejecting) destination isn't a Writable
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) no pull has completed, or the last found secrets missing, or
   *   destination has already ended or been destroyed
   */
  writeProtectedSecretFilesTo(destination: Writable, signal?: AbortSignal): Promise<void>;

  /**
   * Writes every secret in {@link protectedSecrets} to `destination` as the JSON object
   * {@link writeJsonSecrets} would write - for a remote command to store, e.g. the stdin of
   * `ssh -T host sudo -n tee /etc/app/secrets.json` - resolving once the stream has accepted it.
   * `destination` is left open: end it afterwards, so the remote command sees the end of its input.
   * @param destination where to write the JSON: a process's standard input
   * @param signal cancels the write
   * @throws TypeError (rejecting) destination isn't a Writable
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) no pull has completed, or the last found secrets missing, or
   *   destination has already ended or been destroyed
   */
  writeJsonSecretsTo(destination: Writable, signal?: AbortSignal): Promise<void>;

  /** Releases the writer's connection to the secret store. Safe to call more than once. */
  close(): Promise<void>;
}

/**
 * The read surface of a name -> encrypted-value cache. Names match ignoring ASCII case only, and each
 * value is bound to its name. Reads are asynchronous because a cache may fetch a missing value from a
 * remote store.
 */
export interface ProtectedReadOnlyCache {
  /** Decrypts the value stored under `name` into `result`, resolving to the bytes written, or 0 if none is stored. */
  decrypt(name: string, result: Uint8Array, signal?: AbortSignal): Promise<number>;

  /** An upper bound on how many bytes decrypt writes for `name`, or undefined if nothing is stored. */
  maxDecryptedLength(name: string, signal?: AbortSignal): Promise<number | undefined>;
}

/** A {@link ProtectedReadOnlyCache} values can be added to. */
export interface ProtectedCache extends ProtectedReadOnlyCache {
  /** Encrypts and stores `plaintext` under `name`; `plaintext` is zeroed. @throws AlreadyExistsError */
  add(name: string, plaintext: Uint8Array): void;

  /** Encrypts and stores `plaintext` under `name`, replacing any value there; `plaintext` is zeroed. */
  addOrUpdate(name: string, plaintext: Uint8Array): void;
}
