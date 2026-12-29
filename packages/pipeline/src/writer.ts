import { isUtf8 } from 'node:buffer';
import { randomBytes } from 'node:crypto';
import { constants, type Stats } from 'node:fs';
import { copyFile, link, lstat, mkdir, open, readdir, readlink, rename, unlink, type FileHandle } from 'node:fs/promises';
import { EOL } from 'node:os';
import { basename, dirname, isAbsolute, join, parse, resolve, sep } from 'node:path';
import type { Writable } from 'node:stream';
import {
  ClosedError, HkdfGuardError, InvalidArgumentError, wipe,
  type PipelineValueEncryptor, type SecretPipelineWriter as SecretPipelineWriterContract, type WriteProtectedSecretFilesOptions,
} from '@runsecure/hkdfguard-abstractions';
import { isWritable, JsonReader, JsonToken, MalformedJsonError, optionalSwitch, ownOptions, writeChunks } from '@runsecure/hkdfguard-abstractions/internal';
import { FilePerSecretCache, InvalidSecretDataError } from '@runsecure/hkdfguard-cache';
import { preparePrivateWindowsFolder, unixAclWriters } from '@runsecure/hkdfguard-securefile/internal';
import { SecretsNotFoundError } from './errors.js';
import { tarArchive } from './tar.js';

/** One secret name a {@link SecretPipelineWriter} pulls: what to read, and the file it is written as. */
export interface SecretRequest {
  /** The name as it was given, key and all. */
  readonly secretName: string;
  /** The key to read; undefined for the secret's whole value. */
  readonly key: string | undefined;
  /** The file it is written as, and the name its value is bound to. */
  readonly fileName: string;
}

/** The options every {@link SecretPipelineWriter} takes. */
export interface SecretPipelineWriterOptions {
  /**
   * Whether what a pull kept may be written although it found some of the secrets named missing.
   * False, the default: every write is then refused until a pull finds them all, so a pipeline that
   * goes on after the pull's SecretsNotFoundError doesn't deliver a set a host would run with some
   * secrets missing from.
   */
  readonly allowPartial?: boolean;
}

const KEY_SEPARATOR = '#';
const FILE_NAME_SEPARATOR = '__';

// rw-r--r--: what each file in a tar archive is unpacked as, and each file written locally is created
// as - the values are encrypted, and only who may write them matters to FilePerSecretCache, which
// refuses a file its group or others can write. Never wider, whatever the umask.
const SECRET_FILE_MODE = 0o644;
// rwxr-xr-x: a folder created for the files, for the same reason.
const SECRET_FOLDER_MODE = 0o755;

const encoder = new TextEncoder();

/**
 * The shared plumbing of a {@link SecretPipelineWriterContract SecretPipelineWriter} over one secret
 * store - the Node port of .NET's HkdfGuard.Pipeline.SecretPipelineWriter: the store's writer supplies
 * only {@link readSecret}, which reads one secret and hands its values to {@link protect},
 * {@link protectSecret} or {@link protectKeys}. Everything else - naming, grouping, encrypting,
 * keeping and writing - as one file per secret, one JSON file of them all, or either to a stream
 * as a tar archive or the JSON - is here. No key ring is involved: the protector's key is the only one.
 *
 * A secret name is the store's name for a secret, optionally followed by {@link KEY_SEPARATOR} and a
 * key it holds: "prod/app#password" is the password key of the secret prod/app. A name without one
 * reads the store's default key, if it has one, or else the secret's whole value. The secrets named
 * are grouped by the store's name, so each is read once however many of its keys are listed.
 *
 * A secret's file name is its name with every '/' and '#' replaced by {@link FILE_NAME_SEPARATOR}
 * (see {@link getFileName}): "prod/app#password" is written as prod__app__password. A name whose
 * file name FilePerSecretCache couldn't read ({@link FilePerSecretCache.isValidName}) is refused, as
 * are two names whose file names differ only in case - Windows and macOS find files ignoring case.
 * Each value is encrypted bound to its file name - `protector.encrypt(value, fileName)` - which is
 * the name FilePerSecretCache decrypts it under, so a renamed file fails authentication.
 *
 * So that a file name comes from only one secret name, a name is also refused if it:
 *  1. holds "__" ("a__b" would be a__b, as "a/b" is);
 *  2. has '_' beside '/' or '#' ("a_/b" and "a/_b" would both be a___b);
 *  3. has an empty part: its store name starts or ends with '/', or holds "//" ("a//b" would be
 *     a____b, and "a/" a__);
 *  4. has '/' or '#' in its key ("a#b/c" would be a__b__c, as "a/b#c" is).
 *
 * A run of one '_' in a file name is then the name's own and a run of two is a '/' or '#'. The one
 * pair left is "a/b" (the secret at a/b) and "a#b" (key b of the secret a), which both write a__b:
 * one writer refuses the two together, as it does any two names whose file names differ only in
 * case, and {@link writeProtectedSecretFiles} with `replaceExisting: false` keeps runs sharing a
 * folder from replacing each other's files.
 *
 * A secret's plaintext never becomes a string: {@link protect} takes it as UTF-8 bytes, in a buffer
 * the store's writer zeroes, checks they are UTF-8 without decoding them (a value that isn't is
 * refused: the protector encrypts text), and hands them to the protector, which encrypts a copy it
 * zeroes. The protector is the caller's and is never closed, so its key can be handed to the wrap
 * process once the files are written.
 *
 * One pull at a time: a pull started while another runs is refused. {@link close} releases the
 * store's connection; a pull after it is refused, though what was kept can still be written.
 */
export abstract class SecretPipelineWriter implements SecretPipelineWriterContract {
  /** Separates a secret's name from the key it reads: "prod/app#password". */
  static readonly KEY_SEPARATOR = KEY_SEPARATOR;

  /** Replaces each '/' and '#' of a secret name in its file name. */
  static readonly FILE_NAME_SEPARATOR = FILE_NAME_SEPARATOR;

  readonly #protector: PipelineValueEncryptor;

  // The secrets to pull, by the store's name: each is read once, for its whole value and its keys.
  readonly #requests = new Map<string, SecretRequest[]>();

  // Each secret's encrypted, formatted value, by file name. File names that differ only in case are
  // refused when the writer is created, so matching them exactly is matching them as a filesystem
  // that ignores case does.
  readonly #protectedSecrets = new Map<string, string>();
  readonly #allowPartial: boolean;
  #pulled = false;
  // How many of the secrets named the last pull found no value for.
  #missing = 0;
  #pulling = false;
  #closed = false;

  /**
   * @param protector encrypts every value read: a PipelineDataProtector or a PipelineAgent. Owned by the caller: the writer never closes it.
   * @param secretNames the secrets to pull, each a name with the key to read after '#' if any.
   *   Copied: a later change to the array isn't seen.
   * @param isValidSecretName whether the store can hold a secret by a name, before any '#'
   * @param defaultKey the key a name without one reads, for a store whose secrets are all sets of
   *   keys (HashiCorp Vault's KV); undefined when such a name reads the secret's whole value
   * @param options whether an incomplete set may be written
   * @throws TypeError protector, secretNames or isValidSecretName is missing, or secretNames isn't an array
   * @throws InvalidArgumentError secretNames is empty, or holds something that isn't a string, a name
   *   the store can't hold (with a key), one another name could make the same file name as (rules 1-4
   *   above), one whose file name isn't one FilePerSecretCache can read, or two with the same file
   *   name, in any case; defaultKey is empty or holds '#'; or options isn't a plain object, has an
   *   unknown member, or its allowPartial isn't a boolean
   */
  protected constructor(
    protector: PipelineValueEncryptor, secretNames: readonly string[], isValidSecretName: (name: string) => boolean, defaultKey?: string,
    options: SecretPipelineWriterOptions = {},
  ) {
    if (protector === undefined || protector === null) throw new TypeError('protector must not be undefined.');
    if (!Array.isArray(secretNames)) throw new TypeError('secretNames must be an array of secret names.');
    if (typeof isValidSecretName !== 'function') throw new TypeError('isValidSecretName must be a function.');
    if (defaultKey !== undefined && (typeof defaultKey !== 'string' || defaultKey.length === 0 || defaultKey.includes(KEY_SEPARATOR))) {
      throw new InvalidArgumentError(`The default key '${String(defaultKey)}' isn't a key.`);
    }

    this.#protector = protector;
    this.#allowPartial = optionalSwitch(ownOptions(options, ['allowPartial'], 'SecretPipelineWriterOptions').allowPartial, 'allowPartial');
    this.#addRequests(secretNames, isValidSecretName, defaultKey);
  }

  /** Every secret pulled, by file name: its value encrypted and formatted, as its file will hold it. */
  get protectedSecrets(): ReadonlyMap<string, string> {
    return this.#protectedSecrets;
  }

  /**
   * The file a secret name is written as: the name with every '/' and '#' replaced by
   * {@link FILE_NAME_SEPARATOR} - "prod/app#password" is prod__app__password - and the name its value
   * is bound to, so the one to look it up by in FilePerSecretCache.
   * @throws TypeError secretName isn't a string
   */
  static getFileName(secretName: string): string {
    if (typeof secretName !== 'string') throw new TypeError('secretName must be a string.');
    return secretName.replaceAll('/', FILE_NAME_SEPARATOR).replaceAll(KEY_SEPARATOR, FILE_NAME_SEPARATOR);
  }

  /**
   * Reads every secret named in the constructor from the store and encrypts each value, keeping it
   * in {@link protectedSecrets} - replacing whatever an earlier pull kept. All of them are read
   * before any missing one is reported.
   * @param signal cancels the reads: passed to the store's client
   * @throws SecretsNotFoundError (rejecting) a secret doesn't exist, or has no such key, or its value
   *   there is empty or isn't a value; every other secret is kept, but written only by a writer made
   *   with {@link SecretPipelineWriterOptions.allowPartial}
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) another pull is running
   * @throws ClosedError (rejecting) the writer has been closed
   *
   * Any other failure {@link readSecret} rejects with propagates, and nothing is kept.
   */
  async pullSecrets(signal?: AbortSignal): Promise<void> {
    if (this.#closed) throw new ClosedError('This secret pipeline writer has been closed.');
    if (this.#pulling) throw new HkdfGuardError('ERR_HKDFGUARD_INVALID_STATE', 'A pull is already running: wait for it to finish.');
    this.#protectedSecrets.clear();
    this.#pulled = false;
    this.#missing = 0;
    this.#pulling = true;
    try {
      const pulled = new Map<string, string>();
      for (const [name, requests] of this.#requests) {
        signal?.throwIfAborted();
        const values = new Map<string, string>();
        await this.readSecret(name, requests, values, signal);
        for (const request of requests) {
          const value = values.get(request.fileName);
          if (value !== undefined) pulled.set(request.fileName, value);
        }
      }

      for (const [fileName, value] of pulled) this.#protectedSecrets.set(fileName, value);
      this.#pulled = true;

      const missing = [...this.#requests.values()].flat().filter((r) => !pulled.has(r.fileName)).map((r) => r.secretName);
      this.#missing = missing.length;
      if (missing.length > 0) throw new SecretsNotFoundError(missing);
    } finally {
      this.#pulling = false;
    }
  }

  /**
   * Writes every secret in {@link protectedSecrets} as a file in `folderPath`, creating the folder if
   * it doesn't exist: the file named for it, holding its encrypted, formatted value as UTF-8 (no
   * BOM). A file already there by that name is replaced, unless `options.replaceExisting` is false;
   * any other file is left as it is.
   *
   * Pass `{ replaceExisting: false }` for a folder that more than one run, or more than one writer,
   * writes into. Then nothing is written if any of the files is already there - as a file, folder,
   * link or anything else, or one differing from it only in ASCII case - so one run can't replace
   * another's value: "a/b" and "a#b" (key b of secret a) both write a__b. Each file's final step
   * then refuses to replace anything that appeared at its name since the check, too: it is linked
   * into place (or, on a filesystem without hard links, copied exclusively) rather than renamed.
   * Clear the folder before writing the next release into it.
   *
   * Each file is written whole to a temporary name in the folder - created exclusively, never
   * through a link - flushed to disk, then renamed into place: a reader never sees a partial file,
   * and a symbolic link planted at a secret's path is replaced, not written through. Files are
   * created mode 0644 and the folder 0755, as the tar archive's entries are, and never wider
   * whatever the umask (Windows ignores the modes: the files inherit the folder's access list). A
   * folder that is itself a symbolic link is refused, and on Linux and macOS so is one another
   * account owns (root aside), or its group or every account can write, or whose access control list
   * lets anyone but this account and root change it (read by @runsecure/hkdfguard-securefile's native
   * add-on, which must be built). The folders
   * above it are held to the same rule, but for a sticky one root owns, such as /tmp, and walked
   * from the root down: a symbolic
   * link among them must belong to root or this account, and the folders it leads to are checked too.
   * On Windows the folder, and every folder above it, must be owned by this user, SYSTEM,
   * Administrators or TrustedInstaller, and be no link or junction; the folder may let no one else
   * change it, what is in it or what is created in it, and one above it may let no one else delete or
   * rename what is in it. One made directly under a drive's root usually lets every signed-in user
   * modify it, and is refused. A missing folder is created only once the one above it has passed.
   *
   * Only encrypted values are written, but FilePerSecretCache refuses a folder or file anyone but
   * administrators and the principals it trusts can modify: write them where the deployment can set
   * that, or set it once they're written.
   * @param folderPath the folder to write to, absolute or relative to the working directory
   * @param options `replaceExisting`: whether a file already there by a secret's name is replaced
   *   (true, the default) or refused
   * @throws TypeError (rejecting) folderPath isn't a string, or options isn't an object or its
   *   replaceExisting isn't a boolean
   * @throws InvalidArgumentError (rejecting) folderPath is empty, names a symbolic link or something that isn't a folder,
   *   or someone other than this user and administrators could change it or a folder above it
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) no pull has completed or the last found secrets
   *   missing (see {@link SecretPipelineWriterOptions.allowPartial})
   * @throws Error (rejecting; code EEXIST) replaceExisting is false and a file is already there:
   *   nothing was written if it was there before the call, and nothing more once it appeared
   */
  async writeProtectedSecretFiles(folderPath: string, options?: WriteProtectedSecretFilesOptions): Promise<void> {
    if (typeof folderPath !== 'string') throw new TypeError('folderPath must be a string.');
    if (folderPath.length === 0) throw new InvalidArgumentError('folderPath must not be empty.');
    if (options !== undefined && (typeof options !== 'object' || options === null)) throw new TypeError('options must be an object.');
    const replaceExisting = options?.replaceExisting ?? true;
    if (typeof replaceExisting !== 'boolean') throw new TypeError('options.replaceExisting must be a boolean.');
    this.#requirePulled();

    const folder = resolve(folderPath);
    await prepareFolder(folder);
    if (!replaceExisting) {
      // Checked first, so a refused run writes nothing; each file's final step refuses one that
      // appears in the meantime. File names are ASCII, so folding ASCII case alone is ignoring case.
      const fileNames = new Set([...this.#protectedSecrets.keys()].map(asciiLower));
      const existing = (await readdir(folder)).filter((entry) => fileNames.has(asciiLower(entry)))
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      if (existing.length > 0) {
        throw Object.assign(
          new Error(`'${folder}' already holds ${existing.join(', ')}: nothing was written, since replacing a file isn't allowed.`),
          { code: 'EEXIST', path: folder },
        );
      }
    }

    for (const [fileName, value] of this.#protectedSecrets) {
      const contents = encoder.encode(value);
      await writeFileInto(folder, fileName, (handle) => handle.writeFile(contents), replaceExisting);
    }
    await syncFolder(folder);
  }

  /**
   * Writes every secret in {@link protectedSecrets} to one JSON file at `filePath`, creating its
   * folder if it doesn't exist: a single object with a member per secret, its file name mapped to
   * its encrypted, formatted value, in file-name order (ordinal), indented by two spaces with the
   * platform's line ending and none after the closing brace, as UTF-8 without a BOM - byte for byte
   * what .NET's WriteJsonSecrets writes on the same platform. A file already there is replaced -
   * written whole to a temporary name in its folder and renamed into place, mode 0644, as
   * {@link writeProtectedSecretFiles} writes each file, so a link at its path is replaced rather
   * than written through, and a folder that is a symbolic link refused. Each value is bound to its
   * member's name - decrypt(value, name) - as it is to its file name in
   * {@link writeProtectedSecretFiles}; JsonSecretsFileReadOnlyCache
   * (@runsecure/hkdfguard-cache-jsonsecretsfile) reads it.
   * @param filePath the file to write, absolute or relative to the working directory
   * @throws TypeError (rejecting) filePath isn't a string
   * @throws InvalidArgumentError (rejecting) filePath is empty, or its folder is one
   *   {@link writeProtectedSecretFiles} would refuse
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) no pull has completed or the last found secrets
   *   missing (see {@link SecretPipelineWriterOptions.allowPartial})
   */
  async writeJsonSecrets(filePath: string): Promise<void> {
    if (typeof filePath !== 'string') throw new TypeError('filePath must be a string.');
    if (filePath.length === 0) throw new InvalidArgumentError('filePath must not be empty.');
    this.#requirePulled();

    const path = resolve(filePath);
    const folder = dirname(path);
    await prepareFolder(folder);
    const json = this.#jsonSecrets();
    await writeFileInto(folder, basename(path), (handle) => handle.writeFile(json));
    await syncFolder(folder);
  }

  /**
   * Writes every secret in {@link protectedSecrets} to `destination` as a tar archive of the files
   * {@link writeProtectedSecretFiles} would write - for a remote tar to unpack, e.g. the stdin of
   * `ssh -T host sudo -n tar -x --no-same-owner -f - -C folder`. The archive is PAX, which GNU tar
   * and bsdtar (macOS, and Windows' tar.exe) both read: one regular file per secret, in file-name
   * order (ordinal), mode 0644 - the values are encrypted, and only who may write them matters to
   * FilePerSecretCache; with --no-same-owner they belong to whoever unpacks them - modified now.
   * Each file is handed to the stream once it has accepted the one before, so a slow reader holds
   * back the writes rather than the archive piling up in memory. Resolves once the stream has
   * accepted the end of the archive; `destination` is left open: end it afterwards.
   *
   * The remote tar replaces any file already there, as {@link writeProtectedSecretFiles} does by
   * default. Where runs share a folder, unpack into one just emptied, or add GNU tar's
   * --keep-old-files, which refuses a file already there.
   * @param destination where to write the archive: a process's standard input
   * @param signal cancels the write: the destination, which may hold part of an archive, is destroyed
   * @throws TypeError (rejecting) destination isn't a Writable
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) no pull has completed or the last found secrets
   *   missing (see {@link SecretPipelineWriterOptions.allowPartial}), or
   *   destination has already ended or been destroyed
   *
   * A failed write rejects with the stream's error.
   */
  async writeProtectedSecretFilesTo(destination: Writable, signal?: AbortSignal): Promise<void> {
    if (!isWritable(destination)) throw new TypeError('destination must be a Writable stream.');
    this.#requirePulled();

    const mtime = Math.floor(Date.now() / 1000);
    const files = this.#sortedSecrets().map(([name, value]) => ({ name, data: encoder.encode(value), mode: SECRET_FILE_MODE, mtime }));
    await writeChunks(destination, tarArchive(files), signal);
  }

  /**
   * Writes every secret in {@link protectedSecrets} to `destination` as the JSON object
   * {@link writeJsonSecrets} would write, byte for byte - for a remote command to store, e.g. the
   * stdin of `ssh -T host sudo -n tee /etc/app/secrets.json`. Resolves once the stream has accepted
   * it; `destination` is left open: end it afterwards.
   * @param destination where to write the JSON: a process's standard input
   * @param signal cancels the write
   * @throws TypeError (rejecting) destination isn't a Writable
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) no pull has completed or the last found secrets
   *   missing (see {@link SecretPipelineWriterOptions.allowPartial}), or
   *   destination has already ended or been destroyed
   *
   * A failed write rejects with the stream's error.
   */
  async writeJsonSecretsTo(destination: Writable, signal?: AbortSignal): Promise<void> {
    if (!isWritable(destination)) throw new TypeError('destination must be a Writable stream.');
    this.#requirePulled();

    await writeChunks(destination, [this.#jsonSecrets()], signal);
  }

  // The secrets object as .NET's Utf8JsonWriter writes it - indented by two spaces, the platform's
  // line ending (Environment.NewLine), relaxed escaping - in UTF-8. The values are formatted
  // ciphertext and the names [A-Za-z0-9._-], so neither needs escaping; JSON.stringify escapes
  // anything else a format provider might write as valid JSON.
  #jsonSecrets(): Uint8Array {
    const secrets = this.#sortedSecrets();
    if (secrets.length === 0) return encoder.encode('{}');
    const members = secrets.map(([name, value]) => `  ${JSON.stringify(name)}: ${JSON.stringify(value)}`);
    return encoder.encode(`{${EOL}${members.join(`,${EOL}`)}${EOL}}`);
  }

  // Every secret kept, in ordinal file-name order.
  #sortedSecrets(): [string, string][] {
    return [...this.#protectedSecrets].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  }

  #requirePulled(): void {
    if (!this.#pulled) throw new HkdfGuardError('ERR_HKDFGUARD_INVALID_STATE', 'No secrets have been pulled: call pullSecrets first.');
    if (this.#missing > 0 && !this.#allowPartial) {
      throw new HkdfGuardError('ERR_HKDFGUARD_INVALID_STATE', `The last pull found no value for ${this.#missing} of the secrets named, so the set is `
        + "incomplete and isn't written: a host would run with some secrets missing. Fix the store and pull again, or make the writer with allowPartial: "
        + 'true if they really are optional.');
    }
  }

  /** Releases the writer's connection to the store ({@link closeStore}). Safe to call more than once. */
  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    await this.closeStore();
  }

  /** Releases the store's connection, once, when the writer is closed. Nothing by default. */
  protected closeStore(): Promise<void> | void {}

  /**
   * Reads the one secret named `name` and encrypts the value each of `requests` asks for into
   * `values`, by its file name - with {@link protect}, {@link protectSecret} or {@link protectKeys} -
   * or resolves without doing so if it doesn't exist. Any other failure should reject. A request left
   * out of values is reported missing.
   * @param name the store's name for the secret, before any '#'
   * @param requests what to read from it: its whole value, a key, or both
   * @param values receives each value encrypted, by file name
   * @param signal cancels the read
   */
  protected abstract readSecret(name: string, requests: readonly SecretRequest[], values: Map<string, string>, signal?: AbortSignal): Promise<void>;

  /**
   * Encrypts a secret's whole value into `values` for each of `requests` without a key, and, when it
   * is a JSON object, the value of each requested key it holds (see {@link protectKeys}), by file
   * name. An empty secret holds nothing. `secret` is the caller's to zero.
   * @throws InvalidSecretDataError the secret isn't UTF-8 text, or is a JSON object holding a key more than once
   */
  protected protectSecret(secret: Uint8Array, requests: readonly SecretRequest[], values: Map<string, string>): void {
    if (secret.length === 0) return;

    for (const request of requests) {
      if (request.key === undefined) values.set(request.fileName, this.protect(secret, request.fileName));
    }

    if (requests.some((r) => r.key !== undefined)) this.protectKeys(secret, requests, values);
  }

  /**
   * Encrypts `plaintext` - UTF-8 bytes - bound to `fileName`, once it is known to be UTF-8; it is
   * checked byte by byte, never decoded into a string. The protector encrypts a copy it zeroes;
   * `plaintext` is the caller's to zero.
   * @returns the encrypted, formatted value
   * @throws InvalidSecretDataError plaintext isn't UTF-8 text, which the protector can't encrypt as it is
   */
  protected protect(plaintext: Uint8Array, fileName: string): string {
    // Decoding would replace every invalid sequence, so a binary value would be written altered.
    if (!isUtf8(plaintext)) throw new InvalidSecretDataError("The secret isn't UTF-8 text: the pipeline protector encrypts text.");
    return this.#protector.encrypt(plaintext, fileName);
  }

  /**
   * When `json` is exactly one JSON object, encrypts the value of each key of `requests` it holds into
   * `values`, as {@link protectKeysAt} does; anything else - plain text that merely starts like JSON
   * included - holds no keys.
   * @throws InvalidSecretDataError the object holds a key more than once
   */
  protected protectKeys(json: Uint8Array, requests: readonly SecretRequest[], values: Map<string, string>): void {
    if (!isObject(json)) return;

    const reader = new JsonReader(json);
    reader.read();
    this.protectKeysAt(reader, requests, values);
  }

  /**
   * Encrypts the value of each key of `requests` that the object `reader` is at the start of holds
   * into `values`, by file name, leaving `reader` at its end: a string as its text, a number, true or
   * false as its JSON text. A null, object, array or empty value is left out. Every value is
   * unescaped into a buffer of its own, and zeroed once encrypted.
   * @throws InvalidSecretDataError the object holds a key more than once
   * @throws MalformedJsonError the JSON is malformed, for the caller to report
   */
  protected protectKeysAt(reader: JsonReader, requests: readonly SecretRequest[], values: Map<string, string>): void {
    const seen = new Set<string>();
    while (SecretPipelineWriter.nextProperty(reader)) {
      const key = reader.getString();
      // Not named: a key is part of a secret name, which is never logged.
      if (seen.has(key)) throw new InvalidSecretDataError('The secret holds a key more than once.');
      seen.add(key);

      const request = find(reader, requests);
      reader.read();
      const token = reader.token();
      if (request !== undefined && (token === JsonToken.String || token === JsonToken.Number || token === JsonToken.True || token === JsonToken.False)) {
        const value = this.protectValue(reader, request.fileName);
        if (value !== undefined) values.set(request.fileName, value);
      } else {
        reader.skip();
      }
    }
  }

  /**
   * Reads the first token of a whole JSON document and says whether it starts an object; an empty or
   * all-whitespace document has none.
   * @throws MalformedJsonError the document doesn't start with a JSON token
   */
  protected static startsObject(reader: JsonReader): boolean {
    return reader.read() && reader.token() === JsonToken.StartObject;
  }

  /**
   * Moves `reader` to the next token and says whether it is a property name - false at the end of
   * the object `reader` is in. Inside an object the reader can't run out of data without throwing
   * MalformedJsonError, so there is nothing else to check.
   */
  protected static nextProperty(reader: JsonReader): boolean {
    reader.read();
    return reader.token() === JsonToken.PropertyName;
  }

  /**
   * Unescapes the string `reader` is at into a buffer of its own (a number, true or false is copied
   * as its JSON text) and encrypts it bound to `fileName`, zeroing it.
   * @returns the encrypted, formatted value; undefined if it is empty
   * @throws InvalidSecretDataError the value isn't UTF-8 text
   */
  protected protectValue(reader: JsonReader, fileName: string): string | undefined {
    // Unescaped, a string is never longer than it is escaped.
    const bytes = new Uint8Array(reader.valueLength);
    try {
      const length = reader.token() === JsonToken.String ? reader.copyString(bytes) : reader.copyRaw(bytes);
      return length === 0 ? undefined : this.protect(bytes.subarray(0, length), fileName);
    } finally {
      wipe(bytes);
    }
  }

  #addRequests(secretNames: readonly string[], isValidSecretName: (name: string) => boolean, defaultKey: string | undefined): void {
    if (secretNames.length === 0) throw new InvalidArgumentError('No secrets are named.');

    const fileNames = new Set<string>();
    for (const secretName of secretNames) {
      if (typeof secretName !== 'string') throw new InvalidArgumentError('A secret name is undefined, or isn\'t a string.');

      const separator = secretName.indexOf(KEY_SEPARATOR);
      const name = separator < 0 ? secretName : secretName.slice(0, separator);
      const key = separator < 0 ? defaultKey : secretName.slice(separator + 1);
      const fileName = SecretPipelineWriter.getFileName(secretName);
      if (name.length === 0 || !isValidSecretName(name) || key === '') {
        throw new InvalidArgumentError(`'${secretName}' isn't a secret name this store can hold, with a key after '${KEY_SEPARATOR}' if any.`);
      }
      const reason = ambiguousFileNameReason(secretName, name, separator < 0 ? undefined : key);
      if (reason !== undefined) {
        throw new InvalidArgumentError(`'${secretName}' ${reason}, so its file name '${fileName}' could also be another secret's.`);
      }
      if (!FilePerSecretCache.isValidName(fileName)) {
        throw new InvalidArgumentError(`'${secretName}' can't be written as a file: its file name '${fileName}' must be `
          + `1-${FilePerSecretCache.MAX_NAME_LENGTH} ASCII letters, digits, '-', '_' and '.', not starting or ending with '.', and not a `
          + 'Windows device name (CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9).');
      }
      // ASCII only, as FilePerSecretCache.isValidName just said, so lower-casing it is ignoring case.
      const folded = fileName.toLowerCase();
      if (fileNames.has(folded)) throw new InvalidArgumentError(`'${secretName}' would be written as '${fileName}', as another secret named is.`);
      fileNames.add(folded);

      let requests = this.#requests.get(name);
      if (requests === undefined) this.#requests.set(name, requests = []);
      requests.push(Object.freeze({ secretName, key, fileName }));
    }
  }
}

// Why secretName's file name couldn't be read back as only that name, or undefined if it can. Each
// '/' and '#' becomes FILE_NAME_SEPARATOR ("__"), so with these refused a run of one '_' in a file
// name is the name's own and a run of two is a separator. key is undefined when the name lists none
// (the default key is never checked here).
function ambiguousFileNameReason(secretName: string, name: string, key: string | undefined): string | undefined {
  if (secretName.includes(FILE_NAME_SEPARATOR)) return `holds '${FILE_NAME_SEPARATOR}', which is what '/' and '${KEY_SEPARATOR}' become`;
  for (const pair of ['_/', '/_', `_${KEY_SEPARATOR}`, `${KEY_SEPARATOR}_`]) {
    if (secretName.includes(pair)) return `has '_' beside '/' or '${KEY_SEPARATOR}' ('${pair}')`;
  }
  if (name.startsWith('/') || name.endsWith('/') || name.includes('//')) return "has an empty part: it starts or ends with '/', or holds '//'";
  if (key !== undefined && (key.includes('/') || key.includes(KEY_SEPARATOR))) return `has '/' or '${KEY_SEPARATOR}' in its key`;
  return undefined;
}

/** The most symbolic links a folder's path may lead through, as securefile's resolveTrusted allows. */
const MAX_SYMBOLIC_LINKS = 40;

// Lower-cases ASCII letters only: String.toLowerCase would also fold some non-ASCII letters into ASCII
// ones (the Kelvin sign into 'k'), matching an entry no ASCII-case-insensitive filesystem would.
function asciiLower(s: string): string {
  return s.replace(/[A-Z]+/g, (letters) => letters.toLowerCase());
}

// Creates `folder` if it doesn't exist, and refuses one that is a symbolic link or isn't a folder:
// the files go only where the path itself says, never where a link someone planted points.
//
// On Linux and macOS it also refuses a folder another account owns (root aside), or that another
// account's group or every account can write, or whose access control list lets another account
// change it, which the mode bits don't show - one made in advance under a shared
// temporary folder, say - since whoever holds it could remove or replace each file as it lands. The
// folders above it are held to the same rule, but for a sticky one root owns (/tmp), where nobody else
// can rename what this account owns: whoever could write one of them could rename the folder away and
// put another in its place. They are walked from the root down without following
// links (security review L22): a symbolic link on the path must belong to root or this account -
// another account's could be re-pointed once checked, even in a sticky folder such as /tmp, where it
// can always change its own entries - and it is followed one hop at a time, the walk going on through
// its target name by name, so the folders and links it leads to are checked in turn (at most
// MAX_SYMBOLIC_LINKS links). A missing folder is created only once the one above it has passed.
//
// On Windows the same is asked of each folder's owner and access control list, and no link is followed
// (preparePrivateWindowsFolder).
async function prepareFolder(folder: string): Promise<void> {
  if (process.platform === 'win32') {
    await preparePrivateWindowsFolder(folder, createFolder);
    return;
  }
  const account = process.geteuid?.();
  if (account === undefined) {
    await mkdir(folder, { recursive: true, mode: SECRET_FOLDER_MODE });
    const status = await lstat(folder);
    if (status.isSymbolicLink()) throw new InvalidArgumentError(`'${folder}' is a symbolic link: secrets are written only to a folder itself.`);
    if (!status.isDirectory()) throw new InvalidArgumentError(`'${folder}' isn't a folder.`);
    return;
  }
  const full = resolve(folder);
  const { root } = parse(full);
  const namesOf = (path: string) => path.split(sep).filter((name) => name !== '' && name !== '.');
  // The names still to walk, in order: the path's own, with a link's target put in its place when
  // one is met. `last` marks the folder's own name, which mustn't be a link.
  const pending = namesOf(full.slice(root.length)).map((name, index, all) => ({ name, last: index === all.length - 1, ofPath: true }));
  checkFolderStatus(root, root, await lstat(root), account);
  // `real` is where the walk is: every folder in it checked, none a link. `spelled` is the path as
  // given, up to the last of its own names walked: messages name that, or for a name from a link's
  // target, where the walk is.
  let real = root;
  let spelled = root;
  let links = 0;
  while (pending.length > 0) {
    const { name, last, ofPath } = pending.shift()!;
    if (name === '..') {
      // Only a link's target holds one (resolve removed the path's own): up to a folder already checked.
      real = dirname(real);
      continue;
    }
    const path = join(real, name);
    if (ofPath) spelled = join(spelled, name);
    const given = ofPath ? spelled : path;
    let status = await lstatIfAny(path);
    if (status === undefined) {
      await createFolder(path);
      status = await lstat(path);
    }
    if (status.isSymbolicLink()) {
      if (last) throw new InvalidArgumentError(`'${folder}' is a symbolic link: secrets are written only to a folder itself.`);
      if (status.uid !== account && status.uid !== 0) {
        throw new InvalidArgumentError(`'${given}' is a symbolic link another account owns (user id ${status.uid}), which could point it elsewhere once `
          + 'checked: secrets are written only through links this account or root owns.');
      }
      if (++links > MAX_SYMBOLIC_LINKS) {
        throw new InvalidArgumentError(`'${folder}' leads through more than ${MAX_SYMBOLIC_LINKS} symbolic links (ELOOP).`);
      }
      // Followed one hop, and the walk goes on through its target name by name, so a link inside the
      // target is held to the same rule - realpath would have followed it unchecked (security review R1).
      const target = await readlink(path);
      if (isAbsolute(target)) {
        real = parse(target).root;
        checkFolderStatus(real, real, await lstat(real), account);
      }
      const targetNames = namesOf(isAbsolute(target) ? target.slice(parse(target).root.length) : target);
      pending.unshift(...targetNames.map((targetName) => ({ name: targetName, last: false, ofPath: false })));
      continue;
    }
    if (!status.isDirectory()) throw new InvalidArgumentError(`'${last ? folder : given}' isn't a folder.`);
    checkFolderStatus(given, path, status, account, last);
    real = path;
  }
}

// One folder, whose parent exists; one made there meanwhile is left for the caller to check.
async function createFolder(path: string): Promise<void> {
  await mkdir(path, { mode: SECRET_FOLDER_MODE }).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'EEXIST') throw error;
  });
}

async function lstatIfAny(path: string): Promise<Stats | undefined> {
  try {
    return await lstat(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw error;
  }
}

// `folder` is how messages name the folder at `path`, which has no link on it.
function checkFolderStatus(folder: string, path: string, status: Stats, account: number, last = false): void {
  if (status.uid !== account && status.uid !== 0) {
    throw new InvalidArgumentError(`'${folder}' belongs to another account (user id ${status.uid}), which could replace what is written there: `
      + 'secrets are written only to a folder this account or root owns, under folders that are too.');
  }
  // What the folder's list lets others do to files made in it counts too, but only for the folder written to.
  const writer = unixAclWriters(path, last).find((each) => each.kind !== 'user' || (each.id !== account && each.id !== 0));
  if (writer !== undefined) {
    const who = writer.kind === 'unknown' ? 'a principal that resolves to no user or group' : `${writer.kind === 'user' ? 'user' : 'group'} id ${writer.id}`;
    throw new InvalidArgumentError(`'${folder}' has an access control list letting ${who} change it or what is in it (${writer.rights}): `
      + "secrets are written only to a folder whose list doesn't (chmod -N on macOS, setfacl -b on Linux).");
  }
  // A sticky folder (/tmp) lets an account remove or rename only its own files, so one root owns is
  // accepted above the folder written to - never as that folder, where another account could put a
  // file at a secret's name first.
  if (!last && status.uid === 0 && (status.mode & 0o1000) !== 0) return;
  if ((status.mode & 0o002) !== 0) {
    throw new InvalidArgumentError(`'${folder}' can be written by every account, any of which could replace what is written there: `
      + 'secrets are written only to a folder that is not (chmod o-w).');
  }
  if ((status.mode & 0o020) !== 0) {
    throw new InvalidArgumentError(`'${folder}' can be written by its group (group id ${status.gid}), any member of which could replace what is `
      + 'written there: secrets are written only to a folder that is not (chmod g-w).');
  }
}

// Writes what `write` writes as `fileName` in `folder`, whole or not at all: to a temporary name first
// - one FilePerSecretCache never reads (it starts with '.'), random, so nothing planted can bear it -
// created exclusively and, where the platform can say so, never through a link; flushed; then
// renamed over the destination, which replaces whatever is there, a symbolic link included, rather
// than writing through it. With `replace` false the destination must not exist: the file is
// hard-linked into place, which fails with EEXIST if anything is at its name (rename always replaces
// on POSIX), and the temporary name then removed; a filesystem without hard links gets an exclusive
// copy instead, which also never replaces but isn't atomic. On any failure the temporary file is
// removed. Exported from this module for the package's own tests, never from the package index.
export async function writeFileInto(folder: string, fileName: string, write: (handle: FileHandle) => Promise<void>, replace = true): Promise<void> {
  const temporary = join(folder, `.hkdfguard-${randomBytes(8).toString('hex')}.tmp`);
  const destination = join(folder, fileName);
  let handle: FileHandle | undefined;
  try {
    handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), SECRET_FILE_MODE);
    await write(handle);
    await handle.sync();
    await handle.close();
    handle = undefined;
    if (replace) {
      await rename(temporary, destination);
    } else {
      await placeWithoutReplacing(temporary, destination);
      await unlink(temporary);
    }
  } catch (error) {
    await handle?.close().catch(() => undefined);
    await unlink(temporary).catch(() => undefined);
    throw error;
  }
}

// Gives `temporary`'s file the name `destination` too, failing with EEXIST if anything is there: by a
// hard link, or where the filesystem has none, an exclusive copy (COPYFILE_EXCL, which never follows a
// link at the destination).
async function placeWithoutReplacing(temporary: string, destination: string): Promise<void> {
  try {
    await link(temporary, destination);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== 'EPERM' && code !== 'ENOTSUP' && code !== 'EOPNOTSUPP' && code !== 'ENOSYS') throw error;
    await copyFile(temporary, destination, constants.COPYFILE_EXCL);
  }
}

// Makes the folder's new entries durable, where a folder can be synced (not on Windows); best effort,
// as the files themselves are already flushed.
async function syncFolder(folder: string): Promise<void> {
  if (process.platform === 'win32') return;
  try {
    const handle = await open(folder, constants.O_RDONLY);
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch {
    // A filesystem that can't sync a folder.
  }
}

// One JSON object and nothing after it but whitespace.
function isObject(json: Uint8Array): boolean {
  const reader = new JsonReader(json);
  try {
    if (!reader.read() || reader.token() !== JsonToken.StartObject) return false;
    reader.skip();
    return !reader.read();
  } catch (error) {
    if (error instanceof MalformedJsonError) return false;
    throw error;
  }
}

// The request for the key reader is at the name of, if any.
function find(reader: JsonReader, requests: readonly SecretRequest[]): SecretRequest | undefined {
  for (const request of requests) {
    if (request.key !== undefined && reader.valueTextEquals(request.key)) return request;
  }
  return undefined;
}
