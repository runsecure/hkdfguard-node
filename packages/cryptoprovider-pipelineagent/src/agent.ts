import { connect } from 'node:net';
import { isAbsolute, resolve } from 'node:path';
import {
  AEAD_OVERHEAD, AeadAlgorithm, aeadAlgorithmName, ClosedError, configurationPurpose, HkdfGuardError, InvalidArgumentError, InvalidConfigurationKeyError,
  isWellFormed, UnsupportedPlatformError, validateServiceName, wipe, type EncryptedFormatProvider, type PipelineValueEncryptor,
} from '@runsecure/hkdfguard-abstractions';
import { abortReason, ownOptions } from '@runsecure/hkdfguard-abstractions/internal';
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { AttributeNames, HkdfGuardTelemetry, SpanNames } from '@runsecure/hkdfguard-diagnostics';
import { PipelineAgentError } from './errors.js';
import { readRelease, type Release } from './release.js';
import { run, runSync } from './tool.js';

/** Where the native library's documentation installs hkdfguard-pipeline. */
export const DEFAULT_TOOL_PATH = '/usr/local/bin/hkdfguard-pipeline';

/** How long an agent lives unless told otherwise: an hour. */
export const DEFAULT_LIFETIME_MS = 60 * 60_000;

/** The shortest an agent, or an envelope, may live: a minute. */
export const MIN_LIFETIME_MS = 60_000;

/** The longest an agent, or an envelope, may live: a day. */
export const MAX_LIFETIME_MS = 24 * 60 * 60_000;

/**
 * The longest value the tool encrypts, in bytes. The format provider's own limit is usually far lower:
 * about 3 KB for DefaultFormatProvider's default.
 */
export const MAX_PLAINTEXT_LENGTH = 1 << 20;

/** What start prints the agent's socket after. */
const AGENT_VARIABLE = 'HKDFGUARD_PIPELINE_AGENT=';

/**
 * How long each call may take before the tool is taken to have hung. An export seals and signs for
 * every host. Exported from this module for the package's own tests, never from the package index.
 */
export const timeouts = { callMs: 60_000, stopMs: 30_000, exportMs: 300_000 };

const encoder = new TextEncoder();

/** What a {@link PipelineAgent} is started with. All of it is fixed for the agent's life. */
export interface PipelineAgentOptions {
  /** The native service whose hosts receive the DEK. */
  readonly serviceName: string;

  /**
   * The hosts.toml naming each host the DEK may be sealed to, with its pinned delivery key fingerprint.
   * Keep it in the repository, changed only through review: it decides who can read the release. The
   * tool refuses one that anyone but this user or root can change.
   */
  readonly hostsFile: string;

  /** Stamped on every value: the version each host registers the DEK's key file under. 0 to 2^31-1. */
  readonly keyVersion: number;

  /** The one algorithm the DEK is used with, which each host must configure for its key file. */
  readonly algorithm: AeadAlgorithm;

  /**
   * The one the hosts read values with. Every value the tool returns is parsed with it, so one no host
   * could read - one over its length limit - fails here instead. A `new DefaultFormatProvider()` by default.
   */
  readonly formatProvider?: EncryptedFormatProvider;

  /**
   * The full path of hkdfguard-pipeline, {@link DEFAULT_TOOL_PATH} by default. It is never looked up on
   * PATH, since whatever runs is given the secrets.
   */
  readonly toolPath?: string;

  /**
   * An existing folder for the agent's socket, that only this user or root can change, all the way up.
   * $XDG_RUNTIME_DIR by default.
   */
  readonly agentFolder?: string;

  /**
   * How long the agent may live before it wipes the DEK and ends by itself: whole seconds, in
   * milliseconds, {@link MIN_LIFETIME_MS} to {@link MAX_LIFETIME_MS}. {@link DEFAULT_LIFETIME_MS} by default.
   */
  readonly lifetimeMs?: number;
}

/** How {@link PipelineAgent.exportSealed} seals the DEK. Give exactly one of signingKeyFile and signerPublicKeyFile. */
export interface ExportSealedOptions {
  /**
   * How long each host may still accept its envelope: whole seconds, in milliseconds,
   * {@link MIN_LIFETIME_MS} to {@link MAX_LIFETIME_MS}. Keep it at or below the hosts'
   * max_envelope_lifetime_seconds, an hour by default.
   */
  readonly expiresInMs: number;

  /**
   * The ML-DSA-87 signing key that `hkdfguard signer-key create` made. The agent opens it itself: the
   * key never reaches this process.
   */
  readonly signingKeyFile?: string;

  /**
   * The public key of a signer outside the pipeline, such as a KMS or HSM. The envelopes are then
   * written unsigned, each with its messageFile and muFile: sign either, and complete the envelope with
   * `hkdfguard attach-signature` before it expires.
   */
  readonly signerPublicKeyFile?: string;
}

/**
 * A running hkdfguard-pipeline agent, holding one DEK that never enters this process. Every pipeline
 * secret writer takes one where it takes a PipelineDataProtector.
 *
 * Write the encrypted secrets before exporting: the agent ends with its one export, so nothing can be
 * encrypted under that DEK afterwards. {@link close} ends the agent too, and wipes the DEK, exporting
 * nothing: call it in a `finally`.
 *
 * **Requirements.** The tool runs on Linux only. The agent needs 4 MiB of lockable memory (`ulimit -l`),
 * and a folder for its socket that only this user or root can change, all the way up: $XDG_RUNTIME_DIR,
 * or `agentFolder`. Nothing beneath /tmp will do.
 *
 * **What is exposed.** A value goes to the tool on its standard input, never as an argument, and the
 * tool is given none of this process's environment but PATH, HOME, LANG and TZ, so no cloud, vault or CI
 * credential reaches it. A secret's name - the identifier its value is bound to - is an argument, which
 * every account on the machine may be able to read while the call runs, and the release's manifest.json
 * lists every name. Don't put anything secret in a name.
 *
 * While the agent runs, any process of the same user can use it: to encrypt a value, to end it, or to
 * export it, though only to the hosts pinned when it started. None can read its DEK. If this process
 * ends without closing or exporting it (as Ctrl-C ends it, unless a SIGINT listener doesn't), the agent
 * stays until its lifetime runs out or the CI runner ends the job's processes, and then wipes the DEK.
 *
 * @example
 * ```ts
 * const agent = await PipelineAgent.start({
 *   serviceName: 'com.company.orders', hostsFile: 'deploy/hosts.toml', keyVersion: 3, algorithm: AeadAlgorithm.Aes256Gcm,
 * });
 * try {
 *   const writer = AwsSecretsManagerSecretPipelineWriter.create(agent, ['prod/orders#db-password']);
 *   try {
 *     await writer.pullSecrets();
 *     await writer.writeJsonSecrets('out/secrets.json');
 *   } finally {
 *     await writer.close();
 *   }
 *   const release = await agent.exportSealed('out/release', { expiresInMs: 15 * 60_000, signingKeyFile: 'signer.key' });
 *   // Deliver secrets.json, and each release.hosts[i].envelopeFile to its host, for hkdfguard wrap --dek-envelope-file.
 * } finally {
 *   await agent.close();
 * }
 * ```
 */
export class PipelineAgent implements PipelineValueEncryptor {
  /** The version stamped on every value, which each host's KeyFiles entry must name. */
  readonly keyVersion: number;

  /** The one algorithm the DEK is used with, which each host's KeyFiles entry must name. */
  readonly algorithm: AeadAlgorithm;

  readonly #tool: string;
  readonly #socket: string;
  readonly #formatProvider: EncryptedFormatProvider;
  #ended = false; // exported or closed
  #ending = false; // an export or a close is under way
  // The last export or close, settled once it is over: each waits for the one before.
  #last: Promise<unknown> = Promise.resolve();

  private constructor(tool: string, socket: string, keyVersion: number, algorithm: AeadAlgorithm, formatProvider: EncryptedFormatProvider) {
    this.#tool = tool;
    this.#socket = socket;
    this.keyVersion = keyVersion;
    this.algorithm = algorithm;
    this.#formatProvider = formatProvider;
  }

  /**
   * Has the tool check the hosts file and every key it pins, generate a DEK in a new agent process, and
   * leave it running. {@link close} the agent, or export it, when done.
   * @param signal cancels the start: once the tool has said where its agent is, that agent is ended
   * @throws UnsupportedPlatformError (rejecting) this isn't Linux; use @runsecure/hkdfguard-cryptoprovider-managed
   * @throws TypeError (rejecting) a path isn't a string
   * @throws InvalidArgumentError (rejecting) an option the tool isn't run with
   * @throws PipelineToolError (rejecting) the tool refused
   * @throws PipelineAgentError (rejecting) it didn't answer, or didn't say where its agent is
   * @throws Error (rejecting; code ENOENT) the tool isn't there
   */
  static async start(options: PipelineAgentOptions, signal?: AbortSignal): Promise<PipelineAgent> {
    if (process.platform !== 'linux') {
      throw new UnsupportedPlatformError('hkdfguard-pipeline runs on Linux only: use @runsecure/hkdfguard-cryptoprovider-managed.');
    }
    const own = ownOptions(options, ['serviceName', 'hostsFile', 'keyVersion', 'algorithm', 'formatProvider', 'toolPath', 'agentFolder', 'lifetimeMs'],
      'PipelineAgentOptions');
    validateServiceName(own.serviceName);
    aeadAlgorithmName(own.algorithm); // refuses anything but an AeadAlgorithm
    if (!Number.isInteger(own.keyVersion) || own.keyVersion < 0 || own.keyVersion > 2 ** 31 - 1) {
      throw new InvalidArgumentError(`The key version must be an integer between 0 and ${2 ** 31 - 1}, not ${String(own.keyVersion)}.`);
    }
    const ttl = wholeSeconds(own.lifetimeMs ?? DEFAULT_LIFETIME_MS, 'lifetimeMs');
    const tool = own.toolPath ?? DEFAULT_TOOL_PATH;
    if (typeof tool !== 'string') throw new TypeError('toolPath must be a string.');
    if (!isAbsolute(tool)) throw new InvalidArgumentError('toolPath must be a full path.');
    const folder = own.agentFolder ?? process.env.XDG_RUNTIME_DIR;
    if (folder === undefined || folder === '') {
      throw new InvalidArgumentError('There is no $XDG_RUNTIME_DIR here: set agentFolder to a folder only this user can change, not beneath /tmp.');
    }
    // Sealed, never plain: the agent then refuses to export the DEK in plaintext to anyone.
    const args = ['--service-name', own.serviceName, '--export', 'sealed', '--hosts', fullPath(own.hostsFile, 'hostsFile'),
      '--ttl', ttl, '--agent-dir', fullPath(folder, 'agentFolder')];
    if (signal?.aborted) throw abortReason(signal);

    // Killed part-way, start could leave behind an agent nobody knows the socket of. So neither an
    // abort nor a terminal's Ctrl-C reaches it: the agent is ended once its socket is known.
    const output = await run(tool, 'start', args, timeouts.callMs, { ownProcessGroup: true });
    const agent = new PipelineAgent(tool, socketPath(output), own.keyVersion, own.algorithm, own.formatProvider ?? new DefaultFormatProvider());
    if (signal?.aborted) {
      await agent.close();
      throw abortReason(signal);
    }
    return agent;
  }

  /**
   * Has the agent encrypt `plaintext` (a string is taken as UTF-8) bound to `secretIdentifier`, which is
   * an argument of the tool's: see the class. Blocks until the tool answers, a few milliseconds: the
   * writers encrypt each value as they read it, so none waits in memory. The caller's plaintext is not
   * zeroed; the bytes made of a string are.
   * @throws InvalidConfigurationKeyError secretIdentifier is empty, not valid UTF-16 or holds a NUL
   * @throws InvalidArgumentError plaintext is a string holding half of a surrogate pair, or is over {@link MAX_PLAINTEXT_LENGTH} bytes
   * @throws TypeError plaintext is neither a string nor a Uint8Array
   * @throws InvalidFormatError (or the format provider's own) no host could read the value
   * @throws ClosedError the agent has been exported or closed
   * @throws HkdfGuardError (ERR_HKDFGUARD_INVALID_STATE) it is being exported or closed
   * @throws PipelineToolError the tool refused, as it does once the agent's lifetime has run out
   * @throws PipelineAgentError the tool didn't answer, or printed something else
   */
  encrypt(plaintext: Uint8Array | string, secretIdentifier: string): string {
    const telemetry = HkdfGuardTelemetry.dataProtection;
    return telemetry.withSpan(SpanNames.dataProtection.protectorEncrypt, (span) => {
      if (typeof plaintext !== 'string' && !(plaintext instanceof Uint8Array)) throw new TypeError('plaintext must be a string or a Uint8Array.');
      telemetry.logSensitiveOperation(span, SpanNames.dataProtection.protectorEncrypt, {
        [AttributeNames.name]: secretIdentifier, [AttributeNames.plaintextLength]: plaintext.length,
      });
      configurationPurpose(secretIdentifier); // the tool derives the purpose itself; this is for its checks
      if (secretIdentifier.includes('\0')) throw new InvalidConfigurationKeyError('The configuration key must not hold a NUL.');
      if (typeof plaintext !== 'string') return this.#encrypt(plaintext, secretIdentifier);
      // Encoding would replace half of a surrogate pair, so other text than the caller's would be encrypted.
      if (!isWellFormed(plaintext)) throw new InvalidArgumentError("The plaintext isn't well-formed Unicode text.");
      const encoded = encoder.encode(plaintext);
      try {
        return this.#encrypt(encoded, secretIdentifier);
      } finally {
        wipe(encoded);
      }
    }, () => [secretIdentifier]);
  }

  #encrypt(plaintext: Uint8Array, secretIdentifier: string): string {
    if (plaintext.length > MAX_PLAINTEXT_LENGTH) {
      throw new InvalidArgumentError(`The value is ${plaintext.length} bytes, over the tool's limit of ${MAX_PLAINTEXT_LENGTH}.`);
    }
    this.#requireRunning();
    if (this.#ending) throw new HkdfGuardError('ERR_HKDFGUARD_INVALID_STATE', 'This pipeline agent is being exported or closed.');
    const output = runSync(this.#tool, 'encrypt', ['--agent', this.#socket, '--secret-name', secretIdentifier, '--purpose', 'configuration',
      '--algorithm', this.algorithm === AeadAlgorithm.ChaCha20Poly1305 ? 'chachapoly' : 'aesgcm256', '--key-version', String(this.keyVersion), '--value-stdin'],
    plaintext, timeouts.callMs);
    const formatted = withoutNewline(output);
    const { keyVersion, value } = this.#formatProvider.parse(formatted);
    // Base64's padding tells apart lengths that take as many characters.
    const padding = value.at(-2) === PAD ? 2 : value.at(-1) === PAD ? 1 : 0;
    if (keyVersion !== this.keyVersion || (value.length / 4) * 3 - padding !== plaintext.length + AEAD_OVERHEAD) {
      throw new PipelineAgentError('hkdfguard-pipeline encrypt printed something other than this value, encrypted.');
    }
    return formatted;
  }

  /**
   * Has the agent seal the DEK to every host pinned when it started, and end, wiping it. Write the
   * encrypted secrets first: every later call but {@link close} throws ClosedError.
   *
   * A refusal, such as a signing key the tool can't read, leaves the agent running, so the call can be
   * made again. Where the tool failed after sealing, writing the envelopes, its message says the agent has
   * ended: start again with a new one. Close the agent after any failure.
   * @param folder made by the tool, in a folder that exists; it must not exist itself
   * @param signal cancels the export; the agent may or may not have ended: close it
   * @throws TypeError (rejecting) a path isn't a string
   * @throws InvalidArgumentError (rejecting) an argument the tool isn't run with
   * @throws ClosedError (rejecting) the agent has been exported or closed
   * @throws PipelineToolError (rejecting) the tool refused
   * @throws PipelineAgentError (rejecting) the tool didn't answer, or the DEK was sealed but the release can't be used
   */
  async exportSealed(folder: string, options: ExportSealedOptions, signal?: AbortSignal): Promise<Release> {
    const { expiresInMs, signingKeyFile, signerPublicKeyFile } = ownOptions(options, ['expiresInMs', 'signingKeyFile', 'signerPublicKeyFile'], 'ExportSealedOptions');
    const path = fullPath(folder, 'folder');
    const args = ['--out', path, '--expires-in', wholeSeconds(expiresInMs, 'expiresInMs')];
    if ((signingKeyFile === undefined) === (signerPublicKeyFile === undefined)) {
      throw new InvalidArgumentError('Give exactly one of signingKeyFile and signerPublicKeyFile.');
    }
    const signed = signingKeyFile !== undefined;
    if (signed) args.push('--sign-key', fullPath(signingKeyFile, 'signingKeyFile'));
    else args.push('--unsigned', '--signer-public-key', fullPath(signerPublicKeyFile, 'signerPublicKeyFile'));

    await this.#oneAtATime(async () => {
      this.#requireRunning();
      await run(this.#tool, 'export', ['--agent', this.#socket, ...args], timeouts.exportMs, { signal });
      this.#ended = true;
    });
    return readRelease(path, signed);
  }

  /**
   * Ends the agent, which wipes the DEK and exports nothing. After {@link exportSealed}, or a second
   * time, it does nothing. When it fails the agent may still be running, until its lifetime ends; it can
   * be called again.
   * @throws PipelineToolError (rejecting) the tool refused
   * @throws PipelineAgentError (rejecting) the tool didn't answer
   */
  async close(): Promise<void> {
    await this.#oneAtATime(async () => {
      if (this.#ended) return;
      try {
        await run(this.#tool, 'stop', ['--agent', this.#socket], timeouts.stopMs);
      } catch (error) {
        if (!await nothingListens(this.#socket)) throw error;
      }
      this.#ended = true;
    });
  }

  // Runs an export or a close once those before it are over; nothing is encrypted meanwhile.
  async #oneAtATime(operation: () => Promise<void>): Promise<void> {
    const previous = this.#last;
    const current = (async () => {
      await previous;
      this.#ending = true;
      try {
        await operation();
      } finally {
        this.#ending = false;
      }
    })();
    this.#last = current.catch(() => undefined);
    await current;
  }

  #requireRunning(): void {
    if (this.#ended) throw new ClosedError('This pipeline agent has been exported or closed.');
  }
}

const PAD = 0x3d; // '='

function withoutNewline(output: string): string {
  return output.endsWith('\n') ? output.slice(0, -1) : output;
}

function socketPath(output: string): string {
  const line = withoutNewline(output);
  const path = line.slice(AGENT_VARIABLE.length);
  if (!line.startsWith(AGENT_VARIABLE) || !isAbsolute(path) || path.includes('\n')) {
    throw new PipelineAgentError("hkdfguard-pipeline start didn't print its agent's socket, so an agent may be left running until its lifetime ends.");
  }
  return path;
}

/** Whether nothing listens on an agent's socket: the agent ended by itself, or was killed. */
function nothingListens(socket: string): Promise<boolean> {
  return new Promise((resolve) => {
    const connection = connect(socket);
    const settle = (gone: boolean): void => {
      connection.destroy();
      resolve(gone);
    };
    connection.setTimeout(1000, () => settle(false));
    connection.once('connect', () => settle(false));
    connection.once('error', (error: NodeJS.ErrnoException) => settle(error.code === 'ENOENT' || error.code === 'ECONNREFUSED'));
  });
}

/** `ms` as the tool takes a duration. */
function wholeSeconds(ms: number, name: string): string {
  if (!Number.isInteger(ms) || ms < MIN_LIFETIME_MS || ms > MAX_LIFETIME_MS || ms % 1000 !== 0) {
    throw new InvalidArgumentError(`${name} must be whole seconds, in milliseconds, between ${MIN_LIFETIME_MS} and ${MAX_LIFETIME_MS}, not ${String(ms)}.`);
  }
  return String(ms / 1000);
}

function fullPath(path: string | undefined, name: string): string {
  if (typeof path !== 'string') throw new TypeError(`${name} must be a string.`);
  if (path === '' || path.includes('\0')) throw new InvalidArgumentError(`${name} must be a path.`);
  return resolve(path);
}
