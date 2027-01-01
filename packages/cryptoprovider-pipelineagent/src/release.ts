import { lstat, open } from 'node:fs/promises';
import { join } from 'node:path';
import { jsonErrorLocation } from '@runsecure/hkdfguard-abstractions';
import { PipelineAgentError } from './errors.js';
import { printable } from './tool.js';

/** The one manifest.json format this package reads. */
const FORMAT = 'hkdfguard-pipeline-manifest-v1';

/** It lists every value's name and every host. */
const MAX_MANIFEST_LENGTH = 64 << 20;

/** One host's envelope. */
export interface SealedHost {
  /** The host's name in the hosts file. */
  readonly name: string;
  /** The full path of its envelope, for `hkdfguard wrap --dek-envelope-file`. */
  readonly envelopeFile: string;
  /** What an outside signer signs, or {@link muFile} instead; undefined in a signed release. */
  readonly messageFile?: string;
  /** What an outside signer signs, or {@link messageFile} instead; undefined in a signed release. */
  readonly muFile?: string;
  /** The fingerprint of the delivery key the envelope is sealed to. */
  readonly deliveryKeyId: string;
  /** The envelope's own identifier, which the host's audit log records. */
  readonly envelopeId: string;
  /** When the envelope was sealed. */
  readonly createdAt: Date;
  /** When the host stops accepting it. */
  readonly expiresAt: Date;
}

/** What PipelineAgent.exportSealed made. None of it is secret. */
export interface Release {
  /** The full path of the folder it is in. */
  readonly folder: string;
  /** The full path of its manifest.json. */
  readonly manifestFile: string;
  /** The signer's, as the hosts pin it: 64 hex digits. */
  readonly signerFingerprint: string;
  /** False when the envelopes still need the signature of `signerPublicKeyFile`'s owner. */
  readonly signed: boolean;
  /** The hosts file's, in its order. */
  readonly hosts: readonly SealedHost[];
}

/**
 * Reads back what the tool wrote in `folder`, and checks each envelope it names is there.
 * @throws PipelineAgentError (rejecting) it can't be used
 */
export async function readRelease(folder: string, signed: boolean): Promise<Release> {
  try {
    return await read(folder, signed);
  } catch (error) {
    throw new PipelineAgentError("The DEK was sealed and the agent has ended, but its release can't be used; start again with a new agent: "
      + (error instanceof Error ? error.message : String(error)), { cause: error });
  }
}

async function read(folder: string, signed: boolean): Promise<Release> {
  const manifestFile = join(folder, 'manifest.json');
  const manifest = parse(await readLimited(manifestFile));
  if (!isObject(manifest) || manifest.format !== FORMAT) throw new Error(`manifest.json isn't in the format ${FORMAT}.`);
  if (manifest.mode !== 'sealed' || manifest.signed !== signed || !Array.isArray(manifest.hosts) || manifest.hosts.length === 0) {
    throw new Error("manifest.json doesn't describe the export asked for.");
  }
  const hosts: SealedHost[] = [];
  for (const entry of manifest.hosts) hosts.push(await readHost(folder, entry, signed));
  return { folder, manifestFile, signerFingerprint: text(manifest, 'signer_fingerprint'), signed, hosts };
}

async function readLimited(path: string): Promise<string> {
  const file = await open(path, 'r');
  try {
    if ((await file.stat()).size > MAX_MANIFEST_LENGTH) throw new Error(`manifest.json is over ${MAX_MANIFEST_LENGTH} bytes.`);
    return await file.readFile('utf8');
  } finally {
    await file.close();
  }
}

function parse(document: string): unknown {
  try {
    return JSON.parse(document);
  } catch (error) {
    throw new Error(`manifest.json isn't JSON${jsonErrorLocation(error)}.`);
  }
}

async function readHost(folder: string, entry: unknown, signed: boolean): Promise<SealedHost> {
  if (!isObject(entry)) throw new Error("manifest.json has a host that isn't an object.");
  const name = text(entry, 'name');
  // The tool allows a host only a plain name; anything else would lead out of the folder.
  if (['', '.', '..'].includes(name) || /[/\0]/.test(name)) throw new Error(`manifest.json names a host '${printable(name.slice(0, 100))}'.`);
  const own = join(folder, 'hosts', name);
  return {
    name,
    envelopeFile: await present(join(own, 'dek.envelope')),
    ...(signed ? {} : { messageFile: await present(join(own, 'dek.message')), muFile: await present(join(own, 'dek.mu')) }),
    deliveryKeyId: text(entry, 'delivery_key_id'),
    envelopeId: text(entry, 'envelope_id'),
    createdAt: time(entry, 'created_at'),
    expiresAt: time(entry, 'expires_at'),
  };
}

async function present(path: string): Promise<string> {
  const status = await lstat(path);
  if (!status.isFile() || status.size === 0) throw new Error(`${path} isn't a file with something in it.`);
  return path;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(entry: Record<string, unknown>, name: string): string {
  const value = entry[name];
  if (typeof value !== 'string') throw new Error(`manifest.json has no text '${name}' where it should.`);
  return value;
}

function time(entry: Record<string, unknown>, name: string): Date {
  const value = entry[name];
  const date = new Date(typeof value === 'number' && Number.isSafeInteger(value) ? value * 1000 : Number.NaN);
  if (Number.isNaN(date.getTime())) throw new Error(`manifest.json has no time '${name}' where it should.`);
  return date;
}
