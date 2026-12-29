import { checkServerIdentity } from 'node:tls';
import { InvalidArgumentError } from '../errors.js';
import { ownOptions } from './options.js';

/**
 * Why a request sent through `agent` - a cloud SDK's https agent, or undefined for Node's own - may
 * reach a server whose certificate wasn't verified: it says rejectUnauthorized: false, leaves that to
 * a process where NODE_TLS_REJECT_UNAUTHORIZED=0 turned verification off, or replaces the check
 * that the certificate names the host. Undefined when it verifies. For a message: "... because
 * {reason}".
 */
export function unverifiedTlsReason(agent: unknown): string | undefined {
  const options = (agent as { options?: { rejectUnauthorized?: unknown; checkServerIdentity?: unknown } } | undefined)?.options;
  if (options?.rejectUnauthorized === false) return 'its https agent sets rejectUnauthorized: false';
  if (options?.rejectUnauthorized === undefined && process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
    return 'NODE_TLS_REJECT_UNAUTHORIZED=0 turns it off for the process, and its https agent does not set rejectUnauthorized: true';
  }
  if (options?.checkServerIdentity !== undefined && options.checkServerIdentity !== checkServerIdentity) {
    return 'its https agent has a checkServerIdentity of its own, which replaces the check of the host name';
  }
  return undefined;
}

interface TlsSettings {
  readonly ca?: unknown;
  readonly cert?: unknown;
  readonly key?: unknown;
  readonly passphrase?: unknown;
  readonly pfx?: unknown;
  readonly rejectUnauthorized?: unknown;
}

/**
 * A copy of `settings` - the Azure SDK's `tlsOptions` - with only the members that choose certificates.
 * The SDK spreads the whole object into its https agent, whose options override each request's, so any
 * other member could turn verification off (checkServerIdentity), check for another name (servername)
 * or connect elsewhere (host, socketPath). `where` names it in a message.
 * @throws InvalidArgumentError it isn't a plain object, has another member, or sets
 *   rejectUnauthorized to anything but true
 */
export function ownTlsSettings(settings: object, where: string): object {
  const own = ownOptions<TlsSettings>(settings, ['ca', 'cert', 'key', 'passphrase', 'pfx', 'rejectUnauthorized'], where);
  if (own.rejectUnauthorized !== undefined && own.rejectUnauthorized !== true) {
    throw new InvalidArgumentError(`'${where}' must not set rejectUnauthorized to anything but true: the server's certificate is always verified.`);
  }
  return own;
}

/** Whether `hostname` - IPv6 with or without its brackets - is localhost or an IP literal on the loopback network. */
export function isLoopbackHost(hostname: string): boolean {
  return /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1)$/i.test(hostname);
}
