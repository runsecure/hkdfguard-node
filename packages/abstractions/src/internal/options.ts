// Reading option names strictly (security review L33, L34 and H16), for every HkdfGuard package that
// takes options from configuration or from code:
//
// - Configuration (parsed JSON, an environment mapping) matches a name ignoring ASCII case only, as
//   .NET's configuration does. Full Unicode folding would let "\u212AeyFiles" (a Kelvin sign that
//   renders as "KeyFiles") stand for KeyFiles, where .NET reads the real member. Two members of one
//   object that fold equal are refused: a reviewer reading one wouldn't see the other.
// - An unknown name is refused, never dropped: it is most likely a typo that would leave a safe
//   default in place of what was meant ("EphemeralKeysStorage": "Native").
// - Options built in code are read from their own members only, so a polluted Object.prototype
//   can't supply one the caller never set (followRedirects, insecureSkipVerify).
import { InvalidArgumentError } from '../errors.js';

/** Makes the error a reader throws, from its message. */
export type OptionsFailure = (message: string) => Error;

/** `text` with the ASCII letters A-Z lowered and every other character kept: how option names compare. */
export function asciiLower(text: string): string {
  return text.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 0x20));
}

/**
 * `name` as an error message may quote it: at most 64 characters, and anything outside printable
 * ASCII as a \u escape - so a look-alike letter shows as what it is, and no control character can
 * start a forged log line. Option names aren't secret.
 */
export function quoteOptionName(name: string): string {
  const shown = name.length > 64 ? `${name.slice(0, 64)}...` : name;
  return `'${shown.replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`)}'`;
}

/**
 * The known name `name` was most likely meant to be - one within a few edits of it, ignoring ASCII
 * case - or undefined when none is that close.
 */
export function nearestOptionName(name: string, known: readonly string[]): string | undefined {
  const given = asciiLower(name.slice(0, 128));
  let best: string | undefined;
  let bestDistance = Infinity;
  for (const candidate of known) {
    const distance = editDistance(given, asciiLower(candidate));
    if (distance < bestDistance) {
      best = candidate;
      bestDistance = distance;
    }
  }
  return bestDistance <= Math.max(2, Math.floor(given.length / 4)) ? best : undefined;
}

// Levenshtein distance; option names are short, and `a` is cut to 128 characters.
function editDistance(a: string, b: string): number {
  let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) {
      current[j] = Math.min(previous[j]! + 1, current[j - 1]! + 1, previous[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    previous = current;
  }
  return previous[b.length]!;
}

function unknownMessage(where: string, key: string, known: readonly string[], spelling: 'configuration' | 'code'): string {
  const near = nearestOptionName(key, known);
  let hint: string;
  if (near === undefined) hint = ` Known names: ${known.join(', ')}.`;
  else if (spelling === 'code' && asciiLower(near) === asciiLower(key)) hint = ` Options built in code spell it '${near}'.`;
  else hint = ` Did you mean '${near}'?`;
  return `'${where}' has an unknown option ${quoteOptionName(key)}.${hint}`;
}

/**
 * The members of a configuration section - an object from JSON, YAML or an environment mapping - by
 * the known name each matches, ignoring ASCII case only.
 *
 * @param where names the section in messages, e.g. "HkdfGuard" or "HkdfGuard:KeyFiles:0"
 * @throws the error `fail` makes, naming the member: one matching no known name, or two that fold to
 *   the same name ("KeyFiles" and "keyfiles")
 */
export function configurationMembers(section: Readonly<Record<string, unknown>>, known: readonly string[], where: string, fail: OptionsFailure): Map<string, unknown> {
  const byLower = new Map(known.map((name) => [asciiLower(name), name]));
  const values = new Map<string, unknown>();
  for (const key of Object.keys(section)) {
    const name = byLower.get(asciiLower(key));
    if (name === undefined) throw fail(unknownMessage(where, key, known, 'configuration'));
    if (values.has(name)) throw fail(`'${where}' gives '${name}' more than once, in names that differ only in case.`);
    values.set(name, section[key]);
  }
  return values;
}

/**
 * The member of `object` named `name` ignoring ASCII case - a section's child section, say - or
 * undefined when there is none. Its other members aren't checked: they are other settings'.
 *
 * @throws the error `fail` makes: two members fold to `name`
 */
export function configurationMember(object: Readonly<Record<string, unknown>>, name: string, where: string, fail: OptionsFailure): unknown {
  const lower = asciiLower(name);
  const keys = Object.keys(object).filter((key) => asciiLower(key) === lower);
  if (keys.length > 1) throw fail(`'${where}' gives '${name}' more than once, in names that differ only in case.`);
  return keys.length === 0 ? undefined : object[keys[0]!];
}

/**
 * A copy of options built in code holding only its own members, after refusing any it doesn't know.
 * The copy has no prototype, so nothing read from it comes from a polluted Object.prototype, and a
 * change to the caller's object afterwards doesn't reach it. Only a plain object is taken: a class
 * instance's getters live on its prototype, and would be dropped without a word.
 *
 * @param where names the options in messages, e.g. "VaultClientOptions" or "tls"
 * @throws InvalidArgumentError (`code`) `options` isn't a plain object, or has a member not in `known`
 *   - one spelt as configuration spells it ("Thumbprint") named with the spelling meant
 */
export function ownOptions<T extends object>(options: T, known: readonly (keyof T & string)[], where: string, code?: string): T {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new InvalidArgumentError(`'${where}' must be an options object.`, code);
  }
  const prototype = Object.getPrototypeOf(options) as unknown;
  if (prototype !== Object.prototype && prototype !== null) {
    throw new InvalidArgumentError(`'${where}' must be a plain object ({ ... }), whose options are its own members.`, code);
  }
  const copy = Object.create(null) as Record<string, unknown>;
  for (const key of Object.keys(options)) {
    if (!(known as readonly string[]).includes(key)) throw new InvalidArgumentError(unknownMessage(where, key, known, 'code'), code);
    copy[key] = (options as Record<string, unknown>)[key];
  }
  return copy as T;
}

/**
 * Whether `value` - an optional switch, already read from the caller's own members - is on: undefined
 * is off, and anything but a boolean is refused, so a 'false' or 0 from an environment variable can't
 * turn a switch on (security review L35).
 * @throws InvalidArgumentError (`code`) `value` is neither undefined nor a boolean
 */
export function optionalSwitch(value: unknown, name: string, code?: string): boolean {
  if (value === undefined) return false;
  if (typeof value !== 'boolean') throw new InvalidArgumentError(`${name} must be true or false, not a ${value === null ? 'null' : typeof value}.`, code);
  return value;
}
