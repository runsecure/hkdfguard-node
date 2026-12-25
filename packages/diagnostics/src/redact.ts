/** Replaces a secret's name in a failure that is logged or traced while sensitive logging is off. */
export const REDACTED_NAME = '[redacted]';

/**
 * Implemented by a source of named values that looks a name up under others it derives from it - a
 * secret's name and a key within it, say - any of which a failure may quote in place of the name it
 * was asked for.
 */
export interface NameDeriver {
  /** Every name a failure looking `name` up could quote. */
  loggedNames(name: string): readonly string[];
}

/**
 * Every name a failure looking `name` up in `sources` could quote: `name`, and whatever each source
 * that is a {@link NameDeriver} derives from it. For ComponentTelemetry.loggedError.
 */
export function loggedNames(name: string, ...sources: readonly unknown[]): string[] {
  const names = new Set([name]);
  for (const source of sources) {
    const deriver = source as Partial<NameDeriver> | null | undefined;
    if (typeof deriver?.loggedNames !== 'function') continue;
    for (const derived of deriver.loggedNames(name)) names.add(derived);
  }
  return [...names];
}

/** How many errors of a cause chain a redacted error's stack shows. */
const MAX_CAUSES = 5;

/**
 * `error` with every occurrence of `names` removed; see ComponentTelemetry.loggedError. A new error
 * with the original's name, message, stack and code, and nothing else of it: no cause (its stack,
 * redacted, follows this one's) and no other property, any of which could hold the name. Never throws.
 */
export function redactedError(error: unknown, names: readonly string[]): Error {
  try {
    const longestFirst = names.filter((name) => typeof name === 'string' && name !== '').sort((a, b) => b.length - a.length);
    const spelled = longestFirst.map((name) => ({ spellings: spellings(name), wholeToken: Buffer.byteLength(name) < WHOLE_TOKEN_BELOW }));
    const redact = (text: string): string => {
      for (const { spellings: forms, wholeToken } of spelled) {
        for (const form of forms) text = redactToken(text, form, wholeToken);
      }
      return text;
    };

    if (!(error instanceof Error)) return new Error(redact(String(error)));
    const redacted = new Error(redact(error.message));
    // As the class's own name would be: not enumerable, so a logger doesn't list it as a detail.
    Object.defineProperty(redacted, 'name', { value: redact(String(error.name)), configurable: true, writable: true });
    let stack = stackOf(error);
    let cause: unknown = error.cause;
    for (let i = 0; i < MAX_CAUSES && cause !== undefined && cause !== null; i++) {
      stack += `\n[cause]: ${cause instanceof Error ? stackOf(cause) : String(cause)}`;
      cause = cause instanceof Error ? cause.cause : undefined;
    }
    Object.defineProperty(redacted, 'stack', { value: redact(stack), configurable: true, writable: true });
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string') Object.assign(redacted, { code: redact(code) });
    else if (typeof code === 'number') Object.assign(redacted, { code });
    return redacted;
  } catch {
    // An error whose own members throw: nothing of it can be shown.
    return new Error('The failure could not be described.');
  }
}

const stackOf = (error: Error): string => (typeof error.stack === 'string' && error.stack !== '' ? error.stack : `${error.name}: ${error.message}`);

/** The name length, in UTF-8 bytes, under which a name is replaced only as a whole token. */
const WHOLE_TOKEN_BELOW = 3;

/**
 * `name` as written, then every other way an error may quote it, longest first: URL-escaped (a
 * request URL), as JavaScript and Go quote it, and as JSON encoders write it inside a string.
 */
function spellings(name: string): string[] {
  const forms = new Set<string>();
  const wellFormed = name.toWellFormed();
  const component = encodeURIComponent(wellFormed);
  forms.add(encodeURI(wellFormed));
  forms.add(component);
  // RFC 3986: what encodeURIComponent leaves is escaped too.
  forms.add(component.replace(/[!'()*]/g, percent));
  // As Go's url.PathEscape, and as a form or query encoder, writes it.
  forms.add(component.replace(/[!'()*]/g, percent).replace(/%(?:24|26|2B|3A|3D|40)/g, decodeURIComponent));
  forms.add(new URLSearchParams([['', wellFormed]]).toString().slice(1));
  forms.add(component.replace(/[!'()*]/g, percent).replaceAll('%20', '+'));

  forms.add(name.replace(/['\\]/g, '\\$&'));
  forms.add(goQuoted(wellFormed, false));
  forms.add(goQuoted(wellFormed, true));

  const json = JSON.stringify(name).slice(1, -1);
  const html = json.replace(/[<>&\u2028\u2029]/g, unicodeEscape);
  for (const form of [json, html, jsonEscaped(name, false), jsonEscaped(name, true)]) {
    forms.add(form);
    forms.add(form.replaceAll('/', '\\/'));
  }
  forms.delete(name);
  forms.delete('');
  return [name, ...[...forms].sort((a, b) => b.length - a.length)];
}

const percent = (c: string): string => `%${c.charCodeAt(0).toString(16).toUpperCase()}`;

const unicodeEscape = (unit: string): string => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`;

const SHORT_ESCAPES: Readonly<Record<string, string>> = { '\b': '\\b', '\f': '\\f', '\n': '\\n', '\r': '\\r', '\t': '\\t' };

// As encoders that keep to ASCII write a string's content: '"' and '\' escaped, and every UTF-16
// unit outside printable ASCII as \uXXXX - or, when all is set, every unit but an ASCII letter or digit.
function jsonEscaped(name: string, all: boolean): string {
  if (all) return name.replace(/[^A-Za-z0-9]/g, unicodeEscape);
  return name.replace(/["\\]/g, '\\$&').replace(/[^\x20-\x7e]/g, (c) => SHORT_ESCAPES[c] ?? unicodeEscape(c));
}

// The text between the quotes of Go's %q, or of %+q when ascii is set.
function goQuoted(name: string, ascii: boolean): string {
  let quoted = '';
  for (const c of name) {
    const code = c.codePointAt(0)!;
    if (c === '"' || c === '\\') quoted += `\\${c}`;
    else if (code >= 0x20 && code < 0x7f) quoted += c;
    else if (c === '\x07') quoted += '\\a';
    else if (c === '\v') quoted += '\\v';
    else if (SHORT_ESCAPES[c] !== undefined) quoted += SHORT_ESCAPES[c];
    else if (code < 0x80) quoted += `\\x${code.toString(16).padStart(2, '0')}`;
    else if (!ascii && /[\p{L}\p{M}\p{N}\p{P}\p{S}]/u.test(c)) quoted += c;
    else quoted += code < 0x10000 ? `\\u${code.toString(16).padStart(4, '0')}` : `\\U${code.toString(16).padStart(8, '0')}`;
  }
  return quoted;
}

// Lower-cases ASCII letters alone, so every character keeps its index.
const asciiLower = (text: string): string => text.replace(/[A-Z]+/g, (letters) => letters.toLowerCase());

// Whether message[i] - or the message's start or end - can border a whole name.
const isTokenEdge = (message: string, i: number): boolean => i < 0 || i >= message.length || !/[A-Za-z0-9_-]/.test(message[i]!);

/** Replaces each `token` in `message`, ignoring ASCII case: any occurrence, or only one that is a whole token. */
function redactToken(message: string, token: string, wholeToken: boolean): string {
  const lowerMessage = asciiLower(message);
  const lowerToken = asciiLower(token);
  let redacted = '';
  let copied = 0;
  let from = 0;
  for (;;) {
    const at = lowerMessage.indexOf(lowerToken, from);
    if (at < 0) return copied === 0 ? message : redacted + message.slice(copied);
    const end = at + token.length;
    if (wholeToken && !(isTokenEdge(message, at - 1) && isTokenEdge(message, end))) {
      from = at + 1;
      continue;
    }
    redacted += message.slice(copied, at) + REDACTED_NAME;
    copied = from = end;
  }
}
