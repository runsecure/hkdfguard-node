import { INVALID_SPAN_CONTEXT, metrics, SpanStatusCode, trace, type Attributes, type Meter, type Span, type Tracer } from '@opentelemetry/api';
import { AttributeNames, EventNames } from './names.js';
import { redactedError } from './redact.js';

/** Runs a call into the application's tracer so that an exception from it can't change what the operation being traced does. */
function quietly(action: () => void): void {
  try {
    action();
  } catch {
    // Deliberately ignored: see above.
  }
}

/** Holds a sensitive-logging flag, possibly shared by several components. */
class Flag {
  value = false;
}

/**
 * One component's telemetry surface: a tracer and meter sharing that component's instrumentation
 * scope name, a sensitive-logging toggle, and the helpers every operation across the library
 * calls through.
 *
 * Tracers and meters come from the global OpenTelemetry API each time they are requested, so an
 * application may register its providers at any point - before or after this package is loaded.
 * Spans started with {@link withSpan} are made active, so with a context manager registered they
 * nest under the caller's span automatically.
 */
export class ComponentTelemetry {
  readonly #flag: Flag;

  /** @internal Use the instances on {@link HkdfGuardTelemetry}. */
  constructor(
    /** This component's tracer/meter scope name - e.g. "HkdfGuard.Cache". */
    readonly sourceName: string,
    sharedFlagOwner?: ComponentTelemetry,
  ) {
    this.#flag = sharedFlagOwner ? sharedFlagOwner.#flag : new Flag();
  }

  /** This component's tracer, from the global tracer provider. */
  get tracer(): Tracer {
    return trace.getTracer(this.sourceName);
  }

  /** This component's meter, from the global meter provider. */
  get meter(): Meter {
    return metrics.getMeter(this.sourceName);
  }

  /**
   * When enabled, sensitive operations emit additional debug telemetry (operation metadata such as
   * buffer lengths and identifiers). Raw key, plaintext, and ciphertext bytes are never logged,
   * whatever this says. Components sharing a flag owner (Cache, DataProtection and
   * EncryptedConfiguration share Root's) read and write that owner's flag.
   */
  get enableSensitiveLogging(): boolean {
    return this.#flag.value;
  }

  /** @throws TypeError `value` isn't a boolean: 'false' or 0 from an environment variable would read as on (security review L35). */
  set enableSensitiveLogging(value: boolean) {
    if (typeof value !== 'boolean') throw new TypeError(`enableSensitiveLogging must be true or false, not a ${value === null ? 'null' : typeof value}.`);
    this.#flag.value = value;
  }

  /**
   * Runs `operation` inside an active span named `spanName`. An error it throws - or a promise it
   * returns that rejects - is recorded on the span (see {@link recordException}) and rethrown; the
   * span ends when `operation` finishes either way.
   *
   * The tracer is the application's code, and nothing it throws changes the outcome: `operation`
   * runs exactly once, and what it returned or threw is what the caller gets, whether the tracer
   * failed to start the span, to record on it or to end it, and whatever its startActiveSpan returns
   * (a wrapper that drops the callback's result, or never calls it). Otherwise a tracing fault could fail an
   * operation that had already taken effect - a key added to a ring, say - or hide its real error.
   * A tracer that doesn't call back before startActiveSpan returns gets the operation run untraced
   * then; if it calls back later, that span is only ended, and the operation doesn't run again.
   *
   * Give `names` when the error could quote a secret's name: called once `operation` has failed, it
   * returns every such name, and the span records the error as {@link loggedError} gives it. The
   * caller still gets the error itself.
   */
  withSpan<T>(spanName: string, operation: (span: Span) => T, names?: () => readonly string[]): T {
    const record = (span: Span, error: unknown): void => quietly(() => {
      let recorded: unknown;
      try {
        recorded = names === undefined ? error : this.loggedError(error, ...names());
      } catch {
        // The names are unknown (what was looked up wasn't a string, say), so the message can't be shown.
        recorded = new Error('The failure could not be described.');
      }
      recordException(span, recorded);
    });
    // Held in an object: the compiler can't see a closure's assignment to a local variable.
    const ran: { outcome?: { value: T } | { error: unknown }; abandoned?: boolean } = {};
    const traced = (span: Span): T => {
      // Called after the fallback ran the operation untraced, or a second time: never run it again
      // - a late decrypt would write plaintext into a buffer the caller may already have wiped.
      if (ran.abandoned || ran.outcome !== undefined) {
        quietly(() => span.end());
        return undefined as T;
      }
      let result: T;
      try {
        result = operation(span);
      } catch (error) {
        ran.outcome = { error };
        record(span, error);
        quietly(() => span.end());
        throw error;
      }

      if (result instanceof Promise) {
        const settled = result.then(
          (value: unknown) => {
            quietly(() => span.end());
            return value;
          },
          (error: unknown) => {
            record(span, error);
            quietly(() => span.end());
            throw error;
          },
        ) as T;
        ran.outcome = { value: settled };
        return settled;
      }
      ran.outcome = { value: result };
      quietly(() => span.end());
      return result;
    };

    try {
      // What the tracer returns is ignored: a wrapper that drops the callback's result would otherwise
      // make encrypt and decrypt return undefined.
      this.tracer.startActiveSpan(spanName, traced);
    } catch {
      // Whatever the tracer threw is ignored as well: the operation's own outcome, below, stands.
    }
    const { outcome } = ran;
    // The tracer threw before running the operation, or never ran it: run it untraced, and make a
    // later call of traced a no-op.
    if (outcome === undefined) {
      ran.abandoned = true;
      return operation(trace.wrapSpanContext(INVALID_SPAN_CONTEXT));
    }
    // The operation ran: its own error (even one the tracer swallowed), or its result, stands.
    if ('error' in outcome) throw outcome.error;
    return outcome.value;
  }

  /**
   * `error` as a log entry or span may show it: `error` itself while sensitive logging is enabled;
   * otherwise a copy with every occurrence of each of `names` replaced by {@link REDACTED_NAME}, so a
   * failure never names a secret unless sensitive logging is on. Pass every name the failure could
   * quote: the one looked up, and any it was looked up under (see {@link loggedNames}).
   *
   * A name is matched ignoring ASCII case, as written and as a URL, a quoted string or JSON escapes
   * it, wherever it appears - also inside a longer word, since a service may quote it with something
   * attached (an AWS ARN ends "name-AbCdEf"). So a message can lose more than the name. Only a name of
   * one or two bytes is matched as a whole token. The copy keeps the error's name, message, stack and
   * code; its causes appear in the stack alone. Throw the original: this is for logs and spans.
   */
  loggedError(error: unknown, ...names: readonly string[]): unknown {
    return this.enableSensitiveLogging ? error : redactedError(error, names);
  }

  /**
   * Adds a fixed-name ({@link EventNames.sensitiveOperation}) event to `span` when sensitive
   * logging is enabled, carrying `operationName` as {@link AttributeNames.operationName} plus every
   * detail. Pass only non-sensitive metadata (lengths, identifiers, timings) - never raw key,
   * plaintext, or ciphertext bytes. Never throws: a span that does can't fail the operation.
   */
  logSensitiveOperation(span: Span | undefined, operationName: string, details: Attributes = {}): void {
    if (!this.enableSensitiveLogging || span === undefined) {
      return;
    }
    quietly(() => {
      if (span.isRecording()) {
        span.addEvent(EventNames.sensitiveOperation, { [AttributeNames.operationName]: operationName, ...details });
      }
    });
  }
}

/**
 * Records `error` on `span` as an exception event and marks the span as errored. An undefined span
 * is a no-op.
 */
export function recordException(span: Span | undefined, error: unknown): void {
  if (span === undefined) {
    return;
  }
  const exception = error instanceof Error ? error : new Error(String(error));
  span.recordException(exception);
  span.setStatus({ code: SpanStatusCode.ERROR, message: exception.message });
}

const root = new ComponentTelemetry('HkdfGuard');

/**
 * One {@link ComponentTelemetry} per component in the library. Root, Cache, DataProtection, and
 * EncryptedConfiguration share one sensitive-logging flag (set any of them, all four read the new
 * value); CryptoProviderManaged keeps its own.
 */
export const HkdfGuardTelemetry = {
  root,
  cache: new ComponentTelemetry('HkdfGuard.Cache', root),
  dataProtection: new ComponentTelemetry('HkdfGuard.DataEncryptionKey', root),
  encryptedConfiguration: new ComponentTelemetry('HkdfGuard.EncryptedConfiguration', root),
  cryptoProviderManaged: new ComponentTelemetry('HkdfGuard.CryptoProvider.Managed'),
} as const;
