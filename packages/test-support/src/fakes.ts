import { aeadMaxPlaintextLength, type EncryptedFormatProvider, type KeyTrackingValue } from '@runsecure/hkdfguard-abstractions';

/** A log entry captured by {@link capturingLogger}. */
export interface CapturedEntry {
  level: string;
  message: string;
  attributes: Record<string, unknown>;
}

/** A console-shaped logger that records every entry, with a filter by event id. */
export function capturingLogger(): {
  logger: Record<'debug' | 'info' | 'warn' | 'error', (message: string, attributes: Record<string, unknown>) => void>;
  entries: CapturedEntry[];
  withEventId(id: number): CapturedEntry[];
} {
  const entries: CapturedEntry[] = [];
  const at = (level: string) => (message: string, attributes: Record<string, unknown>) => { entries.push({ level, message, attributes }); };
  return {
    logger: { debug: at('debug'), info: at('info'), warn: at('warn'), error: at('error') },
    entries,
    withEventId: (id) => entries.filter((e) => e.attributes['event.id'] === id),
  };
}

/** Formats values as "enc::v<version>::<value>", like the dek package's DefaultFormatProvider, with looser checks. */
export class TestFormatProvider implements EncryptedFormatProvider {
  format(keyVersion: number, value: Uint8Array): string {
    return `enc::v${keyVersion}::${Buffer.from(value).toString('latin1')}`;
  }

  parse(encrypted: string): KeyTrackingValue {
    const match = /^enc::v(-?\d+)::([A-Za-z0-9+/=]*)$/.exec(encrypted);
    if (match === null) {
      throw new Error('malformed value');
    }
    return { keyVersion: Number(match[1]), value: new Uint8Array(Buffer.from(match[2]!, 'latin1')) };
  }

  maxDecryptedLength(encrypted: string): number {
    return aeadMaxPlaintextLength(this.parse(encrypted).value.length);
  }
}
