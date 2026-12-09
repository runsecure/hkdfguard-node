/**
 * Runs application code (its logger, its tracer) so that an exception from it can never decide
 * whether a key is rotated, retired or released. Never exported from the package index.
 */
export function quietly(action: () => void): void {
  try {
    action();
  } catch {
    // Deliberately ignored: see above.
  }
}
