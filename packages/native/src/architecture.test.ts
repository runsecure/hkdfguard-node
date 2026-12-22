import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';

/*
 * Spec D13: only the native library reads a key file. The packages that handle key file paths - dek
 * (its key ring builder and options) and this one - treat a path as a string and nothing more, so
 * none of their shipped sources may use the file system at all: no import of fs or fs/promises,
 * with or without the node: prefix, and no require of either. Tests are exempt.
 */
const PACKAGES = ['dek', 'native'];
const FS_USE = /(?:from\s+|import\s*\(\s*|require\s*\(\s*)['"](?:node:)?fs(?:\/promises)?['"]/;

function shippedSources(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return shippedSources(path);
    return entry.name.endsWith('.ts') && !/\.test(?:-support)?\.ts$/.test(entry.name) ? [path] : [];
  });
}

describe('key file paths (spec D13)', () => {
  for (const name of PACKAGES) {
    it(`are never handed to the file system by ${name}`, () => {
      const sources = shippedSources(join(__dirname, '..', '..', name, 'src'));
      assert.ok(sources.length > 0, `no sources found for ${name}`);
      const offenders = sources.filter((path) => FS_USE.test(readFileSync(path, 'utf8')));
      assert.deepEqual(offenders, []);
    });
  }

  it('recognizes every spelling of a file system import', () => {
    for (const text of ["import { readFile } from 'node:fs';", 'import * as fs from "fs/promises";', "const fs = require('fs');", "await import('node:fs/promises')"]) {
      assert.match(text, FS_USE);
    }
    assert.doesNotMatch("import { join } from 'node:path';", FS_USE);
  });
});
