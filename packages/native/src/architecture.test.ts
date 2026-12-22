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

/*
 * The test hooks (buildKeyRingForTests, pipelineForTests, sessionKeyForTests and the rest) ship in
 * dist, as plain module exports: they are no barrier against code already running in the process,
 * which could reach any internal state anyway. What is checked here is that no public API offers
 * them: every published package's exports map opens only its entry points, so a hook's module is
 * reachable by file path alone, never by package name; and no entry point exports one.
 */
const PACKAGES_ROOT = join(__dirname, '..', '..');
const HOOK_NAME = /ForTests$/;

function publishedPackages(): { directory: string; manifest: { name: string; exports?: Record<string, unknown> } }[] {
  return readdirSync(PACKAGES_ROOT, { withFileTypes: true }).flatMap((entry) => {
    if (!entry.isDirectory()) return [];
    const directory = join(PACKAGES_ROOT, entry.name);
    let manifest;
    try {
      manifest = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8'));
    } catch {
      return [];
    }
    return manifest.private === true ? [] : [{ directory, manifest }];
  });
}

/** The built file an exports entry resolves to, or undefined for one that isn't a module (package.json). */
function entryFile(target: unknown): string | undefined {
  if (typeof target === 'string') return target.endsWith('.js') ? target : undefined;
  const conditions = target as { default?: unknown; require?: unknown };
  return entryFile(conditions.require ?? conditions.default);
}

describe('test hooks stay off the public API', () => {
  const packages = publishedPackages();

  it('finds the published packages', () => {
    assert.ok(packages.length >= 20, `found only ${packages.length}`);
  });

  for (const { directory, manifest } of packages) {
    it(`${manifest.name} opens only its entry points, none exporting a test hook`, () => {
      assert.ok(manifest.exports !== undefined, 'no exports map: every file in dist could be imported by package name');
      for (const [subpath, target] of Object.entries(manifest.exports)) {
        assert.ok(!subpath.includes('*'), `'${subpath}' opens a pattern of files`);
        const file = entryFile(target);
        if (file === undefined) {
          assert.equal(subpath, './package.json', `'${subpath}' resolves to no module`);
          continue;
        }
        assert.match(file, /^\.\/dist\/(?:.+\/)?index\.js$/, `'${subpath}' opens ${file}, not an entry point`);
        const hooks = Object.keys(require(join(directory, file)) as object).filter((name) => HOOK_NAME.test(name));
        assert.deepEqual(hooks, [], `'${subpath}' exports a test hook`);
      }
    });
  }
});
