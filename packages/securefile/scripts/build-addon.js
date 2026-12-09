#!/usr/bin/env node
//
// The package's install script. The add-on reads what Node's fs can't: on Windows a file's owner,
// DACL, reparse points, final path and drive type; on Linux and macOS a path's access control list,
// which can grant write to accounts its permission bits don't show. Nothing is built elsewhere.
//
// It runs node-gyp rebuild with this Node.js, never through a shell or a PATH lookup: the node-gyp
// npm runs install scripts with (npm sets npm_config_node_gyp to it), else a node-gyp installed as
// a package where this one is. It needs Python 3 and a C compiler: Visual Studio Build Tools on
// Windows, build-essential (or the distribution's equivalent) on Linux, the Xcode command line tools
// on macOS.

'use strict';

const { spawnSync } = require('node:child_process');
const path = require('node:path');

if (!['win32', 'linux', 'darwin'].includes(process.platform)) {
  process.exit(0);
}

// Never resolved from the working directory: whoever starts this script from another folder (a
// package manager, or a build run from a checkout of something else) would otherwise have that
// folder's node_modules choose the node-gyp, and so the code, that builds the add-on. npm's own
// setting is used only as an absolute path, which nothing resolves against the working directory.
function findNodeGyp() {
  const fromNpm = process.env.npm_config_node_gyp;
  if (fromNpm && path.isAbsolute(fromNpm)) return fromNpm;
  try {
    return require.resolve('node-gyp/bin/node-gyp.js', { paths: [__dirname] });
  } catch {
    return undefined;
  }
}

const nodeGyp = findNodeGyp();
if (nodeGyp === undefined) {
  console.error('Could not find node-gyp to build the HkdfGuard SecureFile add-on: install with npm, which provides it, '
    + 'or add node-gyp to the project (npm install --save-dev node-gyp, or the equivalent for your package manager).');
  process.exit(1);
}

// In this package's folder whatever the working directory, so node-gyp builds this binding.gyp and no other.
const result = spawnSync(process.execPath, [nodeGyp, 'rebuild'], { stdio: 'inherit', cwd: path.dirname(__dirname) });
if (result.error) {
  console.error(`Could not run node-gyp: ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
