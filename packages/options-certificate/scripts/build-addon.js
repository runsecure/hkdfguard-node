#!/usr/bin/env node
//
// The package's install script. The add-on is only needed where an operating system store holds the
// key - the Windows certificate store (crypt32 and CNG) and the macOS keychains (the Security
// framework); a file or a Linux OpenSSL provider key is reached through Node's own node:crypto and
// node:tls, so on Linux (and any other platform) nothing is built and no C toolchain is needed to
// install the package.
//
// On Windows and macOS it runs node-gyp rebuild with this Node.js, never through a shell or a PATH
// lookup: the node-gyp npm runs install scripts with (npm sets npm_config_node_gyp to it), else a
// node-gyp installed as a package where this one is. It needs Python 3 and a C compiler (Visual Studio
// Build Tools on Windows, the Xcode command line tools on macOS).

'use strict';

const { spawnSync } = require('node:child_process');
const path = require('node:path');

if (process.platform !== 'win32' && process.platform !== 'darwin') {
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
  console.error('Could not find node-gyp to build the HkdfGuard certificate add-on: install with npm, which provides it, '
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
