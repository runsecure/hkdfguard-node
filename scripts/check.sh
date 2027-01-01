#!/usr/bin/env bash
#
# Every check CI runs, in one place, so a developer runs exactly what a pull request will: a clean
# install from the lockfile (which compiles the native add-ons), a forced build of every package -
# one tsc build type-checks every platform's loader, whatever this host is - each package's tests,
# npm audit of the runtime dependencies, and a dry-run pack of each published package to check what
# it would ship. Stops at the first failure.
#
# Usage (from the repository root, or anywhere):
#   scripts/check.sh                                 # every package
#   scripts/check.sh packages/native-interop        # one or more package directories (tests only)
#
# Needs Node.js 22 or later and npm 10 or later. With an older node or npm on PATH, switch with nvm
# (`nvm use` reads .nvmrc), or run it under exact versions:
#   npx -y -p node@22.24.0 -p npm@10.9.11 -c scripts/check.sh
# Exact, never a range such as node@22: npx installs whatever a range matches, without asking, and
# runs its install scripts, on hosts that may hold provisioned test keys (security review L26).
#
# Environment:
#   HKDFGUARD_CHECK_INSTALL 0 skips the clean install (npm ci), keeping node_modules as it is.
#   HKDFGUARD_CHECK_AUDIT   0 skips npm audit (no network).
#   HKDFGUARD_TEST_SERVICE  a provisioned native service: the native round trips then run too.
#   HKDFGUARD_TEST_AWS_SECRET_NAME, HKDFGUARD_TEST_AZURE_SECRET_ID, HKDFGUARD_TEST_GOOGLE_SECRET_NAME,
#   HKDFGUARD_TEST_VAULT_SECRET_NAME  a secret in that store (or its .test.properties file; the
#                                  Vault token only from HKDFGUARD_TEST_VAULT_TOKEN): that secret
#                                  cache's integration tests run too.
#
# The native round trips (native-interop's, and the end-to-end tests in packages/integration) are
# reported as skipped unless this host has a provisioned test service and, for key files, a test
# folder beneath the key file roots; see packages/native-interop/scripts. The native package's own
# tests run against a stand-in for the library, everywhere.
# The pipeline agent's end-to-end tests are skipped here: scripts/check-pipeline-agent.sh runs them.
# Each secret cache's integration tests (packages/cache-*) are reported as skipped unless its secret
# is named; see docs/how-to/run-*-cache-integration-tests.md.

set -euo pipefail

cd "$(dirname "$0")/.."

note() { echo; echo "==> $*"; }
die() { echo "error: $*" >&2; exit 1; }

# The pinned versions the header gives, for the advice below.
readonly PINNED_RUN="npx -y -p node@22.24.0 -p npm@10.9.11 -c scripts/check.sh"

command -v node >/dev/null || die "node is not on PATH"
node_major="$(node -p 'process.versions.node.split(".")[0]')"
[[ ${node_major} -ge 22 ]] || die "Node.js 22 or later is required (this is $(node --version)); run: nvm use, or ${PINNED_RUN}"
# npm 10 is the npm Node.js 22 ships. An older npm - Debian's and Ubuntu's 9.2.0, say, left on PATH
# by npx -p node@22 alone - exits 0 when a workspace's tests fail, so this script would report
# success over failures, and its patched node-gyp links each add-on against the distribution's own
# libnode (see the check after the install).
command -v npm >/dev/null || die "npm is not on PATH"
npm_major="$(npm --version | cut -d. -f1)"
[[ ${npm_major} -ge 10 ]] || die "npm 10 or later is required (this is $(npm --version)); run: nvm use, or ${PINNED_RUN}"

# Every published package - each workspace that isn't private - in the workspace order, which is
# dependency order: the same list release.yml packs and publishes, found the same way.
# (A read loop, not mapfile: macOS's bash is 3.2.)
PUBLISHED_PACKAGES=()
while IFS= read -r workspace; do PUBLISHED_PACKAGES+=("${workspace}"); done \
    < <(node -p 'require("./package.json").workspaces.filter((w) => !require(`./${w}/package.json`).private).join("\n")')
readonly PUBLISHED_PACKAGES
# Tested, never published: each private workspace with tests (the end-to-end tests across the
# packages over the native library).
TEST_ONLY_PACKAGES=()
while IFS= read -r workspace; do TEST_ONLY_PACKAGES+=("${workspace}"); done \
    < <(node -p 'require("./package.json").workspaces.filter((w) => { const j = require(`./${w}/package.json`); return j.private && j.scripts?.test; }).join("\n")')
readonly TEST_ONLY_PACKAGES
[[ ${#PUBLISHED_PACKAGES[@]} -gt 0 ]] || die "found no published packages in package.json's workspaces"
packages=("$@")
[[ ${#packages[@]} -gt 0 ]] || packages=("${PUBLISHED_PACKAGES[@]}" "${TEST_ONLY_PACKAGES[@]}")
for package in "${packages[@]}"; do
    [[ -f "${package}/package.json" ]] || die "${package} is not a package directory"
done

echo "node $(node --version), npm $(npm --version)"

if [[ ${HKDFGUARD_CHECK_INSTALL:-1} == 1 ]]; then
    note "clean install from package-lock.json, then compile the native add-ons"
    # --ignore-scripts: no dependency's lifecycle script runs. The only install scripts in the
    # lockfile are this repository's own add-on builds, run by name next - npm still runs a script
    # named on the command line under --ignore-scripts, but not its pre- or post- scripts.
    npm ci --ignore-scripts
    npm run install --ignore-scripts --workspace packages/native-interop --workspace packages/securefile \
        --workspace packages/options-certificate
fi

# An add-on linked against a shared libnode (a distribution's node-gyp adds -lnode) loads that
# libnode's whole Node.js runtime into whichever node runs the tests: with any other node, every
# test that loads the add-on dies with SIGSEGV.
if [[ $(uname -s) == Linux ]] && command -v readelf >/dev/null; then
    for addon in packages/*/build/Release/*.node; do
        [[ -e ${addon} ]] || continue
        if readelf -d "${addon}" | grep -q 'NEEDED.*\[libnode\.so'; then
            die "${addon} is linked against a shared libnode: it was built by a distribution's node-gyp. Run with npm 10 or later (nvm use, or ${PINNED_RUN}), without HKDFGUARD_CHECK_INSTALL=0"
        fi
    done
fi

note "build: every package, type-checked for every platform"
node_modules/.bin/tsc --build --force

for package in "${packages[@]}"; do
    note "${package}: test"
    npm test --workspace "${package}"
done

[[ $# -eq 0 ]] || { note "checks passed for: $*"; exit 0; }

if [[ ${HKDFGUARD_CHECK_AUDIT:-1} == 1 ]]; then
    note "npm audit: runtime dependencies"
    npm audit --omit=dev
fi

note "pack: what each published package would ship"
for package in "${PUBLISHED_PACKAGES[@]}"; do
    npm pack --dry-run --json --workspace "${package}" 2>/dev/null | PACKAGE_DIR="${package}" node -e '
        const { readFileSync } = require("node:fs");
        const [{ name, files }] = JSON.parse(readFileSync(0, "utf8"));
        const paths = files.map((f) => f.path);
        const problems = [];
        // npm provenance (trusted publishing) refuses a package whose repository.url is not the
        // repository the workflow runs in.
        const { repository } = JSON.parse(readFileSync(`${process.env.PACKAGE_DIR}/package.json`, "utf8"));
        if (repository?.url !== "git+https://github.com/runsecure/hkdfguard-node.git" || repository?.directory !== process.env.PACKAGE_DIR) {
            problems.push(`repository must be { "type": "git", "url": "git+https://github.com/runsecure/hkdfguard-node.git", "directory": "${process.env.PACKAGE_DIR}" }`);
        }
        if (!paths.includes("dist/index.js") || !paths.includes("dist/index.d.ts")) problems.push("dist/index.js or dist/index.d.ts is missing");
        for (const path of paths) {
            if (/\.test(-support)?\./.test(path)) problems.push(`ships test file ${path}`);
            if (path.endsWith(".ts") && !path.endsWith(".d.ts")) problems.push(`ships TypeScript source ${path}`);
            if (path.startsWith("build/")) problems.push(`ships compiled add-on output ${path}`);
            // The test-host provisioning scripts run as root or elevated: they stay in the repository.
            if (/^scripts\/provision-/.test(path)) problems.push(`ships provisioning script ${path}`);
        }
        if (problems.length > 0) { console.error(`${name}:\n  ${problems.join("\n  ")}`); process.exit(1); }
        console.log(`${name}: ${paths.length} files`);
    '
done

note "all checks passed"
