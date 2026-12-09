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
#   scripts/check.sh packages/keywrapping-native-v1  # one or more package directories (tests only)
#
# Needs Node.js 22 or later. With an older node on PATH:
#   npx -y -p node@22 -c scripts/check.sh
#
# Environment:
#   HKDFGUARD_CHECK_INSTALL 0 skips the clean install (npm ci), keeping node_modules as it is.
#   HKDFGUARD_CHECK_AUDIT   0 skips npm audit (no network).
#   HKDFGUARD_TEST_SERVICE  a provisioned native service: the native round trips then run too.
#   HKDFGUARD_TEST_AWS_KMS_KEY_ID  a symmetric AWS KMS key: the AWS KMS integration tests then run too.
#   HKDFGUARD_TEST_AZURE_WRAP_KEY_ID, HKDFGUARD_TEST_AZURE_SIGN_KEY_ID  an RSA and an EC P-256 Azure Key
#                                  Vault key (or azure.test.properties): the Azure integration tests run too.
#   HKDFGUARD_TEST_GOOGLE_KMS_KEY_NAME  a symmetric Google Cloud KMS key (or google.test.properties): the
#                                  Google Cloud KMS integration tests run too.
#   HKDFGUARD_TEST_VAULT_TRANSIT_KEY  a Vault transit key (or vault.test.properties; the token only from
#                                  HKDFGUARD_TEST_VAULT_TOKEN): the Vault transit integration tests run too.
#   HKDFGUARD_TEST_AWS_SECRET_NAME, HKDFGUARD_TEST_AZURE_SECRET_ID, HKDFGUARD_TEST_GOOGLE_SECRET_NAME,
#   HKDFGUARD_TEST_VAULT_SECRET_NAME  a secret in that store (or its .test.properties file; the
#                                  Vault token only from HKDFGUARD_TEST_VAULT_TOKEN): that secret
#                                  cache's integration tests run too.
#
# The native round trips (keywrapping-native-v1, and the end-to-end tests in packages/integration)
# are reported as skipped unless this host has a provisioned test service; see
# packages/keywrapping-native-v1/scripts. The AWS KMS integration tests (packages/keywrapping-awskms)
# are reported as skipped unless HKDFGUARD_TEST_AWS_KMS_KEY_ID names a KMS key; see
# docs/how-to/run-aws-kms-integration-tests.md. The Azure Key Vault integration tests
# (packages/keywrapping-azurekeyvault) are reported as skipped unless both Azure keys are named, in
# the environment or azure.test.properties; see docs/how-to/run-azure-key-vault-integration-tests.md.
# The Google Cloud KMS integration tests (packages/keywrapping-googlekms) are reported as skipped
# unless the key is named, in the environment or google.test.properties; see
# docs/how-to/run-google-kms-integration-tests.md. The HashiCorp Vault transit integration tests
# (packages/keywrapping-hashicorpvault) are reported as skipped unless the transit key is named, in the
# environment or vault.test.properties; see docs/how-to/run-hashicorp-vault-transit-integration-tests.md.
# Each secret cache's integration tests (packages/cache-*) are reported as skipped unless its secret
# is named; see docs/how-to/run-*-cache-integration-tests.md.

set -euo pipefail

cd "$(dirname "$0")/.."

note() { echo; echo "==> $*"; }
die() { echo "error: $*" >&2; exit 1; }

command -v node >/dev/null || die "node is not on PATH"
node_major="$(node -p 'process.versions.node.split(".")[0]')"
[[ ${node_major} -ge 22 ]] || die "Node.js 22 or later is required (this is $(node --version)); run: npx -y -p node@22 -c scripts/check.sh"

# Every published package, in dependency order.
readonly PUBLISHED_PACKAGES=(
    packages/diagnostics
    packages/abstractions
    packages/securefile
    packages/cryptoprovider-aesgcm256
    packages/keywrapping-native-v1
    packages/keywrapping-awskms
    packages/keywrapping-azurekeyvault
    packages/keywrapping-googlekms
    packages/integration-hashicorpvault
    packages/keywrapping-hashicorpvault
    packages/dek
    packages/cache
    packages/cache-awssecretsmanager
    packages/cache-azurekeyvault
    packages/cache-googlesecretmanager
    packages/cache-hashicorpvault
    packages/cache-jsonsecretsfile
    packages/pipeline
    packages/pipeline-hashicorpvault
    packages/pipeline-awssecretsmanager
    packages/pipeline-azurekeyvault
    packages/pipeline-googlesecretmanager
    packages/encryptedconfig
    packages/integration-configurationresolver
    packages/options-certificate
)
# Tested, never published: the end-to-end tests across the packages over the native KEK.
readonly TEST_ONLY_PACKAGES=(packages/integration)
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
    npm run install --ignore-scripts --workspace packages/keywrapping-native-v1 --workspace packages/securefile \
        --workspace packages/options-certificate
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
        }
        if (problems.length > 0) { console.error(`${name}:\n  ${problems.join("\n  ")}`); process.exit(1); }
        console.log(`${name}: ${paths.length} files`);
    '
done

note "all checks passed"
