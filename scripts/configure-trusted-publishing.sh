#!/usr/bin/env bash
#
# Makes GitHub Actions the trusted publisher of every published @runsecure/hkdfguard-* package:
# release.yml in runsecure/hkdfguard-node, in the "release" environment, allowed to publish. npm
# then accepts that workflow's OIDC token, and only it, in place of a stored token, and attaches
# provenance to what it publishes. See the header of .github/workflows/release.yml.
#
# Run it once per package, after that package's first version is on the registry - npm can't
# configure trusted publishing for a package that doesn't exist yet. A new package's first version
# is staged from a maintainer's machine (`npm stage publish`, approved with 2FA; see release.yml's
# header): no npm token is stored for the release, and none should exist. Once this script has run,
# set each package to disallow publishing with tokens. A package that already has a trusted
# publisher is left alone, so it's safe to re-run after adding a package. npm allows one trusted publisher per package; to change one, revoke it
# first (npm trust list <package>, npm trust revoke --id <id> <package>).
#
# Needs npm 11.15.0 or later, logged in (npm login) as an account with write access to the
# @runsecure packages and two-factor authentication enabled. The first package asks for a one-time
# password in the browser: tick "skip two-factor authentication for the next 5 minutes" there, and
# the rest go through without asking.
#
# Usage (from the repository root, or anywhere):
#   scripts/configure-trusted-publishing.sh            # configure every package that lacks one
#   scripts/configure-trusted-publishing.sh --dry-run  # say what it would do, change nothing

set -euo pipefail

cd "$(dirname "$0")/.."

readonly REPOSITORY="runsecure/hkdfguard-node"
readonly WORKFLOW="release.yml"
readonly ENVIRONMENT="release"

die() { echo "error: $*" >&2; exit 1; }
note() { echo "==> $*"; }

dry_run=false
case "${1-}" in
    "") ;;
    --dry-run) dry_run=true ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument '$1' (expected --dry-run or nothing)" ;;
esac

command -v npm >/dev/null || die "npm is not on PATH"
npm_version="$(npm --version)"
node -e '
    const [major, minor] = process.argv[1].split(".").map(Number);
    process.exit(major > 11 || (major === 11 && minor >= 15) ? 0 : 1);
' "${npm_version}" || die "npm trust needs npm 11.15.0 or later (this is ${npm_version}); run: npm install -g npm@^11.15.0"
[[ -f .github/workflows/${WORKFLOW} ]] || die ".github/workflows/${WORKFLOW} is missing"
user="$(npm whoami 2>/dev/null)" || die "not logged in to npm; run: npm login"
note "npm ${npm_version}, logged in as ${user}"

# Every published package, in workspace (dependency) order.
packages=()
while IFS= read -r package; do packages+=("${package}"); done < <(node -p '
    require("./package.json").workspaces
        .map((w) => require(`./${w}/package.json`))
        .filter((p) => !p.private)
        .map((p) => p.name)
        .join("\n")')

configured=0 skipped=0 missing=()
for package in "${packages[@]}"; do
    if ! npm view "${package}" name >/dev/null 2>&1; then
        echo "${package}: not on the registry yet; publish its first version, then re-run"
        missing+=("${package}")
        continue
    fi
    existing="$(npm trust list "${package}" --json 2>/dev/null || true)"
    if [[ -n ${existing} && ${existing} != "[]" && ${existing} != "{}" ]]; then
        echo "${package}: already has a trusted publisher; left as it is"
        echo "${existing}" | sed 's/^/    /'
        skipped=$((skipped + 1))
        continue
    fi
    args=(trust github "${package}" --file "${WORKFLOW}" --repository "${REPOSITORY}" --environment "${ENVIRONMENT}" --allow-publish --yes)
    if ${dry_run}; then
        echo "${package}: would run npm ${args[*]}"
    else
        note "${package}"
        npm "${args[@]}"
        sleep 2 # npm asks for a pause between calls, to stay under its rate limit
    fi
    configured=$((configured + 1))
done

echo
${dry_run} && verb="would configure" || verb="configured"
echo "${verb} ${configured}, already configured ${skipped}, not yet published ${#missing[@]}"
[[ ${#missing[@]} -eq 0 ]] || exit 1
