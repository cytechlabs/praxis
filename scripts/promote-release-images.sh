#!/usr/bin/env bash
# Promote already-built, already-gated per-platform images to their registry
# repository, then assemble the one multi-platform index consumers pull.
#
# This does not build anything. Each platform image must already exist locally,
# having been built and gated earlier in the release; promotion is the step
# that makes those exact bytes public.
#
# stdout carries exactly one thing: the validated `sha256:` digest. Everything
# else, including `docker push` progress, goes to stderr. That separation is
# load-bearing rather than cosmetic: the caller captures stdout with command
# substitution and writes it to a single-line workflow output, and push progress
# ends its final line with `digest: sha256:... size: ...`, so letting it reach
# stdout would silently corrupt the digest with something that still looks
# digest-shaped.
#
# Usage:
#   promote-release-images.sh platform <registry/owner/package> <version> <arch>
#   promote-release-images.sh index    <registry/owner/package> <version> <is-stable> <major-minor> \
#                                      <amd64-digest> <arm64-digest>
#
# `platform` pushes the local `<package>:<version>-<arch>` image, an
# immutable per-platform tag, and prints the digest the registry gave it.
#
# `index` creates the one OCI index consumers pull, from exactly the two
# platform digests given, under the version tag, and prints the index digest.
# The moving `<major.minor>` and `latest` tags are added only for a stable
# release, so a prerelease can never become what a new user pulls by default.
# The registry is then asked what the index holds: it must list exactly the two
# digests, one per platform, or the helper fails. Nothing else can become a
# member, so a platform image that was not gated cannot be pulled by tag.
#
# Exit status:
#   0  done; the digest is on stdout
#   1  the push or index creation failed, or the result could not be verified

set -euo pipefail

DIGEST_PATTERN='^sha256:[0-9a-f]{64}$'

abort() {
    printf 'promote-release-images: %s\n' "$1" >&2
    exit 1
}

usage() {
    printf 'usage: %s platform <registry/owner/package> <version> <arch>\n' "${0##*/}" >&2
    printf '       %s index <registry/owner/package> <version> <is-stable> <major-minor> <amd64-digest> <arm64-digest>\n' \
        "${0##*/}" >&2
    exit 1
}

check_repository() {
    case "$1" in
        */*/*) ;;
        *) abort "expected <registry>/<owner>/<package>, got '$1'" ;;
    esac
}

check_digest() {
    printf '%s' "$2" | grep -Eq "${DIGEST_PATTERN}" \
        || abort "$1 is not a sha256 digest: '$2'"
}

promote_platform() {
    [ "$#" -eq 3 ] || usage
    local repository="$1" version="$2" arch="$3"
    case "${arch}" in
        amd64 | arm64) ;;
        *) abort "unsupported architecture '${arch}'" ;;
    esac
    check_repository "${repository}"
    local reference="${repository}:${version}-${arch}"

    # Every command below writes to stderr. Only the final printf uses stdout.
    docker push "${reference}" >&2

    # Ask the daemon what the registry stored rather than parsing push progress,
    # whose format is not a contract.
    local digests count digest
    digests="$(docker image inspect \
        --format '{{range .RepoDigests}}{{println .}}{{end}}' "${reference}" 2>/dev/null \
        | sed -n "s|^${repository}@||p" \
        | sort -u)"

    count="$(printf '%s\n' "${digests}" | grep -c . || true)"
    if [ "${count}" -ne 1 ]; then
        abort "expected exactly one digest for ${reference}, got ${count}: ${digests}"
    fi

    digest="$(printf '%s\n' "${digests}" | grep .)"
    check_digest "digest for ${reference}" "${digest}"
    printf '%s\n' "${digest}"
}

promote_index() {
    [ "$#" -eq 6 ] || usage
    local repository="$1" version="$2" is_stable="$3" major_minor="$4"
    local amd64_digest="$5" arm64_digest="$6"
    check_repository "${repository}"
    check_digest "amd64 digest" "${amd64_digest}"
    check_digest "arm64 digest" "${arm64_digest}"
    [ "${amd64_digest}" != "${arm64_digest}" ] \
        || abort "the amd64 and arm64 digests are identical; one platform was recorded twice"
    command -v jq >/dev/null 2>&1 || abort "jq is not installed"

    local tag_args=(--tag "${repository}:${version}")
    if [ "${is_stable}" = "true" ]; then
        [ -n "${major_minor}" ] || abort "a stable release needs a major.minor tag"
        tag_args+=(--tag "${repository}:${major_minor}" --tag "${repository}:latest")
    fi

    docker buildx imagetools create "${tag_args[@]}" \
        "${repository}@${amd64_digest}" "${repository}@${arm64_digest}" >&2

    local manifest members digest
    manifest="$(docker buildx imagetools inspect --format '{{json .Manifest}}' \
        "${repository}:${version}")" || abort "could not read back ${repository}:${version}"
    members="$(printf '%s' "${manifest}" | jq -r \
        '[.manifests[]? | "\(.platform.os)/\(.platform.architecture)=\(.digest)"] | sort | join(" ")')"
    local expected="linux/amd64=${amd64_digest} linux/arm64=${arm64_digest}"
    if [ "${members}" != "${expected}" ]; then
        abort "index members are '${members}', expected '${expected}'"
    fi

    # The same read-back carries the digest the registry gave the index.
    digest="$(printf '%s' "${manifest}" | jq -r '.digest // empty')"
    check_digest "index digest for ${repository}:${version}" "${digest}"
    printf '%s\n' "${digest}"
}

main() {
    [ "$#" -ge 1 ] || usage
    command -v docker >/dev/null 2>&1 || abort "docker is not installed"
    local mode="$1"
    shift
    case "${mode}" in
        platform) promote_platform "$@" ;;
        index) promote_index "$@" ;;
        *) usage ;;
    esac
}

main "$@"
