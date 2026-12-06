#!/usr/bin/env bash
# Resolve the build images to digests and verify Chainguard's signatures on
# exactly those digests before anything is built from them. Prints the build
# arguments (NAME=image@sha256:...) for docker/build-push-action; the
# Dockerfile records them in image labels.
#
#   ci/resolve-bases.sh
#
# The runtime is not an image: the Dockerfile assembles it from Wolfi
# packages, whose signatures apk checks against the keys in the verified
# wolfi-base image.
#
#   CHAINGUARD_IDENTITY   signing identity to require (default: Chainguard's
#                         public image release workflow)
#
# Needs: docker (buildx), jq, cosign.
set -euo pipefail

identity=${CHAINGUARD_IDENTITY:-https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main}
issuer=https://token.actions.githubusercontent.com

for spec in GO_IMAGE=cgr.dev/chainguard/go:latest WOLFI_BASE=cgr.dev/chainguard/wolfi-base:latest; do
  arg=${spec%%=*}
  ref=${spec#*=}
  digest=$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest}}' | jq -r .digest)
  if [[ $digest != sha256:* ]]; then
    echo "resolve-bases: could not resolve $ref" >&2
    exit 1
  fi
  pinned="${ref%:*}@$digest"
  if ! cosign verify --certificate-oidc-issuer "$issuer" --certificate-identity "$identity" "$pinned" >/dev/null 2>"${TMPDIR:-/tmp}/cosign-$arg.log"; then
    echo "resolve-bases: signature check failed for $pinned" >&2
    cat "${TMPDIR:-/tmp}/cosign-$arg.log" >&2
    exit 1
  fi
  echo "resolve-bases: verified $pinned" >&2
  echo "$arg=$pinned"
done
