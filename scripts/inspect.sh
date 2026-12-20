#!/usr/bin/env bash
# Test harness for check 7, not part of the action: shows where cosign put the signatures of
# an index and its platform manifests, the Fulcio certificate, and what `cosign verify`
# accepts. Needs IMAGE, DIGEST, GITHUB_TOKEN (packages: read); SIGREPO is optional.
set -uo pipefail

repo="${IMAGE#ghcr.io/}"
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "::error::digest must be sha256:<64 hex>"; exit 1; }

registry_token() { # $1: repository path on ghcr.io
  curl -fsS -u "x:${GITHUB_TOKEN}" "https://ghcr.io/token?service=ghcr.io&scope=repository:$1:pull" | jq -r .token
}
api() { # $1: repository path, $2: path after /v2/<repo>/, $3: Accept
  curl -sS -H "Authorization: Bearer $(registry_token "$1")" -H "Accept: ${3:-application/vnd.oci.image.index.v1+json}" \
    "https://ghcr.io/v2/$1/$2"
}
ACCEPT_ALL='application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json,application/vnd.docker.distribution.manifest.list.v2+json'

section() { echo; echo "=== $*"; }

section "index $DIGEST"
api "$repo" "manifests/$DIGEST" "$ACCEPT_ALL" | jq -c '{mediaType, manifests: [.manifests[] | {digest, platform: ((.platform.os // "") + "/" + (.platform.architecture // "")), ref: .annotations["vnd.docker.reference.type"]}]}'
mapfile -t platform_digests < <(api "$repo" "manifests/$DIGEST" "$ACCEPT_ALL" | jq -r '.manifests[] | select(.platform.os != "unknown") | .digest')

for r in "$repo" ${SIGREPO:+"${SIGREPO#ghcr.io/}"}; do
  section "tags in $r"
  api "$r" "tags/list" | jq -c .tags
done

for target in "$DIGEST" "${platform_digests[@]}"; do
  section "referrers API for $target in $repo"
  curl -sS -o /tmp/ref.json -w 'HTTP %{http_code} %{content_type}\n' -H "Authorization: Bearer $(registry_token "$repo")" \
    -H 'Accept: application/vnd.oci.image.index.v1+json' "https://ghcr.io/v2/$repo/referrers/$target"
  jq -c '[.manifests[]? | {digest, artifactType}]' /tmp/ref.json 2>/dev/null || head -c 300 /tmp/ref.json
  tag="sha256-${target#sha256:}"
  for r in "$repo" ${SIGREPO:+"${SIGREPO#ghcr.io/}"}; do
    for t in "$tag" "$tag.sig"; do
      out="$(api "$r" "manifests/$t" "$ACCEPT_ALL")"
      if jq -e .mediaType >/dev/null 2>&1 <<<"$out"; then
        echo "tag $r:$t -> $(jq -c '{mediaType, artifactType, manifests: [.manifests[]? | {digest, artifactType}], layers: [.layers[]? | .mediaType]}' <<<"$out")"
      fi
    done
  done
done

section "the sigstore bundle of $DIGEST (from the referrers tag), and its certificate"
for r in "$repo" ${SIGREPO:+"${SIGREPO#ghcr.io/}"}; do
  idx="$(api "$r" "manifests/sha256-${DIGEST#sha256:}" "$ACCEPT_ALL")"
  m="$(jq -r '[.manifests[]? | select(.artifactType == "application/vnd.dev.sigstore.bundle.v0.3+json")][0].digest // empty' <<<"$idx" 2>/dev/null)"
  [[ -n "$m" ]] || continue
  layer="$(api "$r" "manifests/$m" "application/vnd.oci.image.manifest.v1+json" | jq -r '.layers[0].digest')"
  curl -sSL -H "Authorization: Bearer $(registry_token "$r")" "https://ghcr.io/v2/$r/blobs/$layer" >/tmp/bundle.json
  echo "bundle in $r, manifest $m:"
  echo "BUNDLE-JSON $(jq -c . /tmp/bundle.json)"
  jq -r '.verificationMaterial.certificate.rawBytes' /tmp/bundle.json | base64 -d >/tmp/cert.der
  openssl x509 -inform DER -in /tmp/cert.der -noout -text | sed -n '/Subject Alternative Name/,$p'
  break
done

ID_RE='^https://github\.com/BitecloudTest/slice0-signing/\.github/workflows/build\.yml@refs/heads/main$'
ISSUER='https://token.actions.githubusercontent.com'
verify() { # $1: label, rest: env assignments
  local label="$1" digest="$2"; shift 2
  if out="$(env "$@" cosign verify --certificate-identity-regexp "$ID_RE" --certificate-oidc-issuer "$ISSUER" "${IMAGE}@${digest}" 2>&1)"; then
    echo "VERIFY OK   $label ${digest:0:19}"
  else
    echo "VERIFY FAIL $label ${digest:0:19}: $(tail -n1 <<<"$out")"
  fi
}
section "cosign verify (keyless, identity $ID_RE)"
cosign version | grep GitVersion
verify "index" "$DIGEST"
for d in "${platform_digests[@]}"; do verify "platform" "$d"; done
if [[ -n "${SIGREPO:-}" ]]; then
  verify "index, COSIGN_REPOSITORY=$SIGREPO" "$DIGEST" "COSIGN_REPOSITORY=$SIGREPO"
  for d in "${platform_digests[@]}"; do verify "platform, COSIGN_REPOSITORY=$SIGREPO" "$d" "COSIGN_REPOSITORY=$SIGREPO"; done
fi
section "cosign verify output of the index (payload and GitHub claims)"
env ${SIGREPO:+COSIGN_REPOSITORY="$SIGREPO"} cosign verify --certificate-identity-regexp "$ID_RE" --certificate-oidc-issuer "$ISSUER" "${IMAGE}@${DIGEST}" 2>/dev/null | jq -c '.[] | .optional // .' | head -3
