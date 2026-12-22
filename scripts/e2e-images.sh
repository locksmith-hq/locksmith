#!/usr/bin/env bash
# The locally built compose images of the Playwright stacks (`locksmith-dev/core`, `locksmith-dev/keycloak`), rebuilt
# only when the files they are built from changed. Sourced by scripts/e2e-dev.sh (and any later stack script) after they
# set `compose` (the docker compose command), `logs` (their log folder) and `images` (the images they need).
# After one run online, a run needs no network: each image carries a hash of its inputs (label dev.locksmith.inputs).
# shellcheck disable=SC2154 # compose, logs and images come from the script that sources this one
if [ -z "${CREW_EXTRA_CA:-}" ] && [ -r "${SSL_CERT_FILE:-}" ] && [ -f "${SSL_CERT_FILE:-}" ]; then export CREW_EXTRA_CA="$SSL_CERT_FILE"; fi
# The core image's build secret defaults to /dev/null, which compose's bake builder refuses to read without a
# privilege flag; an empty file of our own needs none.
if [ -z "${CREW_EXTRA_CA:-}" ]; then
  : >"$logs/no-extra-ca.pem"
  export CREW_EXTRA_CA="$logs/no-extra-ca.pem"
fi

# A hash of the files an image is built from (tracked and untracked, as they are on disk now).
inputs_hash() {
  git ls-files -z -c -o --exclude-standard -- "$@" | xargs -0 sha256sum 2>/dev/null | sha256sum | cut -c1-16
}
[ ${#images[@]} -gt 0 ] || return 0 # a script that only wants the hash
export CORE_INPUTS_HASH KEYCLOAK_INPUTS_HASH
CORE_INPUTS_HASH="$(inputs_hash Cargo.toml Cargo.lock rust-toolchain.toml crates services tests/e2e docs/schemas)"
KEYCLOAK_INPUTS_HASH="$(inputs_hash infra/compose/keycloak package-lock.json ':(glob)**/package.json' apps/keycloak-theme design-system)"
# Rebuild an image only when its inputs changed since it was built: a core image left from an older checkout would
# lack routes this tree serves, and an unchanged one needs no rebuild (and no network).
stale=()
for svc in "${images[@]}"; do
  want="CORE_INPUTS_HASH"
  [ "$svc" = keycloak ] && want="KEYCLOAK_INPUTS_HASH"
  # Image names from infra/compose/compose.yaml.
  have="$(docker image inspect -f '{{index .Config.Labels "dev.locksmith.inputs"}}' "locksmith-dev/$svc" 2>/dev/null || true)"
  [ "$have" = "${!want}" ] || stale+=("$svc")
done
# E2E_IMAGE_REGISTRY (CI: ghcr.io/<owner>/locksmith-dev): images already built for these exact inputs are pulled
# instead of rebuilt, tagged <registry>-<svc>:<inputs hash>. The Keycloak build fetches its theme tooling from Maven
# Central, which answers 429 now and then, so most runs then never reach it. E2E_IMAGE_PUSH=1 (main and the nightly)
# pushes what was built here for later runs.
if [ -n "${E2E_IMAGE_REGISTRY:-}" ] && [ ${#stale[@]} -gt 0 ]; then
  left=()
  for svc in "${stale[@]}"; do
    want="CORE_INPUTS_HASH"
    [ "$svc" = keycloak ] && want="KEYCLOAK_INPUTS_HASH"
    ref="$E2E_IMAGE_REGISTRY-$svc:${!want}"
    if docker pull -q "$ref" >/dev/null 2>&1 \
      && [ "$(docker image inspect -f '{{index .Config.Labels "dev.locksmith.inputs"}}' "$ref")" = "${!want}" ]; then
      docker tag "$ref" "locksmith-dev/$svc"
      echo "e2e: $svc from $ref" >&2
    else
      left+=("$svc")
    fi
  done
  stale=(${left[@]+"${left[@]}"})
fi
if [ ${#stale[@]} -gt 0 ]; then
  echo "e2e: building ${stale[*]} (inputs changed)" >&2
  if declare -F host_image >/dev/null; then # a cloud container (scripts/e2e-cloud.sh)
    for svc in "${stale[@]}"; do
      if [ "$svc" = keycloak ]; then host_image "$svc" "$KEYCLOAK_INPUTS_HASH"; else host_image "$svc" "$CORE_INPUTS_HASH"; fi
    done
  else
    "${compose[@]}" build "${stale[@]}"
  fi
  if [ -n "${E2E_IMAGE_REGISTRY:-}" ] && [ "${E2E_IMAGE_PUSH:-}" = 1 ]; then
    for svc in "${stale[@]}"; do
      want="CORE_INPUTS_HASH"
      [ "$svc" = keycloak ] && want="KEYCLOAK_INPUTS_HASH"
      ref="$E2E_IMAGE_REGISTRY-$svc:${!want}"
      docker tag "locksmith-dev/$svc" "$ref"
      docker push -q "$ref" >/dev/null && echo "e2e: pushed $ref" >&2 || echo "e2e: could not push $ref (the run goes on)" >&2
    done
  fi
fi
# The other images are pulled only when missing, so an offline run uses the ones already here.
