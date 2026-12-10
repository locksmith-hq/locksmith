# syntax=docker/dockerfile:1
# Local dev Keycloak with the Locksmith login theme (apps/keycloak-theme) baked in. Build context: the repository root.
# `docker compose -f infra/compose/compose.yaml build keycloak`
ARG KEYCLOAK_IMAGE=keycloak/keycloak:26.8.2
FROM node:24-bookworm-slim AS theme
# Keycloakify packages the theme jar with Maven.
RUN apt-get update && apt-get install -y --no-install-recommends maven && rm -rf /var/lib/apt/lists/*
# Maven Central answers HTTP 429 to busy CI runners, so Maven reads it through Google's mirror of Central (the same
# artifacts, served from Google Cloud Storage).
RUN cat > /etc/maven/settings.xml <<'XML'
<settings>
  <mirrors>
    <mirror>
      <id>google-maven-central</id>
      <name>Google mirror of Maven Central</name>
      <url>https://maven-central.storage-download.googleapis.com/maven2/</url>
      <mirrorOf>central</mirrorOf>
    </mirror>
  </mirrors>
</settings>
XML
WORKDIR /src
COPY . .
# Behind a TLS-intercepting proxy, `just up` passes its CA as the `extra_ca` BuildKit secret (never stored in a layer).
# npm's and Maven's downloads are BuildKit caches, so a rebuild needs no network once they are filled. Keycloakify
# gives Maven its own local repository under node_modules unless KEYCLOAKIFY_USE_DEFAULT_MAVEN_REPO is set, so it is set
# and Maven uses ~/.m2, the cache.
# Maven Central answers HTTP 429 now and then on CI runners, which start with an empty cache: the jar build is retried.
RUN --mount=type=secret,id=extra_ca,required=false \
    --mount=type=cache,id=locksmith-npm,target=/root/.npm,sharing=locked \
    --mount=type=cache,id=locksmith-m2,target=/root/.m2,sharing=locked \
    if [ -s /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm ci --ignore-scripts --no-audit --no-fund --prefer-offline \
    && npm run build -w @locksmith-hq/ui \
    && export KEYCLOAKIFY_USE_DEFAULT_MAVEN_REPO=true \
    && for attempt in 1 2 3 4; do \
         npm run build-keycloak-theme -w @locksmith/keycloak-theme && break; \
         if [ "$attempt" = 4 ]; then exit 1; fi; \
         echo "keycloak theme build failed (attempt $attempt), retrying in $((attempt * 30))s"; sleep $((attempt * 30)); \
       done

FROM ${KEYCLOAK_IMAGE}
COPY --from=theme /src/apps/keycloak-theme/dist_keycloak/locksmith-keycloak-theme.jar /opt/keycloak/providers/
# scripts/e2e-web.sh labels the image with a hash of its inputs and rebuilds it only when they change.
ARG INPUTS_HASH=""
LABEL dev.locksmith.inputs="${INPUTS_HASH}"
