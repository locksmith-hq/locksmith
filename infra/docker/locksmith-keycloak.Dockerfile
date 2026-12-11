# syntax=docker/dockerfile:1
# Sign-in for a self-hosted Locksmith (decision SH-2): Keycloak with the Locksmith login theme and the `locksmith`
# realm, built for Postgres. Build context: the repository root.
#   docker build -f infra/docker/locksmith-keycloak.Dockerfile -t locksmith-keycloak .
# The realm (keycloak-realm.json) is imported on first start; ${LOCKSMITH_URL} in it is the console's address.
# Email is not verified by Keycloak: Locksmith's setup and invite links prove it, so no mail server is needed.

ARG KEYCLOAK_IMAGE=keycloak/keycloak:26.8.2

FROM node:24-bookworm-slim AS theme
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
# As infra/compose/keycloak/Dockerfile: Maven Central answers HTTP 429 now and then, so the jar build is retried.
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

FROM ${KEYCLOAK_IMAGE} AS build
ENV KC_DB=postgres KC_HEALTH_ENABLED=true
COPY --from=theme /src/apps/keycloak-theme/dist_keycloak/locksmith-keycloak-theme.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build

FROM ${KEYCLOAK_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="Locksmith sign-in" \
      org.opencontainers.image.source="https://github.com/locksmith-hq/locksmith" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /opt/keycloak/ /opt/keycloak/
COPY infra/docker/keycloak-realm.json /opt/keycloak/data/import/locksmith.json
# Passwords of 12 characters or more that leaked most often (the NCSC's 100k list, via SecLists, MIT), lower case: the
# realm's passwordBlacklist policy refuses them.
COPY infra/docker/keycloak-common-passwords.txt /opt/keycloak/data/password-blacklists/common-passwords.txt
# Starts Keycloak and brings the realm of an install made by an older release up to date (password reset).
COPY --chmod=755 infra/docker/keycloak-start.sh /opt/keycloak/bin/locksmith-start.sh
ENV KC_DB=postgres KC_HEALTH_ENABLED=true KC_HTTP_ENABLED=true KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true
ENTRYPOINT ["/opt/keycloak/bin/locksmith-start.sh"]
CMD ["start", "--optimized", "--import-realm"]
