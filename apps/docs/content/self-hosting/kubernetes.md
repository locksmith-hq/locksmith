---
description: Run Locksmith on Kubernetes with the Helm chart each release publishes.
nav: Kubernetes (Helm)
runs: [self-hosted]
---

# Kubernetes (Helm)

Each release publishes a Helm chart next to its images, at `oci://ghcr.io/locksmith-hq/charts/locksmith`. The chart's
version is the release's version, and it runs the images of that release. It runs the same services as the compose
bundle: the server, its gateway and (from 0.2.0) Valkey in one pod sharing the `data` volume, sign-in (Keycloak), and
Postgres unless you bring your own.

## Install

You need Helm 3.8 or later (for OCI charts) and a cluster with a default storage class.

```sh
helm install locksmith oci://ghcr.io/locksmith-hq/charts/locksmith --version 0.1.1 \
  --namespace locksmith --create-namespace \
  --set postgresql.auth.password=$(openssl rand -hex 24)
```

Helm then prints the next steps: wait for the pods, take the one-time setup link from the server's logs, and open the
console. Without an Ingress the defaults suit `kubectl port-forward`.

Keep the database password: an upgrade needs the same one. Read it back from the cluster with:

```sh
kubectl get secret locksmith-db --namespace locksmith -o jsonpath='{.data.password}' | base64 -d
```

To keep it out of your shell history, put it in a Secret and pass `--set postgresql.auth.existingSecret=<name>` instead.

## Configure

See every value and its meaning with:

```sh
helm show values oci://ghcr.io/locksmith-hq/charts/locksmith --version 0.1.1
```

The ones most installs change. Those marked 0.2.0 are not in the 0.1.1 chart:

| Value | Meaning |
|---|---|
| `urls.console`, `urls.auth`, `urls.gateway` | The addresses users and agents use. Use `https://` addresses on anything but `localhost`. |
| `ingress.*` | One host each for the console, sign-in and the gateway, and their TLS Secret. |
| `postgresql.bundled`, `postgresql.external.*` | `false` and a host to use your own Postgres (18 or later). `sslMode: require` turns on TLS (0.2.0). Its user needs the rights in [Database roles](database-roles.md#your-own-postgres). |
| `smtp.*` | Email for invites and two-factor authentication (2FA) codes. |
| `gateway.internalHosts`, `gateway.caConfigMap` | Internal services agents may use, and your own certificate authorities (see [Internal services](internal-services.md)). |
| `logs.*`, `otlp.*` | Log level, format and files, and an OpenTelemetry collector (0.2.0, see [Observability](observability.md)). |
| `networkPolicy.*` | A NetworkPolicy that limits what may connect to the pods (0.2.0). |
| `image.repository` | `ghcr.io/locksmith-hq/locksmith-ee` for the [Enterprise image](enterprise.md). |
| `updateCheck` | `false` turns off the update check (see [Upgrade](upgrade.md)). |
| `api.extraEnv`, `gateway.extraEnv` | Any other [setting](settings.md), as Kubernetes environment variables. |

Put your values in a file and pass `-f values.yaml` to every `helm install` and `helm upgrade`.

To copy an environment's secrets into a Kubernetes Secret, see [Kubernetes sync](../secrets/kubernetes-sync.md).

## Upgrade

[Back up](backup.md) the database and the data volume first, then:

```sh
helm upgrade locksmith oci://ghcr.io/locksmith-hq/charts/locksmith --version <new release> \
  --namespace locksmith -f values.yaml
```

The server migrates the database when the new pod starts. As with compose, never go back to an older release on an
upgraded database: restore your backup instead.

### Change a password

From 0.2.0, `helm upgrade` replaces the server and sign-in when a Secret they read has a new value: the database
password, or the ones named in `smtp`, `otlp` and `extraEnv`. After you change a Secret you made yourself, run
`helm upgrade` again with the same values, or the pods keep the old value. With the 0.1.1 chart, also restart them:
`kubectl rollout restart deploy/locksmith deploy/locksmith-keycloak --namespace locksmith`.

The database keeps the password it was installed with, so change it there first. For the bundled Postgres:

```sh
kubectl exec -it locksmith-postgres-0 --namespace locksmith -- psql -U locksmith -c '\password'
```

Then run `helm upgrade` with the new password.

## Check the chart

The chart is signed like the images, by the release workflow, and its digest is in the release's `images.txt`:

```sh
cosign verify ghcr.io/locksmith-hq/charts/locksmith@<digest from images.txt> \
  --certificate-identity-regexp '^https://github.com/locksmith-hq/locksmith/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The packaged chart (`locksmith-<version>.tgz`) is also a file of the release, listed in its signed `manifest.json`.
