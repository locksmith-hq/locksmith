---
description: What to back up, how often, and how to bring an install back from a backup.
nav: Backup and restore
runs: [self-hosted]
---

# Backup and restore

An install keeps its state in two Docker volumes. Back up both, at the same time, and keep them together:

| Volume | Mounted at | Holds |
|---|---|---|
| `locksmith_db` | `/var/lib/postgresql` in `postgres` | The database: Locksmith's data (secrets only as ciphertext) and sign-in's accounts |
| `locksmith_data` | `/data` in `locksmith` and `gateway` | The keys made on first start (`/data/keys`), an [Enterprise licence](enterprise.md) added in the console, and the GitHub App made under **Administration > Settings > GitHub App** (from 0.2.0) |

The volume names start with the compose project's name, `locksmith`; `docker volume ls` shows them.

- Without the `data` volume no secret in the database can be opened, and the keys cannot be made again.
- Whoever has both the database and the `data` volume can open every secret. Store backups encrypted, and somewhere
  other than the machine Locksmith runs on.
- Keep `.env` with the backup: the restored database expects the same `POSTGRES_PASSWORD`.
- The `valkey` volume (from 0.2.0) needs no backup. It holds only sealed short-lived state: restored without it, agents
  get new short-lived credentials and, where cookie sign-in is on (`LOCKSMITH_OIDC_CLIENT_ID`), users sign in again.

## Keys backup

The keys can also be saved on their own, as one file, so they can be kept apart from the database backups (for
example in a password manager or a safe):

```sh
docker compose exec locksmith locksmith keys export /data/keys-backup.json
docker compose cp locksmith:/data/keys-backup.json .
```

The file is written with owner-only permissions and is never printed. Copy it off the machine, then delete it from
the `data` volume, so it does not end up in the volume backups below. The Locksmith image has no shell, so use a small
helper image:

```sh
docker run --rm -v locksmith_data:/data alpine rm /data/keys-backup.json
```

Until the keys are exported once, Locksmith prints a reminder each time it starts.

To restore the keys into a new, empty `data` volume, copy the file in and import it before the first start:

```sh
docker compose create
docker compose cp keys-backup.json locksmith:/data/keys-backup.json
docker compose run --rm locksmith keys import /data/keys-backup.json
```

`keys import` refuses to replace keys that are already there.

A keys backup holds the keys only, not the licence or the GitHub App of the `data` volume.

## Back up

Run these in the folder that holds `compose.yaml`, while Locksmith runs.

1. Dump the database (Locksmith's and sign-in's, with their roles):

   ```sh
   (umask 077; docker compose exec -T postgres pg_dumpall --clean --if-exists -U locksmith > locksmith-db.sql)
   ```

   `umask 077` makes the file readable by you alone: it holds the whole database, password hashes included.

2. Copy the `data` volume. The Locksmith image has no shell, so use a small helper image:

   ```sh
   docker run --rm -v locksmith_data:/data:ro -v "$PWD":/backup alpine \
     sh -c 'umask 077 && tar czf /backup/locksmith-data.tgz -C /data .'
   ```

   It holds the install's keys: keep it, like the dump, readable by you alone.

3. Copy `locksmith-db.sql`, `locksmith-data.tgz`, `.env` and `compose.yaml` to your backup store.

The keys rarely change after the first start (an upgrade can add some, and three can be
[replaced](settings.md#keys-made-on-first-start)). Back the `data` volume up with every database dump anyway, so a
restore never pairs a database with the wrong keys.

## Restore

Restore into an install of the same release as the backup (the `compose.yaml` you saved). Then upgrade if you want a
newer one: see [Upgrade](upgrade.md).

1. In an empty folder, put the saved `compose.yaml` and `.env`, and the two backup files.

2. Create the volumes and restore the keys:

   ```sh
   docker compose create
   docker run --rm -v locksmith_data:/data -v "$PWD":/backup alpine \
     tar xzpf /backup/locksmith-data.tgz -C /data
   ```

3. Start only the database and load the dump:

   ```sh
   docker compose up -d --wait postgres
   docker compose exec -T postgres psql -q -U locksmith -d postgres < locksmith-db.sql
   ```

   Errors that the role `locksmith` cannot be dropped or already exists are expected: it is the role the restore runs
   as.

4. Start the rest:

   ```sh
   docker compose up -d
   ```

Users sign in as before. No setup link is printed, because the install already has its owner.

To move an install to another machine, back it up on the old one and restore on the new one. If its addresses change,
see [Reverse proxy and TLS](reverse-proxy.md) first.

## Kubernetes

An install made with the [Helm chart](kubernetes.md) keeps the same two things: the database (the bundled Postgres's
volume, or your own database) and the server's data volume. The commands below are for a release named `locksmith`,
run in its namespace: the server is `deploy/locksmith`, its data volume the claim `locksmith-data`, and the bundled
database `statefulset/locksmith-postgres`. With another release name, `kubectl get deploy,pvc` shows yours.

### Keys

Export the keys, as on Docker, and again after an upgrade or after you replace one. Keep the copy apart from the
database dumps:

```sh
kubectl exec deploy/locksmith -c api -- locksmith keys export /data/keys-backup.json
```

The server's image has no shell and no `tar`, so `kubectl cp` cannot read the file from it. Copy it out with a helper
pod on the server's node, which mounts the same volume (it is `ReadWriteOnce`: one node at a time):

```sh
node=$(kubectl get pod -l app.kubernetes.io/component=server -o jsonpath='{.items[0].spec.nodeName}')
kubectl run keys-copy --image=alpine --restart=Never --overrides='{"spec":{"nodeName":"'"$node"'",
  "securityContext":{"runAsUser":65532,"runAsGroup":65532},
  "volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"locksmith-data"}}],
  "containers":[{"name":"keys-copy","image":"alpine","command":["sleep","600"],
  "volumeMounts":[{"name":"data","mountPath":"/data"}]}]}}'
kubectl wait --for=condition=Ready pod/keys-copy
(umask 077; kubectl exec keys-copy -- cat /data/keys-backup.json > keys-backup.json)
kubectl exec keys-copy -- rm /data/keys-backup.json
kubectl delete pod keys-copy
```

Store `keys-backup.json` somewhere other than the cluster, and other than where the database dumps go.

### Database

Back up the database with the tools made for it:

- **Your own database**: use its own backups, such as a managed Postgres's point-in-time recovery
  ([Amazon RDS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_PIT.html)) or a Postgres operator's
  ([CloudNativePG](https://cloudnative-pg.io/documentation/current/backup/)). Include both databases, Locksmith's and
  sign-in's.
- **The bundled database**: dump the two databases by name, with their roles (without role passwords):

  ```sh
  (umask 077; kubectl exec statefulset/locksmith-postgres -- sh -c '
    pg_dumpall -U locksmith --globals-only --clean --if-exists --no-role-passwords
    for db in locksmith keycloak; do printf "%s\n" "\\connect $db"; pg_dump -U locksmith --clean --if-exists -d "$db"; done' \
    | gzip > locksmith-db-$(date -u +%Y%m%dT%H%M%SZ).sql.gz)
  ```

  Run it on a schedule of your own, and copy the file off the cluster. It holds secrets only as ciphertext, and
  sign-in's password hashes: keep it private and encrypted at rest.

### Data volume

The exported keys above are enough to open every secret. For a copy of the whole volume, use
[volume snapshots](https://kubernetes.io/docs/concepts/storage/volume-snapshots/) if your storage supports them, or
[Velero](https://velero.io/docs/) for the volume and the release's objects. A snapshot of the bundled database's
volume (`db-locksmith-postgres-0`) is crash-consistent only: keep the dumps as well. Whoever reads backups that hold
both the keys and the database can open every secret, so keep them apart.

### Restore

Restore into an install of the same release as the backup, then upgrade if you want a newer one. The keys go into a
data volume before the server first starts (it would make new ones otherwise), then the dump goes into the database.
With a volume snapshot or Velero, restore the claim from it instead of step 1, and the database with its own tools
instead of step 3.

1. Make a data volume and put the keys in it, through a helper pod:

   ```sh
   kubectl apply -f - <<'YAML'
   apiVersion: v1
   kind: PersistentVolumeClaim
   metadata: {name: locksmith-data-restored}
   spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
   YAML
   kubectl run keys-restore --image=alpine --restart=Never --overrides='{"spec":{
     "securityContext":{"runAsUser":65532,"runAsGroup":65532,"fsGroup":65532},
     "volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"locksmith-data-restored"}}],
     "containers":[{"name":"keys-restore","image":"alpine","command":["sleep","600"],
     "volumeMounts":[{"name":"data","mountPath":"/data"}]}]}}'
   kubectl wait --for=condition=Ready pod/keys-restore
   ```

   From a `.tgz` of the data volume's files, unpack it:

   ```sh
   kubectl exec -i keys-restore -- tar xzpf - -C /data < locksmith-data-<time>.tgz
   kubectl delete pod keys-restore
   ```

   From a keys export, copy it in, then import it with the server's own command (`--image` is the release you
   restore into):

   ```sh
   kubectl exec -i keys-restore -- sh -c 'umask 077; cat > /data/keys-backup.json' < keys-backup.json
   kubectl delete pod keys-restore
   kubectl run keys-import --image=ghcr.io/locksmith-hq/locksmith:<release> --restart=Never --overrides='{"spec":{
     "securityContext":{"runAsUser":65532,"runAsGroup":65532,"fsGroup":65532},
     "volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"locksmith-data-restored"}}],
     "containers":[{"name":"keys-import","image":"ghcr.io/locksmith-hq/locksmith:<release>",
     "args":["keys","import","/data/keys-backup.json"],"volumeMounts":[{"name":"data","mountPath":"/data"}]}]}}'
   kubectl wait --for=jsonpath='{.status.phase}'=Succeeded pod/keys-import
   kubectl delete pod keys-import
   ```

   Then remove `keys-backup.json` from the volume with the helper pod again, so it does not end up in later backups,
   and delete the helper pod.

2. Install the release with the same values, the same database password, and the volume you made:

   ```sh
   helm install locksmith oci://ghcr.io/locksmith-hq/charts/locksmith --version <release> -f values.yaml \
     --set persistence.existingClaim=locksmith-data-restored
   ```

3. Once its pods are ready, stop the server and sign-in so nothing uses the database while you load the dump:

   ```sh
   kubectl scale deploy/locksmith deploy/locksmith-keycloak --replicas=0
   gunzip -c locksmith-db-<time>.sql.gz | kubectl exec -i statefulset/locksmith-postgres -- psql -q -U locksmith -d postgres
   ```

   The dump drops and recreates the objects in both databases, which the install made. With the bundled database,
   errors that the role `locksmith` cannot be dropped or already exists are expected, as on Docker. With your own
   database, create both databases first if they are new, then run the same `psql` against it from a machine that can
   reach it (`-h <host> -U <user> -d <locksmith database>`); it touches no other database or role.

4. Start them again:

   ```sh
   kubectl scale deploy/locksmith deploy/locksmith-keycloak --replicas=1
   ```

Users sign in as before.
