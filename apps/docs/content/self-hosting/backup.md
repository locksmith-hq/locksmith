---
description: What to back up, how often, and how to bring an install back from a backup.
nav: Backup and restore
---

# Backup and restore

An install keeps its state in two Docker volumes. Back up both, at the same time, and keep them together:

| Volume | Mounted at | Holds |
|---|---|---|
| `locksmith_db` | `/var/lib/postgresql` in `postgres` | The database: Locksmith's data (secrets only as ciphertext) and sign-in's accounts |
| `locksmith_data` | `/data` in `locksmith` and `gateway` | The keys made on first start (`/data/keys`) |

The volume names start with the compose project's name, `locksmith`; `docker volume ls` shows them.

- Without the `data` volume no secret in the database can be opened, and the keys cannot be made again.
- Whoever has both the database and the `data` volume can open every secret. Store backups encrypted, and somewhere
  other than the machine Locksmith runs on.
- Keep `.env` with the backup: the restored database expects the same `POSTGRES_PASSWORD`.
- The `valkey` volume needs no backup. It holds only sealed short-lived state: restored without it, people sign in
  again and agents get new short-lived credentials.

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

The keys never change after the first start, but back the `data` volume up with every database dump anyway, so a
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
