---
description: Run the Enterprise image, add a licence, read its seats and dates, and send usage.
nav: Enterprise licence
plans: [enterprise]
runs: [self-hosted]
---

# Enterprise licence

The Enterprise features of a self-hosted install come in a second image, `ghcr.io/locksmith-hq/locksmith-ee`. It has
the same commands, settings and data as `ghcr.io/locksmith-hq/locksmith`, so you can move between the two with the
same volumes and `.env`. Without a licence it runs exactly like the free image.

A licence never stops unlocking, reading or exporting a secret. When one ends, only the Enterprise features go.

To let your company's users sign in through your identity provider, see [Single sign-on](../sign-in/single-sign-on.md). To send
the audit log to your SIEM, see [Audit streaming](audit-streaming.md).

## Use the Enterprise image

In `compose.yaml`, change the image of the `x-locksmith` block, then pull and start again:

```yaml
x-locksmith: &locksmith
  image: ghcr.io/locksmith-hq/locksmith-ee:${LOCKSMITH_VERSION}
```

```bash
docker compose pull && docker compose up -d
```

Use the same `LOCKSMITH_VERSION` as before. The Enterprise image of a release is published with the free one.

## Add the licence

You receive the licence as a file. Add it in either of two ways:

- **In the console.** Sign in as the workspace owner and open **Administration > Licence**. Paste the file or
  choose it, then **Add licence**. It is checked, kept in the `data` volume, and takes effect at once.
- **As a mounted file.** Put the file next to `compose.yaml` and add a `compose.override.yaml`:

  ```yaml
  services:
    locksmith:
      volumes: ["./locksmith.lic:/run/locksmith.lic:ro"]
      environment:
        LOCKSMITH_LICENSE_FILE: /run/locksmith.lic
  ```

  Then `docker compose up -d`. The licence page shows a mounted licence but cannot replace it.

A licence that ends before the one in use is not added unless you confirm it, so an old file cannot take the place of
a renewal by mistake.

## Seats

A licence covers a number of seats. Users and open invites both count. The install lets 10% more in (rounded up)
before it refuses new invites, so a short overlap while people join and leave never locks anyone out. Users already in
the workspace always keep working.

The licence page shows the seats in use, the seats bought and the room the margin gives.

## Dates

| State | What happens |
|---|---|
| Active | Every Enterprise feature works |
| Expires soon | From 30 days before the end, owners and admins see a notice above every page |
| Grace | For 14 days after the end, the features still work and the notice turns red |
| Lapsed | The install runs as Free. Nothing is deleted, and a new licence brings everything back |

## Usage

The install counts its seats once a day.

- **Online licence:** the install sends the counts to Locksmith. Set `LOCKSMITH_LICENSE_USAGE=off` to stop it if your
  contract allows that.
- **Offline licence:** open the licence page and choose **Export usage**, then send the file to Locksmith when asked.

A report holds the licence id, an id for the install, the seat counts and the version: no names, emails or secrets.
