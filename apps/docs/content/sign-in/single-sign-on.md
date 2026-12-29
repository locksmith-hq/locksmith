---
description: Let your company's users sign in to a self-hosted install through your own identity provider.
nav: Single sign-on (SSO)
plans: [enterprise]
runs: [self-hosted]
---

# Single sign-on

With the Enterprise image and a licence, users can sign in through your company's identity provider (any OpenID
Connect provider). The install's own sign-in service brokers it: your provider signs the user in, and Locksmith gets
the same kind of token as for a password sign-in.

You need:

- the [Enterprise image and a licence](../self-hosting/enterprise.md);
- the install on https addresses behind a [TLS proxy](../self-hosting/reverse-proxy.md), with `LOCKSMITH_URL` and `LOCKSMITH_AUTH_URL`
  set to them;
- an OpenID Connect provider reachable over **https** from the `keycloak` container. A plain `http` issuer is refused;
- a DNS domain you control, for the users who sign in through it.

## 1. Turn it on

Single sign-on uses one secret that both the sign-in service and the server hold. Make one of at least 32 characters
and put it in `.env`:

```sh
echo "LOCKSMITH_SSO_ADMIN_CLIENT_SECRET=$(openssl rand -hex 32)" >> .env
docker compose up -d
```

`compose.yaml` passes it to both containers. The sign-in service then creates the `locksmith-sso` client with that
secret, and the server uses that client to add each identity provider you set up. Without the secret, or with a shorter
one, single sign-on stays off and the sign-in service logs why.

Treat this secret like an administrator password of the sign-in service: whoever holds it can add an identity
provider.

The compose file sets the rest for you:

| Setting | Container | Value in `compose.yaml` |
|---|---|---|
| `LOCKSMITH_SSO_ADMIN_CLIENT_SECRET` *secret* | `keycloak` and `locksmith` | From `.env`. At least 32 characters, the same in both. |
| `LOCKSMITH_SSO_ADMIN_URL` | `locksmith` | `http://keycloak:8080` once the secret is set; empty otherwise, which keeps single sign-on off. |
| `LOCKSMITH_SSO_ADMIN_REALM` | `locksmith` | `locksmith` |
| `LOCKSMITH_SSO_ADMIN_CLIENT_ID` | `locksmith` | `locksmith-sso` |
| `LOCKSMITH_SSO_PUBLIC_URL` | `locksmith` | `LOCKSMITH_AUTH_URL`: the sign-in service as browsers reach it. The redirect address you give your provider starts with it. |

Outside compose, either container can read the secret from a file with `LOCKSMITH_SSO_ADMIN_CLIENT_SECRET_FILE`
instead. With compose, use the `.env` setting: the compose file turns the server's side on only when it is set.

On Kubernetes, set the same variables on the sign-in service and the server.

## 2. Trust your provider's certificate

The sign-in service reads your provider's discovery document and keys over https. If a public authority issued the
provider's certificate, there is nothing to do.

If your own certificate authority issued it, give the sign-in service that authority:

1. Put the authority's certificate (PEM) in a `ca` folder next to `compose.yaml`.
2. In `compose.yaml`, under `keycloak`, uncomment `KC_TRUSTSTORE_PATHS` and the second `volumes` line.
3. Run `docker compose up -d`.

The sign-in service then trusts the public roots and every certificate in that folder. Without it, adding the provider
fails with "The sign-in service could not read the identity provider's discovery document".

## 3. Verify your domain

Sign in as an owner or admin and open **Administration > Settings > Authentication**, under **Single sign-on (SSO)** (or press ⌘K or Ctrl+K and
type "sso"). Choose **Set up**.

1. Under **Domains**, choose **Add a domain** and enter your company's email domain (for example `example.com`).
   Free email domains are refused.
2. Add the TXT record it shows (record name and value) at your DNS provider.
3. Wait until the domain shows as verified. The server must be able to resolve the record.

## 4. Add your identity provider

1. At your provider, register a web application (a confidential OpenID Connect client). Leave its redirect address for
   now.
2. In Locksmith, choose **Add identity provider** and enter the provider's **Issuer URL** (for example
   `https://login.example.com/realms/example`), the **Client ID** and the **Client secret**. The issuer URL must start
   with `https://` and have no query or fragment.
3. Copy the **redirect URI** Locksmith shows and add it to the client at your provider. It looks like
   `https://auth.example.com/realms/locksmith/broker/<alias>/endpoint`.
4. Choose whether **Add people as members** is on. On, someone who signs in through the provider for the first time
   joins as a Member. Off, only users who were invited, or created by [SCIM provisioning](#scim-provisioning), get in.

The client secret is sent once to the sign-in service. Locksmith keeps only the date it was set.

## 5. Try it, then require it

Sign in through your provider yourself before you change any rule. Then, under **Rules**, you can turn on **Require
single sign-on** so that your domain's users must use it. Owners can still sign in with a password and a code by email,
so a broken provider never locks the install out. If the install cannot send email, set up an authenticator app first
under your account's **Two-factor authentication (2FA)**: the owner's code then comes from the app.

## Move to another identity provider

An account is never linked to a new provider by its email address alone, so nobody who runs a provider can take over an
account that way. Users who joined through the old provider are therefore asked for a password the first time they sign
in through the new one, and most of them never had one:

1. Add the new identity provider, and sign in through it yourself.
2. Ask your users to choose **Forgot your password?** on that page and set one. If the install cannot send email, open
   each user under **Administration > Users** and make a password reset link for them.
3. They sign in through the new provider and enter that password once. From then on they need only the provider.
4. Remove the old identity provider.

Their projects, access and agents stay as they were.

## SCIM provisioning

With **SCIM provisioning**, under **Administration > Settings > Authentication**, your directory creates and removes
users and groups. Give your directory the SCIM address and the token that this page shows. The token is shown once.

- **Address:** on your own server it starts with your `LOCKSMITH_URL`, for example
  `https://locksmith.example.com/scim/v2`. In Locksmith's cloud it is a separate address, not the console's.
- **Email:** each user needs a work email at one of your verified domains. The `userName` can be any unique name. A user
  whose `userName` is their email needs no separate `emails` value.
- **Manager, title and department:** Locksmith reads these when your directory sends them. The manager can be the
  manager's SCIM id, `userName` or email, and can arrive after the user who reports to them. None of the three gives
  access.

## When it does not work

| Message | What to do |
|---|---|
| "Locksmith could not sign in to the sign-in service" | `LOCKSMITH_SSO_ADMIN_CLIENT_SECRET` is missing in one of the two containers, differs, or is shorter than 32 characters. Fix `.env`, run `docker compose up -d`, and check `docker compose logs keycloak \| grep "single sign-on"`. |
| "The sign-in service could not read the identity provider's discovery document" | The issuer URL is wrong, the `keycloak` container cannot reach it, or it does not trust the provider's certificate (see [step 2](#2-trust-your-providers-certificate)). |
| "The issuer URL must start with https://." | Use the provider's https address. |
| "Enter the client secret again" | The sign-in service lost the provider's secret, for example after the settings above changed. Open the identity provider, enter **New client secret** and save. |
| The provider stays failed after you fixed the settings | Enter the client secret again, as above: the connection is retried when it is saved. |
