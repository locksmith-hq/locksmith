---
description: Let your company's users sign in through your own identity provider with OpenID Connect or SAML, and provision them with SCIM.
nav: Single sign-on (SSO)
plans: [team, business, enterprise]
---

# Single sign-on

Users can sign in through your company's identity provider, such as Okta, Microsoft Entra ID or Google Workspace. Your
provider signs the user in, and Locksmith's own sign-in service passes that on.

| | Locksmith Cloud, once it opens | Self-hosted |
|---|---|---|
| Single sign-on with OpenID Connect (OIDC) | Team, Business and Enterprise | Enterprise licence |
| Single sign-on with SAML 2.0 | Team, Business and Enterprise | Enterprise licence, from 0.2.0 |
| [SCIM provisioning](#scim-provisioning) | Business and Enterprise | Enterprise licence |

> [!CLOUD]
> Locksmith Cloud is [not open yet](../get-started/locksmith-cloud.md). There, the sign-in service is already set up, so
> you start at [step 3](#3-verify-your-domain).

A self-hosted install needs:

- the [Enterprise image and a licence](../self-hosting/enterprise.md);
- https addresses behind a [TLS proxy](../self-hosting/reverse-proxy.md), with `LOCKSMITH_URL` and
  `LOCKSMITH_AUTH_URL` set to them;
- a provider that the `keycloak` container can reach over **https**. A plain `http` address is refused.

## 1. Turn it on

This step is for a self-hosted install.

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

This step is for a self-hosted install whose provider's certificate comes from your own certificate authority. The
sign-in service reads your provider's discovery document, keys or SAML metadata over https. If a public authority issued
the provider's certificate, there is nothing to do.

If your own certificate authority issued it, give the sign-in service that authority:

1. Put the authority's certificate (PEM) in a `ca` folder next to `compose.yaml`.
2. In `compose.yaml`, under `keycloak`, uncomment `KC_TRUSTSTORE_PATHS` and the second `volumes` line.
3. Run `docker compose up -d`.

The sign-in service then trusts the public roots and every certificate in that folder. Without it, adding the provider
fails with "The sign-in service could not read the identity provider's discovery document", or the same about its SAML
metadata.

## 3. Verify your domain

In Locksmith Cloud, single sign-on works only for email domains you prove you own, so do this first. A self-hosted
install needs a verified domain only for [SCIM provisioning](#scim-provisioning).

Sign in as an owner or admin, open **Administration > Settings > Authentication** and choose **Single sign-on (SSO)**.
You can also press ⌘K or Ctrl+K and type "sso".

1. Under **Verified domains**, choose **Add domain** and enter your company's email domain, for example `example.com`.
   Free email domains are refused.
2. Add the TXT record it shows at your DNS provider. Its name is `_locksmith-verify.example.com`. Keep the record: a
   later check that does not find it ends the verification.
3. Choose **Check now** until the domain shows **Verified**. A DNS change can take a while to show. A self-hosted server
   must be able to resolve the record.

## 4. Add your identity provider

Single sign-on has a page of its own: **Administration > Settings > Authentication > Single sign-on (SSO)**. A provider
you add is not in use yet. Nobody signs in through it until you tested it and chose to use it.

1. At your provider, register an application: a confidential OpenID Connect client, or a SAML app. The
   [table below](#where-to-register-the-application) says where. Leave its redirect or reply address for now, or enter a
   placeholder if the provider insists.
2. In Locksmith, choose **Add identity provider** and pick the **Protocol**:
   - **OIDC**: enter the provider's **Issuer URL** (for example `https://login.example.com/realms/example`), the
     **Client ID** and the **Client secret**. The issuer URL must start with `https://` and have no query or fragment.
   - **SAML**: under **Metadata**, give the **URL** of the app's metadata, or choose **Paste XML** (at most 128 KiB).
     The metadata must hold the provider's signing certificate. Prefer the URL: Locksmith can then read a renewed
     certificate from it.
3. Choose whether **Add users at first sign-in** is on. It is off until you turn it on. On, a user who signs in through
   the provider for the first time joins as a Member. Off, only users who were invited, or created by
   [SCIM provisioning](#scim-provisioning), get in.
4. For SAML, **Email attribute** names the attribute that carries the user's email. Leave it blank to use the usual one:
   the standard email claim, and on a self-hosted install a NameID in email format.
5. Choose **Add**, then copy what the page shows into the application at your provider: the **Redirect URI** for OIDC,
   or the **Reply URL (ACS URL)** and the **Entity ID (audience)** for SAML. On a self-hosted install the address looks
   like `https://auth.example.com/realms/locksmith/broker/<alias>/endpoint`.
6. Give yourself access to the application at your provider, and choose **Test sign-in**. It opens in a new window, and
   the page shows the email that came back or what went wrong. You can also copy the test link and open it in a private
   window. A test signs nobody in to Locksmith.
7. Choose **Use** and the provider's name. From now on users can sign in through it.

The client secret is sent to the sign-in service. Locksmith keeps only the date it was set.

On the sign-in page, users choose **Continue with SSO** and enter their work email.

### Where to register the application

Providers rename their menus now and then, so a name may differ a little from what you see.

| Provider | OpenID Connect | SAML |
|---|---|---|
| Okta | **Applications > Create App Integration**, then **OIDC - OpenID Connect** and **Web Application**. The Redirect URI goes in **Sign-in redirect URIs**. The client ID and secret are on the **General** tab. The issuer is your Okta address, such as `https://example.okta.com`. | **Create App Integration**, then **SAML 2.0**. The Reply URL goes in **Single sign-on URL**, the Entity ID in **Audience URI (SP Entity ID)**. Add an attribute statement for the email, see below. The metadata is on the **Sign On** tab. |
| Microsoft Entra ID | **App registrations > New registration**. Add the Redirect URI for the **Web** platform, and make a client secret. The issuer is `https://login.microsoftonline.com/<tenant ID>/v2.0`. | **Enterprise apps**, your app, then **Single sign-on > SAML**. The Reply URL goes in **Reply URL (Assertion Consumer Service URL)**, the Entity ID in **Identifier (Entity ID)**. The federation metadata URL is under the SAML certificates. |
| Google Workspace | Use SAML. | **Apps > Web and mobile apps > Add App > Add custom SAML app**. Download the **IDP metadata** and paste it. The Reply URL goes in **ACS URL**, the Entity ID in **Entity ID**. Map **Primary email**, see below, and turn the app on under **User access**. |

Okta and Google Workspace send the email only under the name you give it. Name that attribute
`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, or choose a name of your own and enter the same one
as **Email attribute** in Locksmith.

## 5. Try it, then require it

Sign in through your provider yourself before you change any rule. Then open the **Access** tab:

- **Require single sign-on** refuses every other way to sign in to the workspace. Only an owner turns it on or off, and
  only after someone has signed in through the provider. Before it turns on, you see which users have to change how they
  sign in. Owners can still sign in with their password and a code, by email or from their authenticator app, so a broken
  provider never locks the workspace out. If a self-hosted install cannot send email, set up an
  [authenticator app](two-factor-authentication.md#use-an-authenticator-app) first.
- **Also ask for a code by email** matters when the workspace
  [requires 2FA](two-factor-authentication.md#require-it-for-a-workspace). Off, your provider handles the second step and
  Locksmith asks for no code of its own after single sign-on.

If the plan or licence ends, single sign-on goes on working and stays required if it was. You cannot add or change a
provider until the plan is back.

## See who signs in, and fix what was refused

- **Overview** shows whether single sign-on works, and lists **issues**: each user who was refused and why. Open one to see
  what happened and how to fix it. It closes by itself when that user signs in.
- **Logs** lists the sign-ins of the last 30 days, done and refused.
- **Settings** holds the provider, the verified domains and the removal.

Owners and admins get a [notification](../users-and-access/notifications.md) when an issue stays open for an hour, at most
once a day.

### Change a provider's settings

Under **Settings**, choose **Replace** next to the client secret or the metadata. In Locksmith Cloud you can test the new
settings first, as you did for a new provider, while everyone goes on signing in with the current ones. On a self-hosted
install they are used at once.

### Renew a SAML certificate

Your provider signs every sign-in with a certificate that expires. The page shows when, and owners and admins get a
notification once it is 30 days away. Renew it at the provider first. Then choose **Read again** next to the metadata, or
**Replace** if you pasted it.

## Move to another identity provider

On a self-hosted install, an account is never linked to a new provider by its email address alone, so nobody who runs a
provider can take over an account that way. Users who joined through the old provider are therefore asked for a password
the first time they sign in through the new one, and most of them never had one:

1. Add the new identity provider, test it, and choose **Use** and its name. Then sign in through it yourself. While both are in use, **Continue with SSO** opens the
   older one. The new one has a button on the sign-in service's own page, which **Continue with email** opens.
2. Ask your users to choose **Forgot your password?** on that page and set one. If the install cannot send email, open
   each user under **Administration > User Management** and choose **Make a reset link**.
3. They sign in through the new provider and enter that password once. From then on they need only the provider.
4. Remove the old identity provider.

Their projects, access and agents stay as they were.

## SCIM provisioning

With SCIM provisioning your directory creates and removes users and groups. It needs the Business or Enterprise plan or, self-hosted,
an Enterprise licence. [Verify your domain](#3-verify-your-domain) and add your identity provider first: a user that the
directory adds joins at their first single sign-on, and holds a seat until then.

1. Open **Administration > Settings > Authentication** and choose **SCIM provisioning**, then **Set up**.
2. Pick your provider. The steps and the names on the screen then match what you see there.
3. Choose **Create token**, and copy the address and the token to your provider. The token is shown once. On a self-hosted
   install the address is your `LOCKSMITH_URL` with `/scim/v2`, for example `https://locksmith.example.com/scim/v2`.
4. Follow the steps beside them. The screen says when the first call, and then the first users, arrive.

You can close the screen and come back: the page shows that setup is waiting. If you lost the token, make a new one
there.

| Provider | Where | Address | Token |
|---|---|---|---|
| Okta | The app **SCIM 2.0 Test App (OAuth Bearer Token)**, under **Provisioning** | **SCIM 2.0 Base Url** | **OAuth Bearer Token** |
| Microsoft Entra ID | A non-gallery enterprise application, under **Provisioning** | **Tenant URL** | **Secret Token** |
| OneLogin | The app **SCIM Provisioner with SAML (SCIM v2 Enterprise)**, under **Configuration** | **SCIM Base URL** | **SCIM Bearer Token** |
| JumpCloud | Your app under **SSO Applications**, then **Identity Management** | **Base URL** | **Token Key** |

Microsoft Entra ID sends changes about every 40 minutes. To send one user now, use its **Provision on demand**.

A workspace has one SCIM setup. Your users can sign in with one company and be provisioned by another, as long as both
send the same work email for each user.

What the directory sends:

- **Email:** each user needs a work email at one of your verified domains. The `userName` can be any unique name. A user
  whose `userName` is their email needs no separate `emails` value.
- **Groups:** a directory group becomes a group in Locksmith, and you give it access to projects like any other. The
  directory decides its name and who is in it. Under **Workspace admins** on the **Access** tab, an owner can pick one group whose
  users are admins. The directory never makes an owner.
- **Manager, title and department:** Locksmith reads these when your directory sends them. The manager can be the
  manager's SCIM id, `userName` or email, and can arrive after the user who reports to them. None of the three gives
  access.

When the directory deactivates or removes a user, their membership ends and their agents stop. The last owner is never
removed. While a token is active, you cannot invite an address that the directory manages. In Locksmith Cloud that is
every address at your verified domains; on a self-hosted install it is every user the directory has added.

### Run it

- **Overview** lists **issues**: each user or group your provider sent that was refused, why, and how to fix it. Some you
  fix there, such as linking a group that already exists in Locksmith. An issue closes by itself when the provider's next
  try works. After you dismiss one, it stays hidden for 7 days.
- **Logs** lists what your provider sent in the last 30 days. It never holds a token or the values of a user's fields.
- **Access** shows what each directory group opens, and who is an admin.
- **Settings** holds the address and the tokens. **Replace** makes a new token while the older one keeps working for 24
  hours. **Revoke** ends one at once and leaves the users as they are.

Owners and admins get a [notification](../users-and-access/notifications.md) when an issue stays open for an hour while
your provider keeps calling, at most once a day.

To start over, or to stop, an owner chooses **Remove setup** under **Settings**. The screen first shows what stays and what
goes. Users the directory turned off stay blocked until an admin invites them, or a new directory turns them on.

## When it does not work

| Message | What to do |
|---|---|
| "Single sign-on isn't set up for this address" | No provider is in use, or the one you added still waits for **Use**. In Locksmith Cloud, also check that the email's domain is verified. |
| "Locksmith could not sign in to the sign-in service" | `LOCKSMITH_SSO_ADMIN_CLIENT_SECRET` is missing in one of the two containers, differs, or is shorter than 32 characters. Fix `.env`, run `docker compose up -d`, and check `docker compose logs keycloak \| grep "single sign-on"`. |
| "The sign-in service could not read the identity provider's discovery document" | The issuer URL is wrong, the `keycloak` container cannot reach it, or it does not trust the provider's certificate (see [step 2](#2-trust-your-providers-certificate)). |
| "The sign-in service could not read the identity provider's SAML metadata" | As above for the metadata URL, or the metadata has no sign-in address or signing certificate. |
| "The issuer URL must start with https://." | Use the provider's https address. |
| "Enter the client secret again" | The sign-in service lost the provider's secret, for example after the settings above changed. Under **Settings** on the single sign-on page, choose **Replace** next to the client secret and enter it again. |
| The provider stays **Failed** after you fixed the settings | Choose **Try again** on it. |
