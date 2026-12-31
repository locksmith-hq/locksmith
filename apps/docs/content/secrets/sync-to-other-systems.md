---
description: Copy an environment's secrets to GitHub, AWS, Vercel and other systems, and keep them up to date.
nav: Sync to other systems
---

# Sync to other systems

A sync copies the secrets of one environment to a place in another system, and copies them again when one changes. It
signs in with a connection. Syncs are in every plan.

> [!NOTE]
> This page is about 0.2.0. In 0.1.1, syncs are on the project's **Syncs** tab under **Secrets**, sign in with a secret
> of the project and reach only the systems marked in the table.

## Systems

| System | What a sync writes | Sign in with |
|---|---|---|
| AWS Secrets Manager | Secrets under a name prefix | IAM role or access key |
| AWS Parameter Store | `SecureString` parameters under a path | IAM role or access key |
| Azure Key Vault | Secrets of a vault | Microsoft or an app registration |
| Bitbucket Pipelines (0.1.1) | Repository variables | Bitbucket or a repository access token |
| CircleCI (0.1.1) | Project environment variables | Personal API token |
| Cloudflare Workers (0.1.1) | A Worker's secrets | API token |
| Databricks (0.1.1) | A secret scope | Personal access token |
| GitHub | Actions secrets of a repository, one of its environments or an organization | GitHub App or a fine-grained access token |
| GitLab (0.1.1) | CI/CD variables of a project | GitLab or an access token |
| Google Cloud Secret Manager | Secrets of a project | Service account impersonation or a service account key |
| HCP Terraform (0.1.1) | Workspace variables | Team or user token |
| Netlify | Site environment variables | Netlify or a personal access token |
| Render (0.1.1) | Service environment variables | API key |
| Supabase (0.1.1) | Edge Function secrets | Personal access token |
| Vercel (0.1.1) | Project environment variables | Access token |

For Kubernetes, an operator in the cluster pulls the secrets instead: see [Sync to Kubernetes](kubernetes-sync.md).

A token you type is encrypted in your browser, and only the gateway can open it. The GitHub App, an IAM role and
impersonation store no key at all.

> [!SELF-HOSTED]
> Signing in to GitLab, Bitbucket, Netlify or Microsoft in a window needs an OAuth app of your own. The GitHub App is
> made in **Administration > Settings > GitHub App**. An IAM role and impersonation need the gateway's own cloud identity.
> See the gateway's [Settings](../self-hosting/settings.md#gateway). Without them, use a token or a key.

## Connect a system

There are two kinds of connection:

- **For one project.** On the project's **Integrations** tab, choose **Connect a system**. Workspace owners and admins
  and the project's admins can.
- **For the whole workspace.** On the **Integrations** page, choose **Add connection**. Owners and admins can. Every
  project can use it, new ones included.

Pick the system, choose how to sign in and press **Connect**. Locksmith signs in once before it saves the connection,
and writes nothing. **Share** on the **Integrations** page lets other projects use a project's connection.

A connection shows **Connected**, **Sign-in failing** or **Not checked**. **Check now** signs in again.

## Add a sync

1. On the project's **Integrations** tab, choose **Add sync**.
2. Pick the environment and the connection. A **Name prefix** goes before every key's name.
3. Pick the destination, such as a repository or a project.
4. Under **Keys already there**, say what happens to a key of the same name that this sync did not write:
   - **Leave them as they are**: the key is skipped and named in the run. This is the default.
   - **Overwrite them with this environment's values**: the sync replaces the key and manages it from now on.
   - **Stop the sync and list them**: nothing is written.
5. Choose **Add sync**. It runs at once.

A secret that you delete in Locksmith is deleted there too, unless you turn on **Keep keys there when they are removed
here**. On Vercel and Netlify a sync deletes nothing. Decoy secrets are never sent.

With **Sync by itself when a secret changes** on, a sync runs about 10 seconds after a change. With it off, press **Run
now**.

## Import from the other system

AWS Secrets Manager, AWS Parameter Store, Azure Key Vault, Google Cloud Secret Manager, GitLab and Render give values
back. In a sync's menu, choose **Import from** the system to copy its keys into the environment. A key the environment
already has keeps its value, unless you turn on **Replace values**, which adds a new version.

One import takes up to 500 keys. It is refused while changes to the environment's secrets
[need approval](../users-and-access/change-approvals.md).

## When a sync fails

The sync's row says what went wrong. When the other system does not answer or asks to slow down, a sync that runs by
itself tries again for about 15 minutes. After that, or when a retry cannot help, such as a refused sign-in, workspace
owners and admins hear of it in their inbox and by email. It runs again after the next change or with **Run now**.

## Remove a sync or a connection

Choose **Remove** in its menu. What a sync wrote stays there, unless you also tell it to delete the keys it wrote.
Removing a connection stops its syncs and deletes nothing in the other system.

The audit log records each connection, each run and which secrets were sent, never a value.
