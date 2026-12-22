---
description: How projects and environments organise secrets, and how a new project gets its environments.
nav: Projects and environments
---

# Projects and environments

A project holds the secrets of one app or service. Inside it, each environment (for example development, staging and
production) has its own value for every secret, so the same name, `DATABASE_URL`, can point at a different database
in each.

## Create a project

In the console, choose **New project**, give it a name and, if you like, a picture. It starts with the workspace's
default environments. Rename it later from the project's settings; the rename is recorded in the audit log.

## Default environments

The workspace keeps a list of default environments, which starts as development, staging and production. A new
project copies the list when it is created. Changing the list later does not change projects that already exist.

## Production

One environment can be marked as production. The console shows it in a warning colour and asks you to confirm
changes there, and some actions, such as sharing a production secret by link, need a typed confirmation.

### Production access

The **Protect production** policy is on in every new workspace. With it, members and their agents do not use or change
secrets in a production environment. Workspace owners and admins and the project's admins can, and they give
**production access** to other members on the project's **Access > Production access** tab, optionally with an expiry
and a reason. A member's production access applies to every agent they connected. Giving and removing it are recorded
in the audit log.

A workspace owner can turn the policy off; then everyone who can use a project's secrets can also use and change its
production secrets.

## Restricted secrets and environments

Workspace owners and admins and the project's admins can **restrict** a secret, or every secret of an environment.
A restricted secret is used only by those who manage the project and those it is granted to. The rest of the project
still sees its name, with a **Restricted** badge. Opening it to the project again is one action, and both are recorded
in the audit log.

## Who can see a project

A user's role in the project decides what they can do: **viewer** sees names and history but never values,
**developer** adds and changes secrets, **admin** also manages the project, its environments and who has access. Workspace owners and admins can manage every
project. Access to single secrets or whole environments can also be given to users, groups and agents.
