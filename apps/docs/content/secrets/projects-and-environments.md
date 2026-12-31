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

The workspace keeps a list of default environments, which starts as development, staging and production. In Locksmith
Cloud's Free plan, where a project has two environments, it starts as development and production. A new project copies
the list when it is created. Changing the list later does not change projects that already exist.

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

Every owner hears of it in their inbox and by email when a user or a group gets production access, and when a user's
workspace role changes. No notification rule turns that off.

## Compare environments

A project's **Secrets > Compare** tab lists its secrets by name with a column for each environment, so you see before a
deployment that production lacks a secret staging has. It shows the secrets with differences first; choose **Missing in
production**, or another environment, to see one column's gaps, or **All secrets**. **No value** marks a secret that was
created and never given one. Only names are compared: Locksmith can't read the values, so it can't tell whether two
environments share one.

A difference is not always a mistake, and nothing outside this tab warns about one:

- **Not needed** says an environment does without a secret on purpose, a debug key that production should not have, for
  example. It stops counting as a difference. Whoever may add a secret to the environment can say so, and take it back.
- **Leave out of the comparison**, in the menu beside an environment's name, is for one whose secrets are its own, such
  as a sandbox. Project admins do this. Leave out all but one, and the project's environments are simply separate.

Both hold for everyone in the project. Users who were only given single secrets don't see the tab, because they don't
see the rest of the project.

## Restricted secrets and environments

Workspace owners and admins and the project's admins can **restrict** a secret, or every secret of an environment.
A restricted secret is used only by those who manage the project and those it is granted to. The rest of the project
still sees its name, with a **Restricted** badge. Opening it to the project again is one action, and both are recorded
in the audit log.

## Who can see a project

A user's role in the project decides what they can do: **viewer** sees names and history but never values,
**developer** adds and changes secrets, **admin** also manages the project, its environments and who has access. Workspace owners and admins can manage every
project. Access to single secrets or whole environments can also be given to users, groups and agents.

### Passing access on

Someone who can use a secret only because it was given to them, with or without an end date, can give it to an agent
of the workspace. That agent keeps it for as long as they do: when their own access ends, the agent's stops working
too. Access that a user gives from their role in the project belongs to the workspace and stays when they leave.

## Delete a project or an environment

Workspace owners and admins delete an environment from **Environments**, and a project from its **Settings** tab. Its
secrets go with it, with every access to them, and agents are refused at once.

A project that has an encryption key can't be deleted yet: delete its keys first and wait until their waiting period
ends, so nothing encrypted with them is lost by accident.
