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

## Who can see a project

A user's role in the project decides what they can do: **viewer** sees names and history but never values,
**developer** adds and changes secrets, **admin** also manages the project, its environments and who has access. Workspace owners and admins can manage every
project. Access to single secrets or whole environments can also be given to users, groups and agents.
