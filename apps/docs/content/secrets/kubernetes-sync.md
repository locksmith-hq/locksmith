---
description: Keep a Kubernetes Secret equal to a Locksmith environment, with an operator that runs in your cluster.
nav: Sync to Kubernetes
since: 0.2.0
---

# Sync to Kubernetes

An operator in your cluster pulls one environment from Locksmith and writes it to one Kubernetes Secret. The cluster
calls Locksmith, so you open no port and give Locksmith no access to the cluster.

This page is about sending secrets to a cluster. To run Locksmith itself on Kubernetes, see
[Kubernetes](../self-hosting/kubernetes.md).

## Set it up

You need to manage the project (its admin, or a workspace owner or admin), and `kubectl` and `helm` for the cluster.

1. Open the project's **Integrations** tab and, under **Kubernetes clusters**, choose **Add cluster**. Give it a name and pick the
   environment.
2. Copy the token. It is shown once.
3. Save the token in the cluster. Run this, paste the token, then press Enter and Ctrl-D:

   ```sh
   kubectl create secret generic locksmith-token --from-file=token=/dev/stdin
   ```

4. Install the operator:

   ```sh
   helm install locksmith-operator oci://ghcr.io/locksmith-hq/charts/locksmith-operator \
     --set url=https://locksmith.example.com \
     --set secretName=app-secrets
   ```

`url` is the address of Locksmith's API. On a self-hosted install that is the console's address.

Use the Secret like any other:

```yaml
envFrom:
  - secretRef:
      name: app-secrets
```

For a second environment, add another cluster in the console, save its token under another name, and install
the chart again under another release name with `--set tokenSecret.name=<that name>`. The console's commands do this for
you.

## What happens on a change

- The operator looks for changes every 60 seconds (`intervalSeconds`, at least 10).
- A new version, a new secret, a renamed one and a deleted one all reach the Kubernetes Secret.
- A pod that mounts the Secret as files sees the change shortly after. A pod that reads it as environment variables
  sees it when it restarts.
- If someone edits the Kubernetes Secret by hand, the operator writes it again.
- If Locksmith cannot be reached, the Kubernetes Secret stays as it is.

A secret whose name Kubernetes cannot use as a key (letters, digits, `-`, `_` and `.` only) is left out, and the
operator's log says how many were. Decoy secrets are never sent. A Kubernetes Secret holds at most 1 MiB.

## Who can read the values

The token is made in your browser. Locksmith keeps a hash of it to recognise the cluster, and a public key to encrypt
to it, so Locksmith's database cannot open what the cluster receives. The operator decrypts the values in the cluster.

- Whoever has the token can read every secret of that environment. Keep it only in the cluster.
- The values are in a Kubernetes Secret, so anyone who can read Secrets in that namespace can read them.
- The operator may read and change that one Kubernetes Secret and nothing else.
- The audit log records when a cluster is added and removed, and each secret version it receives for the first time.

## Remove a cluster

Choose **Remove** in the cluster's menu. Its token stops working at once. The Kubernetes Secret stays until you delete
it, also after `helm uninstall`.

## Replace the token

The operator reads its token when it starts, so a new token needs a restart. Delete the old one, make the new one with
the command the console shows, and restart the operator:

```sh
kubectl delete secret locksmith-token
kubectl create secret generic locksmith-token --from-file=token=/dev/stdin
kubectl rollout restart deployment -l app.kubernetes.io/name=locksmith-operator
```

If you installed the operator with the console's command, use the token Secret's name from that command.

## Troubleshooting

Read the operator's log with `kubectl logs -l app.kubernetes.io/name=locksmith-operator --tail=-1`.

| The log says | Do this |
|---|---|
| Locksmith does not know this cluster | The cluster was removed, or the token is wrong. Add the cluster again and [replace the token](#replace-the-token) |
| the service account needs get and patch on the Secret | Run `helm upgrade` to restore the chart's Role |
| the Kubernetes Secret does not exist | Run `helm upgrade` to make it again |
| Locksmith did not answer | Check `url`. For your own certificate authority, set `caConfigMap` to a ConfigMap with its PEM certificate |
