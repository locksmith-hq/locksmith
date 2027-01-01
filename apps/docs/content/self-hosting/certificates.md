---
description: Run your own certificate authorities and issue and revoke TLS and mTLS certificates.
nav: Certificates
plans: [free, team, business, enterprise]
---

# Certificates

Locksmith runs your workspace's own certificate authorities. They sign with ML-DSA-65 (post-quantum) unless you choose
otherwise, and their keys never leave Locksmith: they are stored wrapped by another key, and the gateway signs.
Whoever asks for a certificate keeps its private key. Locksmith signs a certificate request (CSR), never makes the key.

Workspace owners and admins make authorities, issue and revoke. Every member can read them.

## 1. Make a root

Open **Certificates > Authorities** and choose **New authority**.

- **Kind:** Root.
- **Signs with:** ML-DSA-65 (default), ML-DSA-44, ML-DSA-87, ML-DSA-65 + ECDSA P-256, or ECDSA P-256 for clients that
  cannot read post-quantum signatures yet.
- A name and the subject (common name, and organization if you like). A root lasts 10 years by default.

## 2. Make an intermediate (recommended)

Issue from an intermediate and keep the root for signing intermediates only. Choose **New authority** again, with
**Kind:** Intermediate and **Signed by** your root. You can limit the names it may issue for: **Only these names**
(for example `.corp.example`) and **Never these names**. An intermediate lasts 5 years by default and never outlives its
parent.

## 3. Issue a certificate

**Issue certificate** is available once the workspace has an active authority.

1. Make a key and a certificate request where the certificate will be used. For example, with OpenSSL:

   ```sh
   openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
     -keyout api.key -out api.csr -subj "/CN=api.corp.example" \
     -addext "subjectAltName=DNS:api.corp.example"
   ```

2. Choose **Issue certificate**, pick the **Authority** and the **Use** (**TLS server**, **mTLS client** or **Server and
   client**), paste the **Certificate request**, and optionally set the **Names**. A certificate lasts 90 days by default
   (at most 398).
3. **Download with chain** and install it with `api.key`. A name outside the authority's limits is refused.

Clients trust the root: choose **Download chain** on the authority's page and add its last certificate (the root) to
them.

## Revoke

Open the certificate, choose **Revoke** and pick a reason. It goes on the authority's revocation list, which is signed
again at once. **Turn off** on an intermediate also revokes it on its parent's list.

## Through the API

The same actions are at the server, under `/v1/pki`: `authorities` (make, list, read, `chain`, `crl`, `disable`),
`authorities/{ca_id}/certificates` (issue from a `csr`), and `certificates` (list, read, `revoke`). The full list is in
`services/control-plane/openapi.json` of the repository. Every change is in the
[audit log](../agent-gateway/audit-log.md).

## Expiry alerts (Team)

Under **Certificates > Expiry alerts**, turn on **Send expiry alerts** and set the **Days before the end**, up to five
(for example `30, 7, 1`). Each certificate and authority gets one alert on each of those days,
through the [notifications](../users-and-access/notifications.md) chosen for certificate events.

## Outside roots (Enterprise)

An intermediate that your existing company root certifies, so devices that already trust that root trust Locksmith's
certificates:

1. Open **Certificates > Outside roots**, choose **New authority**, then **Make request**.
2. Download the certificate request and have your root sign it as an intermediate.
3. Choose **Add certificate** and add the signed certificate and its chain. The authority then issues like any other.

> [!SELF-HOSTED]
> Both come with an [Enterprise licence](enterprise.md).
