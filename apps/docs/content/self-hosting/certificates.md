---
description: Run your own certificate authorities and issue and revoke TLS and mTLS certificates.
nav: Certificates
plans: [free, team, enterprise]
runs: [self-hosted]
---

# Certificates

Locksmith runs your workspace's own certificate authorities. They sign with ML-DSA-65 (post-quantum) unless you choose
otherwise, and their keys never leave Locksmith: the install's key in the `data` volume wraps them, and the gateway signs.
Whoever asks for a certificate keeps its private key: Locksmith signs a certificate request (CSR), never makes the key.

Workspace owners and admins make authorities, issue and revoke. Every member can read them.

## 1. Make a root

Open **Certificates** in the product menu, then **Authorities > New authority**.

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

2. Choose **Issue certificate**, pick the **Authority** and the **Use** (server, client or both, for mTLS), paste the
   request, and optionally set the **Names**. A certificate lasts 90 days by default (at most 398).
3. **Download with chain** and install it with `api.key`. A name outside the authority's limits is refused.

Clients trust the root: choose **Download chain** on the authority's page and add its last certificate (the root) to
them.

## Revoke

Open the certificate and revoke it with a reason. It goes on the authority's revocation list, which is signed again at
once. Turning an intermediate off also revokes it on its parent's list.

## Through the API

The same actions are at the server, under `/v1/pki`: `authorities` (make, list, read, `chain`, `crl`, `disable`),
`authorities/{ca_id}/certificates` (issue from a `csr`), and `certificates` (list, read, `revoke`). The full list is in
`services/control-plane/openapi.json` of the repository. Every change is in the
[audit log](../agent-gateway/audit-log.md).

## Enterprise

With an Enterprise licence you also get **Expiry alerts** (email, Slack or a webhook before a certificate ends) and
**Outside roots**: an intermediate that your existing company root certifies, so devices that already trust that root
trust Locksmith's certificates.
