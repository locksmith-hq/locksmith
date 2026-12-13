-- One open invite per address in a workspace, enforced by the database (review 2026-12-13): two owners inviting the
-- same address at once both passed the API's "already invited" check and made two invites, two seats.
--
-- An invite is open while it is neither accepted nor revoked. Expiry is not part of the index (it cannot use now()),
-- so the API revokes an address's expired open invite before it writes a new one.
--
-- Existing duplicates are settled first: of an address's open invites in a workspace the newest stays open and every
-- older one is marked revoked (never deleted), as revoking it from the API would. `email` is stored lowercased (its
-- CHECK), so the index needs no lower().
--
-- An upgrade runs this as locksmith_owner, which FORCE RLS shows no rows with no org bound: as in 0079, FORCE is off
-- for the change and back on after it, in this transaction.
SET LOCAL ROLE locksmith_owner;
ALTER TABLE invites NO FORCE ROW LEVEL SECURITY;

UPDATE invites i
   SET revoked_at = now()
  FROM (SELECT id,
               row_number() OVER (PARTITION BY org_id, email ORDER BY created_at DESC, id DESC) AS n
          FROM invites
         WHERE accepted_at IS NULL AND revoked_at IS NULL) d
 WHERE i.id = d.id AND d.n > 1;

ALTER TABLE invites FORCE ROW LEVEL SECURITY;

CREATE UNIQUE INDEX invites_open_email_uidx ON invites (org_id, email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;
