-- A plan between Team and Enterprise, for a company with a user directory and somebody who owns security (owner,
-- 2027-01-01). It has every feature of Team and four that only Enterprise had: SCIM provisioning, custom roles, approval
-- policies and audit log streaming. Enterprise keeps them all.
--
-- As 0042 did, this names the plan and its features and leaves its limits empty. New limit keys need no column: a key a
-- plan does not name is unlimited, so nothing changes on a server that seeds no numbers.
SET LOCAL ROLE locksmith_owner;

UPDATE plans SET rank = 3, updated_at = now() WHERE id = 'enterprise';
INSERT INTO plans (id, name, rank, features)
SELECT 'business', 'Business', 2,
       features || ARRAY['scim', 'custom_roles', 'approval_policies', 'audit_streaming']
  FROM plans WHERE id = 'team';

RESET ROLE;
