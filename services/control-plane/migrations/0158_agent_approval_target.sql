-- An approval for a while covers calls to one method, host and path (roadmap docs/design/agent-approvals-part-2.md, A7,
-- approved by the owner 2026-12-23). Before this it covered every call its rule holds.
--
-- `target_sha256`: SHA-256 of the method, origin and path as the gateway saw them; the preview can't be compared, since
-- it is cut short and has credentials cut out. NULL for an approval opened before this, or by an older gateway: it can
-- be approved for its one call only, and one approved for a while before this lets nothing more through.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agent_approvals ADD COLUMN target_sha256 text CHECK (target_sha256 ~ '^[0-9a-f]{64}$');

RESET ROLE;
