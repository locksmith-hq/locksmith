-- Workload Authorization Grants (roadmap docs/design/workload-authorization-grant.md, slice W1).
--
-- A third workload identity kind, `wag`: an agent platform that signs short-lived grants
-- (`typ: oauth-wag+jwt`) for its agents. The agent presents one at `/v1/oauth/token` as a JWT bearer
-- grant, with no handle: the authorization server finds the registration from the grant's issuer.
--
-- - `issuer_kind` accepts `wag`. Its conditions may be empty (the issuer already names one platform
--   account); the other kinds still need at least one.
-- - `wag_registrations(issuer)` answers, with no org bound, which workspaces registered that issuer
--   and which registrations: ids only, never a row. `workload_identities` forces RLS on its owner too,
--   so the function names the one issuer it looks up in a transaction-local setting, and a policy for
--   the owner role alone shows the `wag` rows of that issuer. The app role gets no new policy.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE workload_identities DROP CONSTRAINT workload_identities_issuer_kind_check;
ALTER TABLE workload_identities ADD CONSTRAINT workload_identities_issuer_kind_check
    CHECK (issuer_kind IN ('github', 'oidc', 'wag'));
ALTER TABLE workload_identities DROP CONSTRAINT workload_identities_conditions_check;
ALTER TABLE workload_identities ADD CONSTRAINT workload_identities_conditions_check
    CHECK (jsonb_typeof(conditions) = 'array'
           AND (issuer_kind = 'wag' OR jsonb_array_length(conditions) > 0));

-- The exchange looks registrations up by issuer.
CREATE INDEX workload_identities_wag_issuer_idx ON workload_identities (issuer)
    WHERE issuer_kind = 'wag';

CREATE POLICY wag_issuer_lookup ON workload_identities FOR SELECT TO locksmith_owner
    USING (issuer_kind = 'wag' AND issuer = current_setting('app.wag_issuer_lookup', true));

CREATE FUNCTION wag_registrations(iss text) RETURNS TABLE (org_id uuid, id uuid)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    PERFORM set_config('app.wag_issuer_lookup', iss, true);
    RETURN QUERY
        SELECT w.org_id, w.id FROM workload_identities w
         WHERE w.issuer_kind = 'wag' AND w.issuer = iss
         ORDER BY w.org_id, w.id
         LIMIT 64;
    PERFORM set_config('app.wag_issuer_lookup', '', true);
END
$$;
REVOKE ALL ON FUNCTION wag_registrations(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wag_registrations(text) TO locksmith_app;

RESET ROLE;
