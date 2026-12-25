-- Deleting an account, undoing it, and erasing accounts and workspaces for good (owner, 2026-12-25, AD-1 to AD-8).
--
-- * A user asks to delete their account: `users.erase_after` is set 30 days ahead, and until then they can undo it.
-- * A deleted workspace gets the same: `orgs.erase_after`. An owner can undo it, which clears `deleted_at` (0027 said
--   there is no undelete; there is now). `orgs.deleted_with_user` marks one that went with its only member's account,
--   so undoing the account brings back exactly those.
-- * When the time has passed, `erase_workspace` and `erase_account` remove the data for good, kept copies included.
--   They are the only way to do it. Both check the time themselves, and that at least 30 days passed since the
--   deletion, so a mistake in the API cannot erase something early.
-- * `erasure_rules` says what erasing a workspace does to each table that names one. A table with no rule stops the
--   erasure of every workspace, so a new table (a private build's too) is never erased, or left behind, by surprise.
--
-- What stays: the workspace's audit ledger, which names users and things by id only, and an empty `users` or `orgs` row,
-- because other rows point at its id.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE users
    ADD COLUMN deletion_requested_at timestamptz,
    ADD COLUMN erase_after           timestamptz,
    ADD COLUMN erase_reminded_at     timestamptz,
    ADD COLUMN erased_at             timestamptz,
    ADD CONSTRAINT users_deletion_both CHECK ((deletion_requested_at IS NULL) = (erase_after IS NULL));
CREATE INDEX users_erase_after_idx ON users (erase_after) WHERE erase_after IS NOT NULL AND erased_at IS NULL;
GRANT UPDATE (deletion_requested_at, erase_after, erase_reminded_at) ON users TO locksmith_app;

ALTER TABLE orgs
    ADD COLUMN erase_after       timestamptz,
    ADD COLUMN deleted_with_user uuid REFERENCES users (id),
    ADD COLUMN erased_at         timestamptz;
CREATE INDEX orgs_erase_after_idx ON orgs (erase_after) WHERE erase_after IS NOT NULL AND erased_at IS NULL;
CREATE INDEX orgs_deleted_with_user_idx ON orgs (deleted_with_user) WHERE deleted_with_user IS NOT NULL;

-- Workspaces deleted before this change get the full 30 days from now: nobody was told a date for them.
ALTER TABLE orgs NO FORCE ROW LEVEL SECURITY;
UPDATE orgs SET erase_after = now() + interval '30 days' WHERE deleted_at IS NOT NULL;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs ADD CONSTRAINT orgs_deleted_has_erase_date CHECK (deleted_at IS NOT NULL OR erase_after IS NULL);

CREATE TABLE erasure_rules (
    table_name text    PRIMARY KEY,
    erase      boolean NOT NULL,
    why        text    NOT NULL CHECK (btrim(why) <> '')
);
ALTER TABLE erasure_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE erasure_rules FORCE ROW LEVEL SECURITY;
-- A catalog of this schema: it names tables, nobody's data.
CREATE POLICY catalog ON erasure_rules USING (true) WITH CHECK (true);
GRANT SELECT ON erasure_rules TO locksmith_app;

INSERT INTO erasure_rules (table_name, erase, why) VALUES
    ('audit_events', false, 'the tamper-evident ledger: ids only'),
    ('audit_heads', false, 'the end of the ledger''s chain'),
    ('audit_checkpoints', false, 'signed proofs of the ledger'),
    ('audit_checkpoint_jobs', false, 'signs the ledger''s last events'),
    ('audit_verify_runs', false, 'results of checking the ledger');
INSERT INTO erasure_rules (table_name, erase, why)
    SELECT unnest(ARRAY[
        'access_grants', 'agent_approvals', 'agent_budget_usage', 'agent_credentials', 'agent_grants',
        'agent_oauth_codes', 'agent_profiles', 'agent_sessions', 'agents', 'api_key_projects', 'api_keys',
        'audit_stream_cursor', 'audit_stream_destinations', 'certificate_authorities', 'certificate_issuances',
        'certificates', 'changed_rows', 'default_environments', 'deleted_rows', 'email_codes',
        'environment_seal_keys', 'environments', 'gateway_audit', 'gateway_binding_defs', 'gateway_bindings',
        'group_members', 'groups', 'hub_access_limits', 'hub_call_approvals', 'hub_connection_codes',
        'hub_connection_places', 'hub_connection_tokens', 'hub_connections', 'identity_token_uses',
        'integration_checks', 'integration_connection_projects', 'integration_connections',
        'integration_credentials', 'integration_oauth_flows', 'integration_sync_jobs', 'integration_syncs',
        'invites', 'kms_key_grants', 'kms_key_versions', 'kms_keys', 'kms_usage', 'kubernetes_cluster_keys',
        'kubernetes_clusters', 'mcp_access_rules', 'mcp_account_agents', 'mcp_change_exceptions', 'mcp_clients',
        'mcp_oauth_clients', 'mcp_request_askers', 'mcp_requests', 'mcp_server_accounts', 'mcp_server_check_jobs',
        'mcp_server_checks', 'mcp_server_tools', 'mcp_servers', 'mcp_tool_settings', 'member_roles', 'memberships',
        'notification_cursors', 'notification_deliveries', 'notification_rules', 'notifications',
        'oauth_connection_grants', 'oauth_connections', 'oauth_flows', 'oauth_providers', 'oauth_token_material',
        'org_plans', 'password_resets', 'platform_access', 'platform_agents', 'policy_settings',
        'production_access', 'project_members', 'projects', 'proven_sign_ins', 'purged_ids', 'scan_findings',
        'scan_settings', 'scan_sources', 'secret_changes', 'secret_marks', 'secret_shares', 'secret_versions',
        'secrets', 'service_account_grants', 'service_account_projects', 'service_account_trusts',
        'service_accounts', 'setup_progress', 'sign_in_passes', 'user_identities', 'version_restores',
        'workload_identities', 'workspace_exports', 'workspace_holds'
    ]), true, 'the workspace''s own data';

-- The erase functions, and nothing else, see past one workspace or one account: each setting is set and cleared inside
-- a function below, and the policies are for the owner role, which no server signs in as.
CREATE POLICY erasure_lookup ON orgs FOR SELECT TO locksmith_owner
    USING (current_setting('app.erasure_lookup', true) = 'on');
CREATE POLICY erasure_lookup ON users FOR SELECT TO locksmith_owner
    USING (current_setting('app.erasure_lookup', true) = 'on');
CREATE POLICY erase_person_select ON deleted_rows FOR SELECT TO locksmith_owner
    USING (current_setting('app.erase_person', true) = 'on');
CREATE POLICY erase_person_delete ON deleted_rows FOR DELETE TO locksmith_owner
    USING (current_setting('app.erase_person', true) = 'on');
CREATE POLICY erase_person_select ON invites FOR SELECT TO locksmith_owner
    USING (current_setting('app.erase_person', true) = 'on');
CREATE POLICY erase_person_update ON invites FOR UPDATE TO locksmith_owner
    USING (current_setting('app.erase_person', true) = 'on');
CREATE POLICY erase_person_select ON mcp_clients FOR SELECT TO locksmith_owner
    USING (current_setting('app.erase_person', true) = 'on');
CREATE POLICY erase_person_update ON mcp_clients FOR UPDATE TO locksmith_owner
    USING (current_setting('app.erase_person', true) = 'on');

-- What is due: workspaces to erase first (an account waits for its own), then accounts, then the users to remind that
-- a week is left. Ids only.
CREATE FUNCTION erasures_due() RETURNS TABLE (what text, id uuid)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    PERFORM set_config('app.erasure_lookup', 'on', true);
    RETURN QUERY
        SELECT 'workspace', o.id FROM orgs o WHERE o.erase_after <= now() AND o.erased_at IS NULL
        UNION ALL
        SELECT 'account', u.id FROM users u WHERE u.erase_after <= now() AND u.erased_at IS NULL
        UNION ALL
        SELECT 'reminder', u.id FROM users u
         WHERE u.erase_after > now() AND u.erase_after <= now() + interval '7 days'
           AND u.erased_at IS NULL AND u.erase_reminded_at IS NULL;
    PERFORM set_config('app.erasure_lookup', '', true);
END
$$;

-- Removes up to about `p_max` rows of the bound workspace from each table, and answers how many. Call it until it
-- answers 0: the workspace is then marked erased and its row emptied.
CREATE FUNCTION erase_workspace(p_max integer) RETURNS integer
    LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    org     uuid := current_org_id();
    unknown text;
    t       text;
    n       integer;
    total   integer := 0;
    waiting text := '';
BEGIN
    PERFORM 1 FROM orgs
      WHERE id = org AND erased_at IS NULL AND erase_after <= now() AND deleted_at <= now() - interval '30 days'
        FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'erase_workspace: this workspace is not due';
    END IF;
    SELECT string_agg(c.relname, ', ') INTO unknown
      FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'org_id' AND NOT a.attisdropped
     WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition
       AND NOT EXISTS (SELECT 1 FROM erasure_rules r WHERE r.table_name = c.relname);
    IF unknown IS NOT NULL THEN
        RAISE EXCEPTION 'erase_workspace: no erasure rule for %', unknown;
    END IF;
    -- The kept copies last: removing a live row makes one.
    FOR t IN SELECT r.table_name FROM erasure_rules r WHERE r.erase AND to_regclass('public.' || quote_ident(r.table_name)) IS NOT NULL
              ORDER BY r.table_name IN ('deleted_rows', 'changed_rows', 'purged_ids'), r.table_name
    LOOP
        BEGIN
            EXECUTE format(
                'DELETE FROM %1$I WHERE ctid = ANY (ARRAY(SELECT ctid FROM %1$I WHERE org_id = $1 LIMIT $2))', t)
                USING org, p_max;
            GET DIAGNOSTICS n = ROW_COUNT;
            total := total + n;
        EXCEPTION WHEN foreign_key_violation OR restrict_violation THEN
            -- Rows of a table later in the list still point here: the next call finds them gone.
            waiting := waiting || ' ' || t;
        END;
    END LOOP;
    IF total = 0 THEN
        IF waiting <> '' THEN
            RAISE EXCEPTION 'erase_workspace: still referenced:%', waiting;
        END IF;
        UPDATE orgs SET erased_at = now(), name = 'Deleted workspace', icon = NULL, updated_at = now() WHERE id = org;
    END IF;
    RETURN total;
END
$$;

-- Erases the bound account: its sign-ins, devices, authenticator and account log, the kept copies of what it had in any
-- workspace, and its address in answered invites. The `users` row stays with nothing in it but its ids. Answers false
-- while a workspace that went with the account is not erased yet.
CREATE FUNCTION erase_account() RETURNS boolean
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    who        uuid := NULLIF(current_setting('app.account_user', true), '')::uuid;
    addresses  text[];
    principals text[];
    their_agents text[];
    waits      boolean;
BEGIN
    PERFORM 1 FROM users
      WHERE id = who AND erased_at IS NULL AND erase_after <= now()
        AND deletion_requested_at <= now() - interval '30 days'
        FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'erase_account: this account is not due';
    END IF;
    PERFORM set_config('app.erasure_lookup', 'on', true);
    waits := EXISTS (SELECT 1 FROM orgs WHERE deleted_with_user = who AND erased_at IS NULL);
    PERFORM set_config('app.erasure_lookup', '', true);
    IF waits THEN
        RETURN false;
    END IF;
    SELECT array_agg(DISTINCT lower(e)) FILTER (WHERE e IS NOT NULL) INTO addresses FROM (
        SELECT email AS e FROM users WHERE id = who
        UNION ALL SELECT email FROM user_identities WHERE user_id = who) x;
    SELECT array_agg(issuer || '|' || subject) INTO principals FROM user_identities WHERE user_id = who;

    DELETE FROM user_sign_ins WHERE user_id = who;
    DELETE FROM user_devices WHERE user_id = who;
    DELETE FROM authenticators WHERE user_id = who;
    DELETE FROM email_codes WHERE user_id = who;
    DELETE FROM proven_sign_ins WHERE user_id = who;
    DELETE FROM user_identities WHERE user_id = who;
    DELETE FROM account_events WHERE user_id = who;
    DELETE FROM account_heads WHERE user_id = who;

    PERFORM set_config('app.erase_person', 'on', true);
    SELECT array_agg(row ->> 'id') INTO their_agents
      FROM deleted_rows WHERE table_name = 'agents' AND row ->> 'owner_user_id' = who::text;
    DELETE FROM deleted_rows
     WHERE user_id = who
        OR row ->> 'user_id' = who::text
        OR row ->> 'owner_user_id' = who::text
        OR row ->> 'connected_by' = who::text
        OR row ->> 'agent_id' = ANY (their_agents);
    -- An invite still open is for whoever has the address next.
    UPDATE invites SET email = 'deleted@user.invalid'
     WHERE email = ANY (addresses) AND (accepted_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at <= now());
    UPDATE mcp_clients SET principal = 'deleted|' || who WHERE principal = ANY (principals);
    PERFORM set_config('app.erase_person', '', true);

    UPDATE users
       SET issuer = 'erased', subject = id::text, email = NULL, email_verified = false, display_name = NULL,
           avatar = NULL, time_zone = NULL, last_org_id = NULL, links_by_email = false, email_code_on = false,
           announcements_seen_at = NULL, terms_version = NULL, terms_accepted_at = NULL, erased_at = now()
     WHERE id = who;
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION erasures_due() FROM PUBLIC;
REVOKE ALL ON FUNCTION erase_workspace(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION erase_account() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION erasures_due() TO locksmith_app;
GRANT EXECUTE ON FUNCTION erase_workspace(integer) TO locksmith_app;
GRANT EXECUTE ON FUNCTION erase_account() TO locksmith_app;

RESET ROLE;
