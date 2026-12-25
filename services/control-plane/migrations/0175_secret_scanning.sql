-- Secret scanning (locksmith-roadmap docs/design/secret-scanning.md, slice S1): repositories whose own CI job runs
-- `smith scan` and reports where a key is. The key, and the code around it, never come here.
--
-- * `scan_settings`: one row per workspace, made with its first source. `sealed_key` makes the fingerprints: random,
--   sealed under the server's account key, so a copy of the database cannot test a guess. A job gets a key derived
--   from it for its own repository only.
-- * `scan_sources`: a repository. `repository_id` is the id of the first report whose signed token names the
--   repository, and every later one must carry it: a name can be given to another repository, an id cannot.
-- * `scan_findings`: one key in one source, whatever number of places it is in; the place is the first one reported.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE scan_settings (
    org_id       uuid        PRIMARY KEY REFERENCES orgs (id),
    sealed_key   bytea       NOT NULL CHECK (length(sealed_key) = 60),
    -- Rules that are off, by id.
    rules_off    text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(rules_off) <= 500),
    -- Path patterns to leave alone, written as in .gitignore.
    ignore_paths text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(ignore_paths) <= 100),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE scan_sources (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id      text        NOT NULL DEFAULT new_public_id('scs') CHECK (public_id ~ '^scs_[A-Za-z0-9]{14}$'),
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    -- `owner/name`, as typed and then as the newest report says it.
    name           text        NOT NULL CHECK (length(name) BETWEEN 3 AND 140),
    name_key       text        NOT NULL GENERATED ALWAYS AS (lower(name)) STORED,
    issuer         text        NOT NULL CHECK (issuer LIKE 'http%'),
    repository_id  text        CHECK (repository_id ~ '^[0-9]{1,20}$'),
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_report_at timestamptz,
    last_commit    text        CHECK (last_commit ~ '^[0-9a-f]{40,64}$'),
    -- When owners were last told of new keys, and the commit that scan ran on: the parts of one long report tell once.
    alerted_at     timestamptz,
    alerted_commit text        CHECK (alerted_commit ~ '^[0-9a-f]{40,64}$'),
    UNIQUE (org_id, id),
    UNIQUE (org_id, name_key)
);
CREATE UNIQUE INDEX scan_sources_public_id_idx ON scan_sources (public_id);

CREATE TABLE scan_findings (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id     text        NOT NULL DEFAULT new_public_id('fnd') CHECK (public_id ~ '^fnd_[A-Za-z0-9]{14}$'),
    org_id        uuid        NOT NULL REFERENCES orgs (id),
    source_id     uuid        NOT NULL,
    fingerprint   bytea       NOT NULL CHECK (length(fingerprint) = 32),
    rule          text        NOT NULL CHECK (rule ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    path          text        NOT NULL CHECK (length(path) BETWEEN 1 AND 1024),
    line          integer     NOT NULL CHECK (line >= 0),
    commit        text        CHECK (commit ~ '^[0-9a-f]{40,64}$'),
    places        integer     NOT NULL DEFAULT 1 CHECK (places > 0),
    -- How sure the scan was that it is a live secret.
    confidence    text        NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    state         text        NOT NULL DEFAULT 'open',
    reason        text,
    decided_by    uuid        REFERENCES users (id),
    decided_at    timestamptz,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, source_id) REFERENCES scan_sources (org_id, id) ON DELETE CASCADE,
    UNIQUE (org_id, source_id, fingerprint),
    CHECK ((state = 'open' AND reason IS NULL)
        OR (state = 'resolved' AND reason IN ('rotated', 'revoked'))
        OR (state = 'not_a_secret' AND reason IN ('test_data', 'example', 'wrong_match')))
);
CREATE UNIQUE INDEX scan_findings_public_id_idx ON scan_findings (public_id);
CREATE INDEX scan_findings_state_idx ON scan_findings (org_id, state, id);

ALTER TABLE scan_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scan_settings
    USING (org_id = current_org_id()) WITH CHECK (org_id = current_org_id());
ALTER TABLE scan_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_sources FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scan_sources
    USING (org_id = current_org_id()) WITH CHECK (org_id = current_org_id());
ALTER TABLE scan_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_findings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scan_findings
    USING (org_id = current_org_id()) WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT ON scan_settings, scan_findings TO locksmith_app;
GRANT SELECT, INSERT, DELETE ON scan_sources TO locksmith_app;
GRANT UPDATE (sealed_key, rules_off, ignore_paths, updated_at) ON scan_settings TO locksmith_app;
GRANT UPDATE (name, repository_id, last_report_at, last_commit, alerted_at, alerted_commit) ON scan_sources TO locksmith_app;
GRANT UPDATE (places, confidence, state, reason, decided_by, decided_at, last_seen_at) ON scan_findings TO locksmith_app;

-- The workspaces with a fingerprint key, a page at a time and by id only: replacing the server's account key seals each
-- one again (as `authenticator_owners` in 0164).
CREATE POLICY reseal_lookup ON scan_settings FOR SELECT TO locksmith_owner
    USING (current_setting('app.reseal_lookup', true) = 'on');
CREATE FUNCTION scan_key_orgs(p_after uuid, p_max integer) RETURNS uuid[]
    LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    found uuid[];
BEGIN
    PERFORM set_config('app.reseal_lookup', 'on', true);
    SELECT coalesce(array_agg(o.org_id ORDER BY o.org_id), '{}') INTO found FROM (
        SELECT s.org_id FROM scan_settings s WHERE s.org_id > p_after ORDER BY s.org_id LIMIT p_max
    ) o;
    PERFORM set_config('app.reseal_lookup', '', true);
    RETURN found;
END
$$;
REVOKE ALL ON FUNCTION scan_key_orgs(uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION scan_key_orgs(uuid, integer) TO locksmith_app;

CREATE TRIGGER register_public_id AFTER INSERT ON scan_sources
    FOR EACH ROW EXECUTE FUNCTION register_public_id();
CREATE TRIGGER register_public_id AFTER INSERT ON scan_findings
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON scan_settings
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON scan_sources
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON scan_findings
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
