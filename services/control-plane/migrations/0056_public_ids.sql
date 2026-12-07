-- Public ids (owner decision 2026-12-07): every row the API or a console shows gets a public id, and the API names
-- rows only by it. A public id is a short type prefix, an underscore and 14 random characters of [A-Za-z0-9], such
-- as `usr_83nuRe423j3Xn4` or `se_93Ab49c4239Zq1`. The uuid `id` stays the primary key and every foreign key; it is
-- internal and never leaves the server, except where it is part of a cryptographic binding (seal keys, sealed
-- values, share links, agent tokens and the audit chain's hashed encoding).
--
-- * `new_public_id(prefix)` makes one: 14 characters from `gen_random_uuid()` bytes (the version and variant bytes
--   skipped, bytes of 248 or more dropped so every character is equally likely), about 83 random bits.
-- * Each exposed table gets `public_id`, made by the database on insert (no code sets it) and unique across the
--   table, so a lookup by public id is one index probe. Adding the column with a volatile default fills every
--   existing row with its own id. No role may change it: the app role's UPDATE grants are per column and never
--   name it (`orgs` has a table-wide UPDATE grant, so a trigger refuses a change there).
-- * Rows already in `deleted_rows` get one too, so an audit event about a deleted row still shows a public id.
--   `deleted_public_ids(ids)` reads them for the bound org: the app role cannot read `deleted_rows` itself.
--
-- `gateway_bindings` keeps its bindings in one jsonb document per org, so its ids are not a column; they move to
-- public ids with the bindings API.
SET LOCAL ROLE locksmith_owner;

CREATE FUNCTION new_public_id(prefix text) RETURNS text
    LANGUAGE plpgsql VOLATILE
    SET search_path = public, pg_temp
    AS $$
DECLARE
    alphabet constant text := '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
    tail text := '';
    b bytea;
    v int;
BEGIN
    WHILE length(tail) < 14 LOOP
        b := uuid_send(gen_random_uuid());
        FOR i IN 0..15 LOOP
            -- Byte 6 holds the uuid version and byte 8 the variant: not random.
            CONTINUE WHEN i = 6 OR i = 8;
            v := get_byte(b, i);
            -- 248 = 4 * 62: drop the rest so every character is equally likely.
            CONTINUE WHEN v >= 248;
            tail := tail || substr(alphabet, (v % 62) + 1, 1);
            EXIT WHEN length(tail) = 14;
        END LOOP;
    END LOOP;
    RETURN prefix || '_' || tail;
END
$$;
GRANT EXECUTE ON FUNCTION new_public_id(text) TO PUBLIC;

-- `deleted_rows` is FORCE'd and the migration binds no org: lift FORCE while its rows get their ids (as 0023 does
-- for `users`).
ALTER TABLE deleted_rows NO FORCE ROW LEVEL SECURITY;

-- One column per exposed table. The prefixes are the API's (`services/control-plane/src/public_id.rs`).
DO $$
DECLARE
    t record;
BEGIN
    FOR t IN SELECT * FROM (VALUES
        ('orgs', 'org'),
        ('users', 'usr'),
        ('agent_sessions', 'se'),
        ('audit_events', 'evt'),
        ('audit_verify_runs', 'avr'),
        ('projects', 'prj'),
        ('environments', 'env'),
        ('secrets', 'sec'),
        ('agents', 'agt'),
        ('agent_grants', 'grt'),
        ('agent_scope_grants', 'sgr'),
        ('access_grants', 'acg'),
        ('production_access', 'pra'),
        ('groups', 'grp'),
        ('invites', 'inv'),
        ('secret_shares', 'shr'),
        ('notifications', 'ntf'),
        ('announcements', 'ann'),
        ('mcp_clients', 'mcl'),
        ('workload_identities', 'wid')
    ) AS v (tbl, prefix) LOOP
        EXECUTE format(
            'ALTER TABLE %I ADD COLUMN public_id text NOT NULL DEFAULT new_public_id(%L) CHECK (public_id ~ %L)',
            t.tbl, t.prefix, '^' || t.prefix || '_[A-Za-z0-9]{14}$');
        EXECUTE format('CREATE UNIQUE INDEX %I ON %I (public_id)', t.tbl || '_public_id_key', t.tbl);
        UPDATE deleted_rows SET row = row || jsonb_build_object('public_id', new_public_id(t.prefix))
         WHERE table_name = t.tbl AND NOT row ? 'public_id';
    END LOOP;
END
$$;

ALTER TABLE deleted_rows FORCE ROW LEVEL SECURITY;

-- `orgs` is the one exposed table whose UPDATE grant is table-wide: keep its public id fixed.
CREATE FUNCTION keep_public_id() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.public_id IS DISTINCT FROM OLD.public_id THEN
        RAISE EXCEPTION 'public_id cannot change' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER keep_public_id BEFORE UPDATE OF public_id ON orgs
    FOR EACH ROW EXECUTE FUNCTION keep_public_id();

-- Public ids of deleted rows of the bound org, for an audit event about a row that is gone.
CREATE FUNCTION deleted_public_ids(ids uuid[]) RETURNS TABLE (id uuid, public_id text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
    SELECT (d.row ->> 'id')::uuid, d.row ->> 'public_id'
      FROM deleted_rows d
     WHERE d.org_id = current_org_id()
       AND d.row ? 'public_id'
       AND (d.row ->> 'id')::uuid = ANY (ids)
$$;
REVOKE ALL ON FUNCTION deleted_public_ids(uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION deleted_public_ids(uuid[]) TO locksmith_app;

-- The org behind a public id, with no org bound yet: only for the dev-only org header, which names an org by
-- its public id as well as by its uuid. It returns an id, never a row. `orgs` forces RLS on its owner too, so the
-- function names the one public id it looks up in a transaction-local setting, and a policy for the owner role
-- alone shows that one row. The app role gets no new policy.
CREATE POLICY public_id_lookup ON orgs FOR SELECT TO locksmith_owner
    USING (public_id = current_setting('app.public_id_lookup', true));

CREATE FUNCTION org_of_public_id(p text) RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    found uuid;
BEGIN
    PERFORM set_config('app.public_id_lookup', p, true);
    SELECT id INTO found FROM orgs WHERE public_id = p AND deleted_at IS NULL;
    PERFORM set_config('app.public_id_lookup', '', true);
    RETURN found;
END
$$;
REVOKE ALL ON FUNCTION org_of_public_id(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION org_of_public_id(text) TO locksmith_app;

RESET ROLE;
