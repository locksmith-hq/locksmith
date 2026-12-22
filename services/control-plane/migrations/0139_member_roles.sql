-- A role a member holds beside `memberships.role` (custom roles, decisions CR-1 to CR-10).
--
-- The user stays a `member` in `memberships`; the role named here only adds permissions, so a check that does not know
-- about it sees a plain member and refuses. What a role holds is not in this repository: the installed role source
-- (`src/authz/roles.rs`) answers it, and with none installed a row here gives nothing.
--
-- One row per user and workspace. `ends_at` ends the role on time: every read compares it, no job needs to run.
-- Owners and admins hold everything a role can give, so they never have a row: assigning one is refused, and
-- promoting a user deletes theirs, whichever path promotes them (the console, a directory group). Without that an old
-- role would come back when an admin is made a member again.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE member_roles (
    id          uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id      uuid        NOT NULL REFERENCES orgs (id),
    user_id     uuid        NOT NULL,
    role_id     uuid        NOT NULL,
    assigned_by uuid        REFERENCES users (id),
    assigned_at timestamptz NOT NULL DEFAULT now(),
    ends_at     timestamptz,
    UNIQUE (org_id, user_id),
    FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE
);
CREATE INDEX member_roles_role_idx ON member_roles (org_id, role_id);

ALTER TABLE member_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE member_roles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON member_roles
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
-- A signed-in user's own row, before a workspace is bound, as with their memberships.
CREATE POLICY own_role ON member_roles FOR SELECT
    USING (user_id = NULLIF(current_setting('app.login_user', true), '')::uuid);
GRANT SELECT, INSERT, DELETE ON member_roles TO locksmith_app;
GRANT UPDATE (role_id, assigned_by, assigned_at, ends_at) ON member_roles TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON member_roles
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

-- Only a member holds a role. The membership is locked, so a promotion at the same moment either waits for this row and
-- deletes it, or is seen here.
CREATE FUNCTION member_roles_members_only() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    PERFORM 1 FROM memberships
      WHERE org_id = NEW.org_id AND user_id = NEW.user_id AND role = 'member'
      FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'only a member can hold a role' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION member_roles_members_only() FROM PUBLIC;
CREATE TRIGGER members_only BEFORE INSERT OR UPDATE ON member_roles
    FOR EACH ROW EXECUTE FUNCTION member_roles_members_only();

CREATE FUNCTION clear_member_role() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    DELETE FROM member_roles WHERE org_id = NEW.org_id AND user_id = NEW.user_id;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION clear_member_role() FROM PUBLIC;
CREATE TRIGGER clear_member_role AFTER UPDATE OF role ON memberships
    FOR EACH ROW WHEN (NEW.role <> 'member') EXECUTE FUNCTION clear_member_role();

RESET ROLE;
