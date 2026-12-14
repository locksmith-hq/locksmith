-- Smith MCP access as defaults plus exceptions (Dec 14 review).
--
-- Each server gets a default for each kind of caller (people's agents, service agents) and each reviewed risk tier
-- (read, write, destructive): `allow`, `approve` (each call waits for a person) or `hide`. The defaults are the lowest
-- layer: they decide only a tool no rule covers. A rule is an exception with an absolute answer, so changing a default
-- never changes what an exception says. Unreviewed tools stay hidden whatever the defaults say.
--
-- A deny rule is a guardrail unless an admin or steward says otherwise: it wins over everything, even a more specific
-- allow. A deny that is not a guardrail takes part in specificity like any other exception, so a more specific allow
-- can carve a tool out of a broad deny.
--
-- Every existing server keeps `hide` everywhere and every existing deny becomes a guardrail, so no agent gains or loses
-- a tool when this runs.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE mcp_servers
    ADD COLUMN default_user_read           text NOT NULL DEFAULT 'hide'
        CHECK (default_user_read IN ('allow', 'approve', 'hide')),
    ADD COLUMN default_user_write          text NOT NULL DEFAULT 'hide'
        CHECK (default_user_write IN ('allow', 'approve', 'hide')),
    ADD COLUMN default_user_destructive    text NOT NULL DEFAULT 'hide'
        CHECK (default_user_destructive IN ('allow', 'approve', 'hide')),
    ADD COLUMN default_service_read        text NOT NULL DEFAULT 'hide'
        CHECK (default_service_read IN ('allow', 'approve', 'hide')),
    ADD COLUMN default_service_write       text NOT NULL DEFAULT 'hide'
        CHECK (default_service_write IN ('allow', 'approve', 'hide')),
    ADD COLUMN default_service_destructive text NOT NULL DEFAULT 'hide'
        CHECK (default_service_destructive IN ('allow', 'approve', 'hide'));

ALTER TABLE mcp_access_rules
    ADD COLUMN guardrail boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT mcp_access_rules_guardrail_is_deny CHECK (NOT guardrail OR effect = 'deny');

UPDATE mcp_access_rules SET guardrail = true WHERE effect = 'deny';
