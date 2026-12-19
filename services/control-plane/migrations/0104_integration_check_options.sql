-- Pickers (plan easier-integrations.md, slice S1): a sync's target fields (a project, a repository) are picked from a
-- list the provider gives, through the saved connection, instead of typed as ids. A picker's run is a check that
-- also lists: the API writes an `integration_checks` row naming the scope field, the gateway reads it back once and
-- answers with the choices (ids and names, never a value). The row keeps the field as the record of what was asked.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE integration_checks
    ADD COLUMN options_field text CHECK (options_field ~ '^[a-z0-9_]{1,64}$');
