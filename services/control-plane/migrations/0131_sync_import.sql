-- Import from the other system (easier integrations S6c-2): while a person's import runs, `importing` says what to do
-- with keys the environment already has (`skip` or `overwrite`) and `import_by` who asked. The gateway reads the
-- sync's spec, opens the provider's values, seals each one to the environment key and stores it; the control plane
-- accepts stored values only while this is set. Every other run clears both when it starts.
ALTER TABLE integration_syncs
    ADD COLUMN importing text CHECK (importing IN ('skip', 'overwrite')),
    ADD COLUMN import_by uuid;
