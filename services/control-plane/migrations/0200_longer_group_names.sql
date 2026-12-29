-- Group names of up to 256 characters instead of 64. A company's directory names its groups itself, and the longest name
-- one of them allows is 256: a longer group than Locksmith's limit was refused, so its users never got the access it gives.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE groups
    DROP CONSTRAINT groups_name_check,
    ADD CONSTRAINT groups_name_check CHECK (btrim(name) <> '' AND length(name) <= 256);

RESET ROLE;
