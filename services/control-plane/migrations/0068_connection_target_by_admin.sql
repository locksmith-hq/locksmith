-- A sync reaches a host on the install's internal list (LOCKSMITH_INTERNAL_HOSTS) only when an owner or admin set
-- where its connection points, as a relay reaches one only through a binding an owner or admin saved. Set on every
-- create and on every change of the connection's settings, from the role of whoever made it.
ALTER TABLE integration_connections ADD COLUMN target_by_admin boolean NOT NULL DEFAULT false;
