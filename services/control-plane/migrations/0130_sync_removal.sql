-- Removing a sync together with what it wrote (easier integrations S6c): while a person's removal runs, the sync's
-- spec lists no secrets and deletes every key the sync manages. Every other run clears the flag when it starts, so a
-- removal that never finished cannot empty the other system on the next ordinary run.
ALTER TABLE integration_syncs ADD COLUMN removing boolean NOT NULL DEFAULT false;
