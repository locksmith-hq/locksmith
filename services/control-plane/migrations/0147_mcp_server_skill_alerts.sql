-- A server whose skill file holds its own stored credential is told to its owners and admins in the inbox and by
-- email: the gateway withholds the file, and only someone who can change the server's skills or its secret can fix it.
-- `skill_alerted_at` is when they were last told, so a skill read again and again tells them at most once a day.
ALTER TABLE mcp_servers ADD COLUMN skill_alerted_at timestamptz;
