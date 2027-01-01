ALTER TABLE users ADD COLUMN connection_route TEXT NOT NULL DEFAULT 'all' CHECK(connection_route IN ('cdn','direct','all'));
