ALTER TABLE users ADD COLUMN email TEXT;
ALTER TABLE users ADD COLUMN created_ip TEXT;
ALTER TABLE users ADD COLUMN last_ip TEXT;
ALTER TABLE users ADD COLUMN last_sign_in_at TEXT;
ALTER TABLE users ADD COLUMN terms_accepted_at TEXT;
ALTER TABLE users ADD COLUMN blocked_at TEXT;
ALTER TABLE users ADD COLUMN block_reason TEXT;
CREATE UNIQUE INDEX users_by_name ON users (LOWER(name));
ALTER TABLE projects ADD COLUMN owner_id BIGINT REFERENCES users (id) ON DELETE CASCADE;
CREATE INDEX projects_by_owner ON projects (owner_id);
CREATE TABLE blocked_addresses (
    address TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);
