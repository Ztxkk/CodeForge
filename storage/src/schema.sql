CREATE TABLE users (
    id {id},
    name TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at BIGINT NOT NULL
);
CREATE INDEX sessions_by_user ON sessions (user_id);
CREATE TABLE projects (
    id {id},
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    is_public BIGINT NOT NULL,
    config TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE tokens (
    id {id},
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    project_id BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX tokens_by_project ON tokens (project_id);
CREATE TABLE analyses (
    id {id},
    project_id BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revision TEXT,
    error TEXT,
    overview TEXT,
    report TEXT
);
CREATE INDEX analyses_by_project ON analyses (project_id, id);
CREATE TABLE findings (
    analysis_id BIGINT NOT NULL REFERENCES analyses (id) ON DELETE CASCADE,
    position BIGINT NOT NULL,
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity BIGINT NOT NULL,
    confidence BIGINT NOT NULL,
    assessment TEXT NOT NULL,
    domain TEXT NOT NULL,
    category TEXT NOT NULL,
    language TEXT NOT NULL,
    path TEXT NOT NULL,
    line BIGINT NOT NULL,
    is_open BIGINT NOT NULL,
    is_new BIGINT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (analysis_id, position)
);
CREATE INDEX findings_by_fingerprint ON findings (analysis_id, fingerprint);
CREATE INDEX findings_by_path ON findings (analysis_id, path);
CREATE TABLE files (
    analysis_id BIGINT NOT NULL REFERENCES analyses (id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    data TEXT NOT NULL,
    source TEXT,
    PRIMARY KEY (analysis_id, path)
);
CREATE TABLE reviews (
    project_id BIGINT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    reason TEXT NOT NULL,
    author TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (project_id, fingerprint)
);
CREATE TABLE packs (
    name TEXT PRIMARY KEY,
    content TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
