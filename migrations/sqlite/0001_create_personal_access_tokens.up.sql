CREATE TABLE IF NOT EXISTS personal_access_tokens (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tokenable_type  TEXT NOT NULL,
    tokenable_id    TEXT NOT NULL,
    name            TEXT NOT NULL,
    token           TEXT NOT NULL,
    abilities       TEXT NULL,
    last_used_at    DATETIME NULL,
    expires_at      DATETIME NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pat_token_unique
    ON personal_access_tokens (token);

CREATE INDEX IF NOT EXISTS idx_pat_tokenable
    ON personal_access_tokens (tokenable_type, tokenable_id);

CREATE INDEX IF NOT EXISTS idx_pat_expires_at
    ON personal_access_tokens (expires_at)
    WHERE expires_at IS NOT NULL;
