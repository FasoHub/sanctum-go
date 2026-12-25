CREATE TABLE IF NOT EXISTS personal_access_tokens (
    id              BIGSERIAL PRIMARY KEY,
    tokenable_type  VARCHAR(255) NOT NULL,
    tokenable_id    VARCHAR(64)  NOT NULL,
    name            VARCHAR(255) NOT NULL,
    token           CHAR(64)     NOT NULL,
    abilities       TEXT         NULL,
    last_used_at    TIMESTAMPTZ  NULL,
    expires_at      TIMESTAMPTZ  NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pat_token_unique
    ON personal_access_tokens (token);

CREATE INDEX IF NOT EXISTS idx_pat_tokenable
    ON personal_access_tokens (tokenable_type, tokenable_id);

CREATE INDEX IF NOT EXISTS idx_pat_expires_at
    ON personal_access_tokens (expires_at)
    WHERE expires_at IS NOT NULL;
