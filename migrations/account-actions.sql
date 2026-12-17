CREATE TABLE auth_account_actions (
    digest CHAR(64) NOT NULL PRIMARY KEY,
    purpose VARCHAR(32) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    expires_at BIGINT NOT NULL
);

CREATE INDEX auth_account_actions_expiry ON auth_account_actions (expires_at);
