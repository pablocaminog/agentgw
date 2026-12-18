CREATE TABLE tokens (
    id TEXT PRIMARY KEY,
    secret_hash BLOB NOT NULL UNIQUE,
    subject TEXT NOT NULL,
    email TEXT NOT NULL,
    groups_json TEXT NOT NULL,
    scopes TEXT NOT NULL,
    method TEXT NOT NULL,
    client_id TEXT NOT NULL,
    allowed_cidrs TEXT NOT NULL,
    managed INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER,
    revoked_at INTEGER
);
CREATE TABLE oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_secret_hash BLOB,
    redirect_uris TEXT NOT NULL,
    grant_types TEXT NOT NULL,
    scopes TEXT NOT NULL,
    subject TEXT NOT NULL,
    auth_method TEXT NOT NULL,
    dynamic INTEGER NOT NULL
);
CREATE TABLE oauth_codes (
    code_hash BLOB PRIMARY KEY,
    kind TEXT NOT NULL,
    user_code TEXT UNIQUE,
    data BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX oauth_codes_expiry ON oauth_codes(expires_at);
CREATE TABLE oauth_tokens (
    access_hash BLOB PRIMARY KEY,
    refresh_hash BLOB UNIQUE,
    family TEXT NOT NULL,
    client_id TEXT NOT NULL,
    identity_json BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    refresh_expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX oauth_family ON oauth_tokens(family);
CREATE INDEX oauth_expiry ON oauth_tokens(refresh_expires_at);
CREATE TABLE vault_secrets (
    subject TEXT NOT NULL,
    server_id TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    PRIMARY KEY (subject, server_id)
);

CREATE TABLE IF NOT EXISTS budget_state (
    scope_type TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    window_key INTEGER NOT NULL,
    spent_nusd INTEGER NOT NULL DEFAULT 0 CHECK (spent_nusd >= 0),
    reserved_nusd INTEGER NOT NULL DEFAULT 0 CHECK (reserved_nusd >= 0),
    PRIMARY KEY (scope_type, scope_id, window_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS spend_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope_type TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    window_key INTEGER NOT NULL,
    created_ns INTEGER NOT NULL,
    tokens INTEGER NOT NULL CHECK (tokens >= 0),
    cost_nusd INTEGER NOT NULL CHECK (cost_nusd >= 0),
    finished INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS spend_recent ON spend_ledger(scope_type, scope_id, created_ns);
CREATE TABLE IF NOT EXISTS budget_alerts (
    scope_type TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    window_key INTEGER NOT NULL,
    threshold REAL NOT NULL,
    PRIMARY KEY (scope_type, scope_id, window_key, threshold)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time_ns INTEGER NOT NULL,
    plane TEXT NOT NULL,
    identity TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    status INTEGER NOT NULL,
    event TEXT NOT NULL CHECK (json_valid(event))
);
CREATE INDEX IF NOT EXISTS audit_time ON audit_events(time_ns);
CREATE INDEX IF NOT EXISTS audit_trace ON audit_events(trace_id, id);
CREATE INDEX IF NOT EXISTS audit_identity ON audit_events(identity, id);
CREATE INDEX IF NOT EXISTS audit_plane ON audit_events(plane, id);
CREATE INDEX IF NOT EXISTS audit_status ON audit_events(status, id);

CREATE TABLE mcp_tools_catalog (
  portal_id TEXT NOT NULL,
  server_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('tools','prompts','resources')),
  tool_name TEXT NOT NULL,
  schema_hash TEXT NOT NULL,
  schema_json BLOB NOT NULL,
  approval_status TEXT NOT NULL CHECK(approval_status IN ('disabled','approved','blocked')),
  alias TEXT NOT NULL,
  synced_at INTEGER NOT NULL,
  approved_by TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (portal_id, server_id, kind, tool_name)
);

CREATE TABLE response_cache (key TEXT PRIMARY KEY, response BLOB NOT NULL, expires_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX cache_expiry ON response_cache(expires_at);
