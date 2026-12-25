-- OAuth 2.1 PKCE/DCR clients, authorization codes, 1-time pairing codes, and
-- scoped AI-app grants for the 20 supported AI desktop/CLI applications.
--
-- Strictly excludes isolated tenant tables (for example, founders_waitlist).
-- Never stores raw third-party OAuth access/refresh tokens or raw IP addresses.
-- Local access/refresh tokens, authorization codes, and pairing codes are
-- stored exclusively as SHA-256 digests.

CREATE TABLE IF NOT EXISTS ai_oauth_clients (
  client_id TEXT PRIMARY KEY,
  client_name TEXT NOT NULL,
  ai_client_id TEXT,
  redirect_uris TEXT NOT NULL,
  allowed_scopes TEXT NOT NULL,
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none'
    CHECK (token_endpoint_auth_method = 'none'),
  created_at TEXT NOT NULL,
  last_used_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_oauth_clients_last_used
  ON ai_oauth_clients(last_used_at);

CREATE TABLE IF NOT EXISTS ai_oauth_auth_codes (
  code_hash TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL REFERENCES ai_oauth_clients(client_id) ON DELETE CASCADE,
  ai_client_id TEXT,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
  scopes TEXT NOT NULL,
  resource TEXT,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_oauth_auth_codes_expires_at
  ON ai_oauth_auth_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_ai_oauth_auth_codes_member_id
  ON ai_oauth_auth_codes(member_id);

CREATE TABLE IF NOT EXISTS ai_pairing_codes (
  code_hash TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  ai_client_id TEXT NOT NULL,
  label TEXT,
  scopes TEXT NOT NULL,
  resource TEXT,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_pairing_codes_member_id
  ON ai_pairing_codes(member_id);
CREATE INDEX IF NOT EXISTS idx_ai_pairing_codes_expires_at
  ON ai_pairing_codes(expires_at);

CREATE TABLE IF NOT EXISTS ai_client_grants (
  id TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  client_id TEXT REFERENCES ai_oauth_clients(client_id) ON DELETE SET NULL,
  ai_client_id TEXT,
  label TEXT,
  link_method TEXT NOT NULL CHECK (link_method IN ('oauth21_dcr', 'pairing_code')),
  scopes TEXT NOT NULL,
  resource TEXT,
  access_token_hash TEXT NOT NULL UNIQUE,
  refresh_token_hash TEXT UNIQUE,
  access_expires_at TEXT NOT NULL,
  refresh_expires_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_ai_client_grants_member_id
  ON ai_client_grants(member_id);
CREATE INDEX IF NOT EXISTS idx_ai_client_grants_member_client
  ON ai_client_grants(member_id, ai_client_id);
