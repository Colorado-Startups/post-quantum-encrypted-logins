-- Optional minimal OIDC federation single-use PKCE S256 authorization codes.
--
-- Compatible with community_members while strictly excluding isolated tenant
-- tables (for example, founders_waitlist).
-- Stores authorization codes exclusively as SHA-256 hex digests; zero raw IPs.

CREATE TABLE IF NOT EXISTS federation_auth_codes (
  code_hash TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
  scopes TEXT NOT NULL,
  nonce TEXT,
  auth_time INTEGER NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_federation_auth_codes_expires_at
  ON federation_auth_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_federation_auth_codes_member_id
  ON federation_auth_codes(member_id);
