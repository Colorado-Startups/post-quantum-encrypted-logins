-- WebAuthn Level 3 (ML-DSA COSE -49/-48/-50 with EdDSA/ES256 fallback),
-- ML-KEM-768 encrypted TOTP MFA, and single-use recovery codes.
--
-- Strictly excludes isolated tenant tables (for example, founders_waitlist).

CREATE TABLE IF NOT EXISTS member_passkeys (
  credential_id TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  cose_alg INTEGER NOT NULL,
  public_key_cose TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  aaguid TEXT,
  transports TEXT,
  backup_eligible INTEGER NOT NULL DEFAULT 0 CHECK (backup_eligible IN (0, 1)),
  backup_state INTEGER NOT NULL DEFAULT 0 CHECK (backup_state IN (0, 1)),
  nickname TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_member_passkeys_member_id
  ON member_passkeys(member_id);

CREATE TABLE IF NOT EXISTS member_webauthn_challenges (
  challenge_hash TEXT PRIMARY KEY,
  member_id TEXT REFERENCES community_members(id) ON DELETE CASCADE,
  ceremony TEXT NOT NULL CHECK (ceremony IN ('registration', 'authentication')),
  rp_id TEXT NOT NULL,
  expected_origin TEXT NOT NULL,
  require_post_quantum INTEGER NOT NULL DEFAULT 0 CHECK (require_post_quantum IN (0, 1)),
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_member_webauthn_challenges_member_id
  ON member_webauthn_challenges(member_id);
CREATE INDEX IF NOT EXISTS idx_member_webauthn_challenges_expires_at
  ON member_webauthn_challenges(expires_at);

CREATE TABLE IF NOT EXISTS member_totp_factors (
  member_id TEXT PRIMARY KEY REFERENCES community_members(id) ON DELETE CASCADE,
  encrypted_secret TEXT NOT NULL,
  algorithm TEXT NOT NULL DEFAULT 'SHA-1' CHECK (algorithm IN ('SHA-1', 'SHA-256', 'SHA-512')),
  digits INTEGER NOT NULL DEFAULT 6 CHECK (digits IN (6, 8)),
  period INTEGER NOT NULL DEFAULT 30,
  verified_at TEXT,
  last_used_step INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS member_recovery_codes (
  id TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (member_id, code_hash)
);

CREATE INDEX IF NOT EXISTS idx_member_recovery_codes_member_id
  ON member_recovery_codes(member_id);
