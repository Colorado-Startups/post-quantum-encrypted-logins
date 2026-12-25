-- Core Cloudflare D1 authentication schema for
-- @colorado-startups/post-quantum-encrypted-logins.
--
-- Compatible with community_members, member_sessions, member_auth_tokens,
-- member_preferences, member_sources, email_suppressions, member_quests, and
-- member_oauth_identities.
--
-- Strictly excludes isolated tenant tables (for example, founders_waitlist).
-- No raw IP addresses are stored in any table.

CREATE TABLE IF NOT EXISTS community_members (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT,
  display_name TEXT,
  company TEXT,
  role TEXT,
  region TEXT,
  bio TEXT,
  website_url TEXT,
  linkedin_url TEXT,
  email_verified_at TEXT,
  consent_terms_at TEXT,
  consent_privacy_at TEXT,
  consent_version TEXT,
  resend_contact_id TEXT,
  resend_synced INTEGER NOT NULL DEFAULT 0 CHECK (resend_synced IN (0, 1)),
  resend_sync_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (resend_sync_status IN ('pending', 'reserving', 'synced', 'cap_deferred', 'suppressed', 'skipped', 'error', 'failed')),
  resend_synced_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_login_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_community_members_resend_synced
  ON community_members(resend_synced);
CREATE INDEX IF NOT EXISTS idx_community_members_resend_status
  ON community_members(resend_sync_status);
CREATE INDEX IF NOT EXISTS idx_community_members_created_at
  ON community_members(created_at);

CREATE TABLE IF NOT EXISTS member_sessions (
  token_hash TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_member_sessions_member_id
  ON member_sessions(member_id);
CREATE INDEX IF NOT EXISTS idx_member_sessions_expires_at
  ON member_sessions(expires_at);

CREATE TABLE IF NOT EXISTS member_auth_tokens (
  token_hash TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('verify_email', 'magic_login', 'password_reset')),
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_member_auth_tokens_member_purpose
  ON member_auth_tokens(member_id, purpose);
CREATE INDEX IF NOT EXISTS idx_member_auth_tokens_expires_at
  ON member_auth_tokens(expires_at);

CREATE TABLE IF NOT EXISTS member_preferences (
  member_id TEXT PRIMARY KEY REFERENCES community_members(id) ON DELETE CASCADE,
  newsletter_opt_in INTEGER NOT NULL DEFAULT 0 CHECK (newsletter_opt_in IN (0, 1)),
  product_updates_opt_in INTEGER NOT NULL DEFAULT 0 CHECK (product_updates_opt_in IN (0, 1)),
  events_opt_in INTEGER NOT NULL DEFAULT 0 CHECK (events_opt_in IN (0, 1)),
  profile_visibility TEXT NOT NULL DEFAULT 'private'
    CHECK (profile_visibility IN ('private', 'community')),
  reopted_in_at TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS member_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  source_channel TEXT NOT NULL,
  source_detail TEXT,
  recorded_at TEXT NOT NULL,
  UNIQUE (member_id, source_channel)
);

CREATE INDEX IF NOT EXISTS idx_member_sources_channel
  ON member_sources(source_channel);

-- Append-only suppression ledger keyed by SHA-256 of normalized email.
-- Intentionally has no foreign key to community_members so account deletion
-- preserves opt-out suppressions without retaining raw email addresses.
CREATE TABLE IF NOT EXISTS email_suppressions (
  email_sha256 TEXT PRIMARY KEY,
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS member_quests (
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  quest_id TEXT NOT NULL,
  completed_at TEXT NOT NULL,
  PRIMARY KEY (member_id, quest_id)
);

CREATE INDEX IF NOT EXISTS idx_member_quests_quest_id
  ON member_quests(quest_id);

CREATE TABLE IF NOT EXISTS member_oauth_identities (
  id TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES community_members(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_subject TEXT NOT NULL,
  provider_username TEXT,
  provider_email TEXT,
  email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
  ai_client_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_used_at TEXT,
  UNIQUE (provider, provider_subject)
);

CREATE INDEX IF NOT EXISTS idx_member_oauth_member_id
  ON member_oauth_identities(member_id);
