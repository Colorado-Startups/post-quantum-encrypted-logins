-- Preserve original approved OAuth 2.1 and pairing scopes across downscoped
-- refresh token rotations (RFC 6749 section 6, #19).
ALTER TABLE ai_client_grants ADD COLUMN refresh_scopes TEXT;
UPDATE ai_client_grants SET refresh_scopes = scopes WHERE refresh_scopes IS NULL;
