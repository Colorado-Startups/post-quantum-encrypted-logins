import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

import {
  createAuthorizationCode,
  createPairingCode,
  exchangeAuthorizationCode,
  redeemPairingCode,
  refreshAiClientGrant,
  registerDcrClient,
  revokeMemberAiGrant,
  verifyAiConnectorAccessToken,
} from "../../packages/ai-connectors/index.js";
import {
  authenticateWithPassword,
  confirmPasswordReset,
  createMemberSession,
  deleteMemberPreservingSuppression,
  isEmailSuppressed,
  joinMember,
  readSessionMember,
  requestPasswordReset,
  sha256Hex,
  verifyAuthTokenAndCreateSession,
} from "../../packages/cloudflare-d1/index.js";
import {
  DEFAULT_AUTH_SWEEP_INTERVAL_MS,
  SCHEMA_MIGRATIONS_TABLE,
  applyAuthMigrations,
  type DurableObjectAlarmStorageLike,
} from "../../packages/cloudflare-do/index.js";
import { generateMlKem768KeyPair } from "../../packages/core/pq-crypto.js";
import { COMPATIBLE_D1_AUTH_TABLES, ISOLATED_TENANT_TABLES } from "../../packages/core/types.js";
import { createD1FederationCodeStore } from "../../packages/federation/index.js";
import {
  createPkce,
  listMemberOAuthIdentities,
  resolveOAuthCallbackIdentity,
  unlinkOAuthIdentity,
} from "../../packages/oauth/index.js";
import {
  confirmMemberTotp,
  countRemainingRecoveryCodes,
  disableMemberTotp,
  enrollMemberTotp,
  generateTotpCode,
  redeemMemberRecoveryCode,
  replaceMemberRecoveryCodes,
  verifyMemberTotp,
} from "../../packages/totp/index.js";
import {
  COSE_ALG_ML_DSA_65,
  consumeWebAuthnChallenge,
  createWebAuthnChallenge,
  deletePasskey,
  getPasskeyById,
  listMemberPasskeys,
  savePasskey,
  updatePasskeySignCountAtomic,
} from "../../packages/webauthn/index.js";
import type { TestAuthDurableObject } from "./fixture-worker.js";

const ORIGIN = "https://auth.example.org";
const TEST_PEPPER = "do-worker-parity-pepper-only";
const TEST_PASSWORD = "do-test-pass-initial";
const TEST_ROTATED_PASSWORD = "do-test-pass-rotated";

describe("PQ-8 Durable Object SQLite adapter full D1 parity (workerd)", () => {
  it("runs ordered migrations idempotently, enforces foreign keys, isolates founders_waitlist, and keeps tenants separate", async () => {
    const stubA = env.AUTH_DO.getByName("tenant-migrations-a");
    const stubB = env.AUTH_DO.getByName("tenant-migrations-b");

    const initA = await stubA.getMigrationResult();
    expect(initA.applied).toEqual([
      "0001_core_auth",
      "0002_webauthn_totp",
      "0003_ai_connectors",
      "0004_federation",
      "0005_ai_grant_refresh_scopes",
    ]);
    expect(initA.skipped).toEqual([]);

    const rerunA = await stubA.reapplyMigrations();
    expect(rerunA.applied).toEqual([]);
    expect(rerunA.skipped).toEqual(initA.applied);

    await runInDurableObject<void, TestAuthDurableObject>(
      stubA,
      async (instance, state: { storage: DurableObjectAlarmStorageLike }) => {
        const tableRows = state.storage.sql
          .exec("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
          .toArray();
        const names = tableRows.map((r) => String(r["name"]));

        for (const table of COMPATIBLE_D1_AUTH_TABLES) {
          expect(names).toContain(table);
        }
        expect(names).toContain("member_passkeys");
        expect(names).toContain("member_webauthn_challenges");
        expect(names).toContain("member_totp_factors");
        expect(names).toContain("member_recovery_codes");
        expect(names).toContain("ai_oauth_clients");
        expect(names).toContain("ai_oauth_auth_codes");
        expect(names).toContain("ai_pairing_codes");
        expect(names).toContain("ai_client_grants");
        expect(names).toContain("federation_auth_codes");
        expect(names).toContain(SCHEMA_MIGRATIONS_TABLE);
        for (const isolated of ISOLATED_TENANT_TABLES) {
          expect(names).not.toContain(isolated);
        }

        // Strict isolation guard rejects SQL references to founders_waitlist
        expect(() => instance.db.prepare("SELECT * FROM founders_waitlist")).toThrow(/isolated/i);
        expect(() => instance.db.prepare("SELECT * FROM 'founders_waitlist'")).toThrow(/isolated/i);
        expect(() => instance.db.prepare("CREATE TABLE 'founders_waitlist' (id TEXT)")).toThrow(
          /isolated/i,
        );
        expect(() =>
          applyAuthMigrations(state.storage, {
            migrations: [{ id: "bad", statements: ["CREATE TABLE founders_waitlist (id TEXT)"] }],
          }),
        ).toThrow(/isolated/i);

        // PRAGMA foreign_keys = ON rejects invalid FK
        await expect(
          instance.db
            .prepare(
              "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind("orphan-tok", "missing-member", "2026-12-25T12:00:00Z", "2027-01-25T12:00:00Z", "2026-12-25T12:00:00Z")
            .run(),
        ).rejects.toThrow(/FOREIGN KEY/i);

        // Atomic batch rollback on UNIQUE violation
        const now = "2026-12-25T12:00:00Z";
        await instance.db
          .prepare(
            "INSERT INTO community_members (id, email, created_at, updated_at) VALUES (?, ?, ?, ?) RETURNING id",
          )
          .bind("m-a", "a@example.org", now, now)
          .run();

        await expect(
          instance.db.batch([
            instance.db
              .prepare(
                "INSERT INTO community_members (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
              )
              .bind("m-rollback", "rollback@example.org", now, now),
            instance.db
              .prepare(
                "INSERT INTO community_members (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
              )
              .bind("m-dup", "a@example.org", now, now),
          ]),
        ).rejects.toThrow(/UNIQUE/i);

        expect(
          await instance.db
            .prepare("SELECT id FROM community_members WHERE id = ?")
            .bind("m-rollback")
            .first(),
        ).toBeNull();

        // Exact meta.changes on indexed member_sessions delete (2 rows, not index-inflated)
        await instance.db.batch([
          instance.db
            .prepare(
              "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind("tok-a1", "m-a", now, "2027-01-25T12:00:00Z", now),
          instance.db
            .prepare(
              "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind("tok-a2", "m-a", now, "2027-01-25T12:00:00Z", now),
        ]);
        const delRes = await instance.db
          .prepare("DELETE FROM member_sessions WHERE member_id = ?")
          .bind("m-a")
          .run();
        expect(delRes.meta.changes).toBe(2);

        // Multi-statement SQL ending in DML reports exact meta.changes
        const multiStmtRes = await instance.db
          .prepare(
            "SELECT 1; INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
          )
          .bind("tok-multi", "m-a", now, "2027-01-25T12:00:00Z", now)
          .run();
        expect(multiStmtRes.meta.changes).toBe(1);
        await instance.db
          .prepare("DELETE FROM member_sessions WHERE token_hash = ?")
          .bind("tok-multi")
          .run();

        // Multi-statement SQL ending in SELECT reports meta.changes === 0
        const multiSelectRes = await instance.db
          .prepare(
            "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES ('tok-multi-sel', 'm-a', '2026-12-25T12:00:00Z', '2027-01-25T12:00:00Z', '2026-12-25T12:00:00Z'); SELECT ? AS ok",
          )
          .bind(1)
          .run();
        expect(multiSelectRes.meta.changes).toBe(0);
        await instance.db
          .prepare("DELETE FROM member_sessions WHERE token_hash = ?")
          .bind("tok-multi-sel")
          .run();

        // RETURNING on first() / all() / run() / batch()
        const retBatch = await instance.db.batch<{ id: string }>([
          instance.db
            .prepare("INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?) RETURNING token_hash AS id")
            .bind("tok-r1", "m-a", now, "2027-01-25T12:00:00Z", now),
          instance.db
            .prepare("DELETE FROM member_sessions WHERE token_hash = ? RETURNING token_hash AS id")
            .bind("tok-r1"),
        ]);
        expect(retBatch[0]?.results).toEqual([{ id: "tok-r1" }]);
        expect(retBatch[0]?.meta.changes).toBe(1);
        expect(retBatch[1]?.results).toEqual([{ id: "tok-r1" }]);
        expect(retBatch[1]?.meta.changes).toBe(1);

        // ON DELETE CASCADE works
        await instance.db
          .prepare(
            "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
          )
          .bind("tok-cascade", "m-a", now, "2027-01-25T12:00:00Z", now)
          .run();
        await instance.db.prepare("DELETE FROM community_members WHERE id = ?").bind("m-a").run();
        expect(
          await instance.db
            .prepare("SELECT token_hash FROM member_sessions WHERE token_hash = ?")
            .bind("tok-cascade")
            .first(),
        ).toBeNull();
      },
    );

    // Tenant B has completely isolated storage
    await runInDurableObject<void, TestAuthDurableObject>(stubB, async (instance) => {
      const count = await instance.db
        .prepare("SELECT COUNT(*) AS cnt FROM community_members")
        .first<{ cnt: number }>();
      expect(count?.cnt).toBe(0);
    });
  });

  it("runs cloudflare-d1, webauthn, totp, oauth, ai-connectors, and federation parity on SQLite DO", async () => {
    const stub = env.AUTH_DO.getByName("full-parity-suite");

    await runInDurableObject<void, TestAuthDurableObject>(stub, async (instance) => {
      const db = instance.db;

      // 1. cloudflare-d1: join, neutral duplicate, verify, password login, reset, deletion
      const joined = await joinMember(
        db,
        {
          email: "founder@example.org",
          password: TEST_PASSWORD,
          displayName: "Founder DO",
          newsletterOptIn: true,
          consentTerms: true,
          consentPrivacy: true,
        },
        { pepper: TEST_PEPPER },
      );
      expect(joined.created).toBe(true);
      if (!joined.created) return;

      const dup = await joinMember(
        db,
        { email: "founder@example.org", displayName: "Should Not Overwrite" },
        { pepper: TEST_PEPPER },
      );
      expect(dup).toEqual({ created: false, neutral: true });

      const verified = await verifyAuthTokenAndCreateSession(db, joined.token, {
        purpose: "verify_email",
      });
      expect(verified.ok).toBe(true);
      const replayVerify = await verifyAuthTokenAndCreateSession(db, joined.token, {
        purpose: "verify_email",
      });
      expect(replayVerify).toEqual({ ok: false, code: "invalid_token" });

      // Clear verify session so reset test checks exactly 2 password sessions
      await db.prepare("DELETE FROM member_sessions WHERE member_id = ?").bind(joined.memberId).run();

      const login1 = await authenticateWithPassword(
        db,
        "founder@example.org",
        TEST_PASSWORD,
        TEST_PEPPER,
      );
      const login2 = await authenticateWithPassword(
        db,
        "founder@example.org",
        TEST_PASSWORD,
        TEST_PEPPER,
      );
      expect(login1.ok && login2.ok).toBe(true);
      if (login1.ok) {
        const read = await readSessionMember(
          db,
          new Request(`${ORIGIN}/api/auth/me`, {
            headers: { Cookie: `cs_session=${login1.sessionToken}` },
          }),
        );
        expect(read?.id).toBe(joined.memberId);
      }

      const resetReq = await requestPasswordReset(db, "founder@example.org");
      expect(resetReq.issued).toBe(true);
      if (!resetReq.issued) return;
      const resetRes = await confirmPasswordReset(
        db,
        resetReq.token,
        TEST_ROTATED_PASSWORD,
        TEST_PEPPER,
      );
      expect(resetRes).toEqual({
        ok: true,
        memberId: joined.memberId,
        sessionsRevoked: 2,
      });

      // 2. webauthn: challenge atomic consumption, passkey CRUD, signCount replay guard
      const challenge = "challenge-do-parity-token-123456";
      await createWebAuthnChallenge(db, {
        challenge,
        memberId: joined.memberId,
        ceremony: "registration",
        rpId: "auth.example.org",
        expectedOrigin: ORIGIN,
        requirePostQuantum: true,
      });
      const consumedChallenge = await consumeWebAuthnChallenge(
        db,
        challenge,
        "registration",
        new Date(),
        joined.memberId,
        { rpId: "auth.example.org", expectedOrigin: ORIGIN },
      );
      expect(consumedChallenge).not.toBeNull();
      expect(await consumeWebAuthnChallenge(db, challenge, "registration")).toBeNull();

      await savePasskey(db, {
        credentialId: "cred-do-1",
        memberId: joined.memberId,
        coseAlg: COSE_ALG_ML_DSA_65,
        publicKeyCose: "cose-key-fixture",
        signCount: 1,
        backupEligible: true,
        backupState: false,
        nickname: "DO PQ Passkey",
      });
      expect((await getPasskeyById(db, "cred-do-1"))?.cose_alg).toBe(COSE_ALG_ML_DSA_65);
      expect(await listMemberPasskeys(db, joined.memberId)).toHaveLength(1);
      expect(await updatePasskeySignCountAtomic(db, "cred-do-1", 5, true)).toBe(true);
      expect(await updatePasskeySignCountAtomic(db, "cred-do-1", 3, true)).toBe(false);
      expect(await deletePasskey(db, joined.memberId, "cred-do-1")).toBe(true);

      // 3. totp: native workerd ML-KEM-768 envelope encryption + recovery codes
      const kem = await generateMlKem768KeyPair(true);
      const enrolled = await enrollMemberTotp(db, {
        memberId: joined.memberId,
        accountName: "founder@example.org",
        issuer: "PQ DO Test",
        recipient: { kid: "do-kem-1", publicKey: kem.publicKey },
      });
      const ts = 1_700_000_000;
      const code1 = (await generateTotpCode(enrolled.secretBase32, { timestampSeconds: ts })).code;
      const confirm = await confirmMemberTotp(db, {
        memberId: joined.memberId,
        code: code1,
        keyring: [{ kid: "do-kem-1", privateKey: kem.privateKey }],
        timestampSeconds: ts,
      });
      expect(confirm.confirmed).toBe(true);
      expect(
        (
          await verifyMemberTotp(db, {
            memberId: joined.memberId,
            code: code1,
            keyring: [{ kid: "do-kem-1", privateKey: kem.privateKey }],
            timestampSeconds: ts,
          })
        ).valid,
      ).toBe(false);

      const recoveryCodes = await replaceMemberRecoveryCodes(db, joined.memberId, TEST_PEPPER, {
        count: 3,
      });
      expect(await countRemainingRecoveryCodes(db, joined.memberId)).toBe(3);
      expect(await redeemMemberRecoveryCode(db, joined.memberId, recoveryCodes[0]!, TEST_PEPPER)).toBe(true);
      expect(await redeemMemberRecoveryCode(db, joined.memberId, recoveryCodes[0]!, TEST_PEPPER)).toBe(false);
      expect(await countRemainingRecoveryCodes(db, joined.memberId)).toBe(2);
      expect(await disableMemberTotp(db, joined.memberId)).toBe(true);

      // 4. oauth: new member, pre-hijacking guard, explicit link, unlink lockout guard
      const unverified = await joinMember(db, { email: "unverified@example.org" });
      expect(unverified.created).toBe(true);
      const blockedPrehijack = await resolveOAuthCallbackIdentity(db, {
        profile: {
          provider: "github",
          subject: "gh-evil-1",
          email: "unverified@example.org",
          emailVerified: true,
          username: "evil",
          displayName: "Evil",
        },
        intent: "login",
      });
      expect(blockedPrehijack).toEqual({ outcome: "error", code: "verify_existing_account" });

      const newOAuth = await resolveOAuthCallbackIdentity(db, {
        profile: {
          provider: "github",
          subject: "gh-new-1",
          email: "oauth-do@example.org",
          emailVerified: true,
          username: "oauthdo",
          displayName: "OAuth DO",
        },
        intent: "signup",
      });
      expect(newOAuth.outcome).toBe("authenticated");
      if (newOAuth.outcome !== "authenticated") return;
      const linked = await resolveOAuthCallbackIdentity(db, {
        profile: {
          provider: "google",
          subject: "goog-1",
          email: "oauth-do@example.org",
          emailVerified: true,
          username: null,
          displayName: "OAuth DO",
        },
        intent: "link",
        linkMemberId: newOAuth.memberId,
      });
      expect(linked.outcome).toBe("linked");
      const identities = await listMemberOAuthIdentities(db, newOAuth.memberId);
      expect(identities).toHaveLength(2);
      const unlinkFirst = await unlinkOAuthIdentity(db, newOAuth.memberId, identities[0]!.id);
      expect(unlinkFirst.ok).toBe(true);

      // Last-factor lockout guard when member has no password and unverified email
      const onlyOAuthMemberId = "m-only-oauth";
      const nowIso = "2026-12-25T12:00:00Z";
      await db.batch([
        db
          .prepare(
            "INSERT INTO community_members (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
          )
          .bind(onlyOAuthMemberId, "only-oauth@example.org", nowIso, nowIso),
        db
          .prepare(
            `INSERT INTO member_oauth_identities
               (id, member_id, provider, provider_subject, email_verified, created_at, updated_at)
             VALUES (?, ?, 'github', 'gh-sole', 0, ?, ?)`,
          )
          .bind("id-sole", onlyOAuthMemberId, nowIso, nowIso),
      ]);
      expect(await unlinkOAuthIdentity(db, onlyOAuthMemberId, "id-sole")).toEqual({
        ok: false,
        code: "last_login_method",
      });

      // 5. ai-connectors: DCR LRU eviction, PKCE S256 code exchange, refresh rotation, pairing code, revoke
      const t0 = new Date("2026-12-25T10:00:00Z");
      const t1 = new Date("2026-12-25T10:01:00Z");
      const t2 = new Date("2026-12-25T10:02:00Z");
      const c1 = await registerDcrClient(
        db,
        { clientName: "Idle Old", redirectUris: ["http://127.0.0.1/cb"] },
        { maxClients: 2, now: t0 },
      );
      const c2 = await registerDcrClient(
        db,
        { clientName: "Active Client", redirectUris: ["http://127.0.0.1/cb"] },
        { maxClients: 2, now: t1 },
      );
      expect(c1.ok && c2.ok).toBe(true);
      if (!c1.ok || !c2.ok) return;

      // c3 evicts Idle Old (exact meta.changes === 1 allows insert)
      const c3 = await registerDcrClient(
        db,
        { clientName: "Newest", redirectUris: ["http://127.0.0.1/cb"] },
        { maxClients: 2, now: t2 },
      );
      expect(c3.ok).toBe(true);
      if (!c3.ok) return;

      const pkce = await createPkce();
      const authCode = await createAuthorizationCode(db, {
        memberId: joined.memberId,
        clientId: c2.client.clientId,
        redirectUri: "http://127.0.0.1/cb",
        codeChallenge: pkce.codeChallenge,
        codeChallengeMethod: "S256",
        scopes: ["mcp:read", "profile:read"],
        now: t2,
      });
      expect(authCode.ok).toBe(true);
      if (!authCode.ok) return;

      const exchanged = await exchangeAuthorizationCode(db, {
        code: authCode.code,
        clientId: c2.client.clientId,
        redirectUri: "http://127.0.0.1/cb",
        codeVerifier: pkce.codeVerifier,
        now: t2,
      });
      expect(exchanged.ok).toBe(true);
      if (!exchanged.ok) return;

      const verifiedToken = await verifyAiConnectorAccessToken(db, exchanged.accessToken, {
        requiredScopes: ["profile:read"],
        now: t2,
      });
      expect(verifiedToken.ok).toBe(true);

      // Downscoped refresh narrows access token scopes while preserving refresh_scopes
      const refreshedNarrow = await refreshAiClientGrant(db, {
        refreshToken: exchanged.refreshToken,
        clientId: c2.client.clientId,
        scopes: ["mcp:read"],
        now: t2,
      });
      expect(refreshedNarrow.ok).toBe(true);
      if (!refreshedNarrow.ok) return;
      expect(refreshedNarrow.scopes).toEqual(["mcp:read"]);
      expect(
        await verifyAiConnectorAccessToken(db, refreshedNarrow.accessToken, {
          requiredScopes: ["profile:read"],
          now: t2,
        }),
      ).toEqual({ ok: false, code: "insufficient_scope", required: ["profile:read"] });

      const refreshedRestored = await refreshAiClientGrant(db, {
        refreshToken: refreshedNarrow.refreshToken,
        clientId: c2.client.clientId,
        scopes: ["mcp:read", "profile:read"],
        now: t2,
      });
      expect(refreshedRestored.ok).toBe(true);
      if (refreshedRestored.ok) {
        expect(refreshedRestored.scopes).toEqual(["mcp:read", "profile:read"]);
      }
      // Replaying rotated refresh token fails
      expect(
        await refreshAiClientGrant(db, {
          refreshToken: exchanged.refreshToken,
          clientId: c2.client.clientId,
          now: t2,
        }),
      ).toEqual({ ok: false, code: "invalid_grant" });

      // Pairing code flow
      const pairing = await createPairingCode(db, {
        memberId: joined.memberId,
        aiClientId: "claude-code",
        scopes: ["profile:read"],
        pepper: TEST_PEPPER,
        now: t2,
      });
      expect(pairing.ok).toBe(true);
      if (!pairing.ok) return;
      const redeemed = await redeemPairingCode(db, {
        pairingCode: pairing.pairingCode,
        aiClientId: "claude-code",
        pepper: TEST_PEPPER,
        now: t2,
      });
      expect(redeemed.ok).toBe(true);

      // Protect c3 with an active grant too -> c4 fails with client_capacity_exceeded
      const c3Auth = await createAuthorizationCode(db, {
        memberId: joined.memberId,
        clientId: c3.client.clientId,
        redirectUri: "http://127.0.0.1/cb",
        codeChallenge: pkce.codeChallenge,
        codeChallengeMethod: "S256",
        scopes: ["profile:read"],
        now: t2,
      });
      expect(c3Auth.ok).toBe(true);
      if (!c3Auth.ok) return;
      const c3Ex = await exchangeAuthorizationCode(db, {
        code: c3Auth.code,
        clientId: c3.client.clientId,
        redirectUri: "http://127.0.0.1/cb",
        codeVerifier: pkce.codeVerifier,
        now: t2,
      });
      expect(c3Ex.ok).toBe(true);
      expect(
        await registerDcrClient(
          db,
          { clientName: "Blocked", redirectUris: ["http://127.0.0.1/cb"] },
          { maxClients: 2, now: t2 },
        ),
      ).toEqual({ ok: false, code: "client_capacity_exceeded" });

      expect(await revokeMemberAiGrant(db, joined.memberId, { revokeAll: true }, t2)).toBe(3);

      // 6. federation: atomic single-use PKCE S256 code store + purgeExpired
      const fedStore = createD1FederationCodeStore(db);
      const rawFedCode = "fed-do-code-1234567890";
      const fedChallenge = pkce.codeChallenge;
      await fedStore.saveCode({
        codeHash: await sha256Hex(rawFedCode),
        memberId: joined.memberId,
        clientId: "fed-client-1",
        redirectUri: "https://companion.example.org/cb",
        codeChallenge: fedChallenge,
        scopes: ["openid", "profile"],
        nonce: "nonce-1",
        authTime: Math.floor(t2.getTime() / 1000),
        expiresAt: new Date(t2.getTime() + 300_000).toISOString(),
        createdAt: t2.toISOString(),
      });
      const consumedFed = await fedStore.consumeCode(rawFedCode, "fed-client-1", t2);
      expect(consumedFed?.memberId).toBe(joined.memberId);
      expect(await fedStore.consumeCode(rawFedCode, "fed-client-1", t2)).toBeNull();

      await fedStore.saveCode({
        codeHash: await sha256Hex("expired-fed-code"),
        memberId: joined.memberId,
        clientId: "fed-client-1",
        redirectUri: "https://companion.example.org/cb",
        codeChallenge: fedChallenge,
        scopes: ["openid"],
        nonce: null,
        authTime: Math.floor(t0.getTime() / 1000),
        expiresAt: t0.toISOString(),
        createdAt: t0.toISOString(),
      });
      expect(await fedStore.purgeExpired(t2)).toBe(1);

      // Suppression-preserving deletion
      await createMemberSession(db, joined.memberId);
      const deleted = await deleteMemberPreservingSuppression(db, joined.memberId, {
        reason: "do_parity_test",
      });
      expect(deleted).toEqual({ deleted: true, suppressed: true });
      expect(await isEmailSuppressed(db, "founder@example.org")).toBe(true);
    });
  });
});

describe("PQ-16 Durable Object alarm() session/nonce sweep (workerd)", () => {
  it("sweeps expired records across all 6 tables, preserves active rows and email_suppressions, and reschedules", async () => {
    const stub = env.AUTH_DO.getByName("pq16-alarm-sweep-periodic");
    const nowMs = Date.now();
    const past = new Date(nowMs - 3_600_000).toISOString();
    const future = new Date(nowMs + 3_600_000).toISOString();

    await runInDurableObject<void, TestAuthDurableObject>(stub, async (instance) => {
      await instance.db.batch([
        instance.db
          .prepare(
            "INSERT INTO community_members (id, email, created_at, updated_at) VALUES ('m-p', 'periodic@example.org', ?, ?)",
          )
          .bind(past, past),
        instance.db
          .prepare(
            "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES ('s-old', 'm-p', ?, ?, ?), ('s-live', 'm-p', ?, ?, ?)",
          )
          .bind(past, past, past, past, future, past),
        instance.db
          .prepare(
            "INSERT INTO member_auth_tokens (token_hash, member_id, purpose, expires_at, consumed_at, created_at) VALUES ('t-old', 'm-p', 'magic_login', ?, NULL, ?), ('t-live', 'm-p', 'magic_login', ?, NULL, ?)",
          )
          .bind(past, past, future, past),
        instance.db
          .prepare(
            "INSERT INTO member_webauthn_challenges (challenge_hash, member_id, ceremony, rp_id, expected_origin, expires_at, consumed_at, created_at) VALUES ('w-old', 'm-p', 'registration', 'auth.example.org', ?, ?, NULL, ?)",
          )
          .bind(ORIGIN, past, past),
        instance.db
          .prepare(
            "INSERT INTO ai_oauth_clients (client_id, client_name, redirect_uris, allowed_scopes, created_at, last_used_at) VALUES ('c-p', 'Client', '[\"http://127.0.0.1/cb\"]', '[\"mcp:read\"]', ?, ?)",
          )
          .bind(past, past),
        instance.db
          .prepare(
            "INSERT INTO ai_oauth_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, expires_at, consumed_at, created_at) VALUES ('a-old', 'm-p', 'c-p', 'http://127.0.0.1/cb', 'ch', 'S256', '[\"mcp:read\"]', ?, NULL, ?)",
          )
          .bind(past, past),
        instance.db
          .prepare(
            "INSERT INTO ai_pairing_codes (code_hash, member_id, ai_client_id, scopes, expires_at, consumed_at, created_at) VALUES ('p-old', 'm-p', 'claude', '[\"mcp:read\"]', ?, ?, ?)",
          )
          .bind(future, past, past),
        instance.db
          .prepare(
            "INSERT INTO federation_auth_codes (code_hash, member_id, client_id, redirect_uri, code_challenge, code_challenge_method, scopes, auth_time, expires_at, consumed_at, created_at) VALUES ('f-old', 'm-p', 'fed', 'https://app.example.org/cb', 'ch', 'S256', '[\"openid\"]', 1, ?, NULL, ?)",
          )
          .bind(past, past),
        instance.db
          .prepare(
            "INSERT INTO email_suppressions (email_sha256, reason, created_at) VALUES ('keep-do-hash', 'opt_out', ?)",
          )
          .bind(past),
      ]);
    });

    const scheduled = await stub.ensureSweepAlarm({
      intervalMs: DEFAULT_AUTH_SWEEP_INTERVAL_MS,
      nowMs,
    });
    expect(scheduled).toEqual({
      scheduled: true,
      alarmAt: nowMs + DEFAULT_AUTH_SWEEP_INTERVAL_MS,
    });
    expect(await stub.getSweepAlarm()).toBe(nowMs + DEFAULT_AUTH_SWEEP_INTERVAL_MS);

    // Non-forced call preserves existing alarm.
    const preserved = await stub.ensureSweepAlarm({ intervalMs: 60_000, nowMs });
    expect(preserved).toEqual({
      scheduled: false,
      alarmAt: nowMs + DEFAULT_AUTH_SWEEP_INTERVAL_MS,
    });

    await stub.configureSweep({ intervalMs: DEFAULT_AUTH_SWEEP_INTERVAL_MS, nowMs });
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    const result = await stub.getLastSweepResult();
    expect(result?.totalDeleted).toBe(6);
    expect(result?.counts).toEqual({
      member_sessions: 1,
      member_auth_tokens: 1,
      member_webauthn_challenges: 1,
      ai_oauth_auth_codes: 1,
      ai_pairing_codes: 1,
      federation_auth_codes: 1,
    });
    expect(result?.nextAlarmAt).toBe(nowMs + DEFAULT_AUTH_SWEEP_INTERVAL_MS);
    expect(await stub.getSweepAlarm()).toBe(nowMs + DEFAULT_AUTH_SWEEP_INTERVAL_MS);

    await runInDurableObject<void, TestAuthDurableObject>(stub, async (instance) => {
      const sessions = await instance.db
        .prepare("SELECT COUNT(*) AS n FROM member_sessions")
        .first<{ n: number }>();
      const tokens = await instance.db
        .prepare("SELECT COUNT(*) AS n FROM member_auth_tokens")
        .first<{ n: number }>();
      const suppressions = await instance.db
        .prepare("SELECT COUNT(*) AS n FROM email_suppressions")
        .first<{ n: number }>();
      expect(sessions?.n).toBe(1);
      expect(tokens?.n).toBe(1);
      expect(suppressions?.n).toBe(1);
    });

    expect(await stub.cancelSweepAlarm()).toBe(true);
    expect(await stub.getSweepAlarm()).toBeNull();
  });

  it("stops rescheduling when rescheduleWhenIdle is false and all sweepable tables are empty", async () => {
    const stub = env.AUTH_DO.getByName("pq16-alarm-sweep-idle");
    const nowMs = Date.now();
    const past = new Date(nowMs - 3_600_000).toISOString();
    const future = new Date(nowMs + 3_600_000).toISOString();
    const afterFutureMs = nowMs + 7_200_000;

    await runInDurableObject<void, TestAuthDurableObject>(stub, async (instance) => {
      await instance.db.batch([
        instance.db
          .prepare(
            "INSERT INTO community_members (id, email, created_at, updated_at) VALUES ('m-i', 'idle@example.org', ?, ?)",
          )
          .bind(past, past),
        instance.db
          .prepare(
            "INSERT INTO member_sessions (token_hash, member_id, created_at, expires_at, last_seen_at) VALUES ('s-i-old', 'm-i', ?, ?, ?), ('s-i-live', 'm-i', ?, ?, ?)",
          )
          .bind(past, past, past, past, future, past),
      ]);
    });

    await stub.configureSweep({
      intervalMs: 60_000,
      rescheduleWhenIdle: false,
      nowMs,
    });
    await stub.ensureSweepAlarm({ intervalMs: 60_000, nowMs });

    // First alarm deletes expired session; active session keeps alarm scheduled.
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const first = await stub.getLastSweepResult();
    expect(first?.totalDeleted).toBe(1);
    expect(first?.hasRemainingRecords).toBe(true);
    expect(first?.nextAlarmAt).toBe(nowMs + 60_000);

    // Advance past active session expiry; second alarm empties all tables and stops.
    await stub.configureSweep({
      intervalMs: 60_000,
      rescheduleWhenIdle: false,
      nowMs: afterFutureMs,
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const second = await stub.getLastSweepResult();
    expect(second?.totalDeleted).toBe(1);
    expect(second?.hasRemainingRecords).toBe(false);
    expect(second?.nextAlarmAt).toBeNull();
    expect(await stub.getSweepAlarm()).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(false);
  });
});
