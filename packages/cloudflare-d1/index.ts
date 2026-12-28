export {
  DUMMY_PASSWORD_HASH,
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  PASSWORD_HASH_ALG,
  PASSWORD_HASH_VERSION,
  PBKDF2_HASH_BITS,
  PBKDF2_HASH_BYTES,
  PBKDF2_ITERATIONS,
  PBKDF2_SALT_BYTES,
  hashPassword,
  isValidPassword,
  verifyPassword,
} from "./password.js";

export {
  CORE_D1_AUTH_SCHEMA_STATEMENTS,
  assertCompatibleAuthTable,
  isIsolatedTenantTable,
} from "./schema.js";

export {
  AUTH_TOKEN_TTL_SECONDS,
  DEFAULT_CONSENT_VERSION,
  MAX_AUTH_JSON_BYTES,
  SESSION_TTL_SECONDS,
  buildClearSessionCookieHeaders,
  buildRateLimitKey,
  buildSessionCookieHeaders,
  checkSameOriginCsrf,
  createMemoryRateLimiter,
  generateOpaqueToken,
  isRateLimited,
  isSafeHttpUrl,
  isValidEmail,
  jsonResponse,
  jsonWithCookies,
  normalizeEmail,
  readBodyCapped,
  readCookie,
  readJsonBodyCapped,
  sha256Hex,
  singleLine,
  type CookieOptions,
} from "./security.js";

export {
  hashEmailForSuppression,
  isEmailSuppressed,
  recordEmailSuppression,
} from "./suppression.js";

export {
  MAX_JOIN_QUESTS,
  authenticateWithPassword,
  confirmPasswordReset,
  consumeAuthToken,
  createAuthToken,
  createMemberSession,
  deleteMemberPreservingSuppression,
  joinMember,
  purgeExpiredMemberSessions,
  readSessionMember,
  requestMagicLink,
  requestPasswordReset,
  revokeAllMemberSessions,
  revokeMemberSession,
  toSafeMember,
  verifyAuthTokenAndCreateSession,
} from "./store.js";

export { createD1AuthHandlers } from "./handlers.js";

export {
  createAccountLifecycleHandlers,
  deleteMemberAccount,
  exportMemberData,
  pruneExpiredAuthRecords,
  type AccountLifecycleHandlerOptions,
  type DeleteMemberAccountOptions,
  type DeleteMemberAccountResult,
  type ExportMemberDataOptions,
  type MemberDataExport,
  type PruneExpiredAuthRecordsCounts,
  type PruneExpiredAuthRecordsResult,
} from "./lifecycle.js";

export {
  DEFAULT_STEP_UP_CLOCK_SKEW_SECONDS,
  DEFAULT_STEP_UP_MAX_AGE_SECONDS,
  MAX_STEP_UP_MAX_AGE_SECONDS,
  MIN_STEP_UP_MAX_AGE_SECONDS,
  STEP_UP_HEADER,
  STEP_UP_METHODS,
  STEP_UP_TOKEN_PURPOSE,
  issueStepUpToken,
  requireStepUp,
  verifyStepUpToken,
  type IssueStepUpTokenInput,
  type IssueStepUpTokenOptions,
  type RequireStepUpOptions,
  type RequireStepUpResult,
  type StepUpErrorCode,
  type StepUpMethod,
  type StepUpTokenClaims,
  type VerifyStepUpTokenOptions,
  type VerifyStepUpTokenResult,
} from "./step-up.js";

export type {
  AuthEmailDispatch,
  AuthTokenPurpose,
  D1AuthEnv,
  D1AuthHandlerOptions,
  D1LikeDatabase,
  D1LikeMeta,
  D1LikePreparedStatement,
  D1LikeResult,
  ExecutionContextLike,
  JoinMemberInput,
  JoinMemberResult,
  MemberRow,
  RateLimitBinding,
  SafeMember,
  SessionMember,
} from "./types.js";
