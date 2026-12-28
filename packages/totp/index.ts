export {
  base32Decode,
  base32Encode,
  buildOtpAuthUri,
  computeTotpStep,
  generateTotpCode,
  generateTotpSecret,
  verifyTotpCode,
  type TotpAlgorithm,
} from "./totp.js";

export {
  buildTotpAad,
  enrollEncryptedTotp,
  rotateEncryptedTotp,
  verifyEncryptedTotp,
} from "./encrypted-totp.js";

export {
  generateRecoveryCodes,
  hashRecoveryCode,
  normalizeRecoveryCode,
} from "./recovery-codes.js";

export {
  confirmMemberTotp,
  confirmPendingMemberTotpWithRecoveryCodes,
  countRemainingRecoveryCodes,
  disableMemberTotp,
  disableMemberTotpWithLockoutGuard,
  enrollMemberTotp,
  redeemMemberRecoveryCode,
  replaceMemberRecoveryCodes,
  replaceVerifiedMemberRecoveryCodes,
  rotateMemberTotpEnvelope,
  verifyMemberTotp,
  type TotpFactorRow,
  type TotpLockoutFallbackOptions,
} from "./store.js";

export {
  DEFAULT_TOTP_ROTATION_BATCH_SIZE,
  MAX_TOTP_ROTATION_BATCH_SIZE,
  rotateTotpEnvelopesBatch,
  type RotateTotpEnvelopeFailure,
  type RotateTotpEnvelopeFailureReason,
  type RotateTotpEnvelopesBatchOptions,
  type RotateTotpEnvelopesBatchResult,
} from "./rotation.js";

export { createTotpHandlers, type TotpHandlerOptions } from "./handlers.js";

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
} from "../cloudflare-d1/step-up.js";
