export { decodeCbor, decodeCborPrefix, encodeCbor, type CborDecodeOptions, type CborValue } from "./cbor.js";

export {
  COSE_ALG_EDDSA,
  COSE_ALG_ES256,
  COSE_ALG_ML_DSA_44,
  COSE_ALG_ML_DSA_65,
  COSE_ALG_ML_DSA_87,
  COSE_CRV_ED25519,
  COSE_CRV_P256,
  COSE_KTY_AKP,
  COSE_KTY_EC2,
  COSE_KTY_OKP,
  DEFAULT_PUB_KEY_CRED_PARAMS,
  ML_DSA_PUBLIC_KEY_LENGTHS,
  ML_DSA_WEBCRYPTO_NAMES,
  POST_QUANTUM_ONLY_PUB_KEY_CRED_PARAMS,
  derEcdsaSigToP1363,
  encodeCosePublicKey,
  importCosePublicKey,
  isPostQuantumCoseAlg,
  isSupportedCoseAlg,
  parseCosePublicKey,
  verifyCoseSignature,
  type ParsedCosePublicKey,
  type PostQuantumCoseAlg,
  type PubKeyCredParam,
  type SupportedCoseAlg,
} from "./cose.js";

export {
  createAuthenticationOptions,
  createRegistrationOptions,
  generateWebAuthnChallenge,
  parseAuthenticatorData,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJson,
  type ParsedAuthenticatorData,
  type PublicKeyCredentialCreationOptionsJson,
  type PublicKeyCredentialRequestOptionsJson,
  type RegistrationResponseJson,
  type VerifyAuthenticationResult,
  type VerifyRegistrationResult,
} from "./ceremony.js";

export {
  DEFAULT_CHALLENGE_TTL_SECONDS,
  MFA_D1_TABLES,
  MFA_SCHEMA_STATEMENTS,
  consumeWebAuthnChallenge,
  createWebAuthnChallenge,
  deletePasskey,
  getPasskeyById,
  listMemberPasskeys,
  savePasskey,
  updatePasskeySignCountAtomic,
  type MfaD1Table,
  type PasskeyRow,
  type WebAuthnChallengeRow,
} from "./store.js";

export { createWebAuthnHandlers, type WebAuthnHandlerOptions } from "./handlers.js";
