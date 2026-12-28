// SPDX-License-Identifier: Apache-2.0
// Pure Foundation DTO models and validation matching packages/webauthn/ceremony.ts
// and crates/pq-auth-native/src/passkey.rs.

import Foundation

public enum PasskeyModelError: Error, Equatable {
  case invalidBase64Url(String)
  case invalidAuthorizeUrl(String)
  case invalidCallbackTarget(String)
  case invalidOptions(String)
}

public extension Data {
  /// Encodes raw bytes as canonical unpadded RFC 4648 base64url.
  func base64UrlEncodedString() -> String {
    base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  /// Decodes canonical unpadded RFC 4648 base64url bytes, rejecting padding
  /// and non-URL-safe characters.
  init?(base64UrlEncoded value: String) {
    guard !value.isEmpty else {
      return nil
    }
    let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    guard value.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
      return nil
    }
    let remainder = value.count % 4
    guard remainder != 1 else {
      return nil
    }
    var padded = value
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    if remainder == 2 {
      padded.append("==")
    } else if remainder == 3 {
      padded.append("=")
    }
    guard let decoded = Data(base64Encoded: padded) else {
      return nil
    }
    guard decoded.base64UrlEncodedString() == value else {
      return nil
    }
    self = decoded
  }
}

public struct StartWebAuthArgs: Codable, Equatable {
  public let authorizeUrl: String
  public let callbackHost: String?
  public let callbackPath: String?
  public let callbackUrlScheme: String?
  public let prefersEphemeralWebBrowserSession: Bool?

  public init(
    authorizeUrl: String,
    callbackHost: String? = nil,
    callbackPath: String? = nil,
    callbackUrlScheme: String? = nil,
    prefersEphemeralWebBrowserSession: Bool? = false
  ) {
    self.authorizeUrl = authorizeUrl
    self.callbackHost = callbackHost
    self.callbackPath = callbackPath
    self.callbackUrlScheme = callbackUrlScheme
    self.prefersEphemeralWebBrowserSession = prefersEphemeralWebBrowserSession
  }
}

public struct WebAuthCallbackResult: Codable, Equatable {
  public let callbackUrl: String

  public init(callbackUrl: String) {
    self.callbackUrl = callbackUrl
  }
}

public struct PasskeyAvailabilityResult: Codable, Equatable {
  public let available: Bool
  public let platform: String

  public init(available: Bool, platform: String) {
    self.available = available
    self.platform = platform
  }
}

public struct PubKeyCredParamDto: Codable, Equatable {
  public let type: String
  public let alg: Int32
}

public struct PublicKeyCredentialRpEntityDto: Codable, Equatable {
  public let id: String
  public let name: String
}

public struct PublicKeyCredentialUserEntityDto: Codable, Equatable {
  public let id: String
  public let name: String
  public let displayName: String
}

public struct AuthenticatorSelectionDto: Codable, Equatable {
  public let residentKey: String
  public let requireResidentKey: Bool
  public let userVerification: String
}

public struct PublicKeyCredentialDescriptorDto: Codable, Equatable {
  public let type: String
  public let id: String
  public let transports: [String]?
}

public struct PublicKeyCredentialCreationOptionsDto: Codable, Equatable {
  public let challenge: String
  public let rp: PublicKeyCredentialRpEntityDto
  public let user: PublicKeyCredentialUserEntityDto
  public let pubKeyCredParams: [PubKeyCredParamDto]
  public let timeout: UInt64
  public let attestation: String
  public let authenticatorSelection: AuthenticatorSelectionDto
  public let excludeCredentials: [PublicKeyCredentialDescriptorDto]?
}

public struct PublicKeyCredentialRequestOptionsDto: Codable, Equatable {
  public let challenge: String
  public let rpId: String
  public let timeout: UInt64
  public let userVerification: String
  public let allowCredentials: [PublicKeyCredentialDescriptorDto]?
}

public struct RegistrationResponsePayloadDto: Codable, Equatable {
  public let clientDataJSON: String
  public let attestationObject: String
  public let transports: [String]?

  public init(
    clientDataJSON: String,
    attestationObject: String,
    transports: [String]? = ["internal"]
  ) {
    self.clientDataJSON = clientDataJSON
    self.attestationObject = attestationObject
    self.transports = transports
  }
}

public struct RegistrationResponseDto: Codable, Equatable {
  public let id: String
  public let rawId: String?
  public let type: String
  public let response: RegistrationResponsePayloadDto

  public init(
    id: String,
    rawId: String? = nil,
    type: String = "public-key",
    response: RegistrationResponsePayloadDto
  ) {
    self.id = id
    self.rawId = rawId ?? id
    self.type = type
    self.response = response
  }
}

public struct AuthenticationResponsePayloadDto: Codable, Equatable {
  public let clientDataJSON: String
  public let authenticatorData: String
  public let signature: String
  public let userHandle: String?

  public init(
    clientDataJSON: String,
    authenticatorData: String,
    signature: String,
    userHandle: String? = nil
  ) {
    self.clientDataJSON = clientDataJSON
    self.authenticatorData = authenticatorData
    self.signature = signature
    self.userHandle = userHandle
  }
}

public struct AuthenticationResponseDto: Codable, Equatable {
  public let id: String
  public let rawId: String?
  public let type: String
  public let response: AuthenticationResponsePayloadDto

  public init(
    id: String,
    rawId: String? = nil,
    type: String = "public-key",
    response: AuthenticationResponsePayloadDto
  ) {
    self.id = id
    self.rawId = rawId ?? id
    self.type = type
    self.response = response
  }
}

public enum PasskeyValidation {
  private static let reservedSchemes: Set<String> = [
    "http", "https", "ws", "wss", "ftp", "file", "data",
    "javascript", "vbscript", "about", "blob", "mailto", "tel",
  ]

  public static func isValidPrivateUseScheme(_ scheme: String) -> Bool {
    guard !scheme.isEmpty, scheme.count <= 128, scheme.contains(".") else {
      return false
    }
    guard !reservedSchemes.contains(scheme) else {
      return false
    }
    guard !scheme.hasPrefix("."), !scheme.hasSuffix("."), !scheme.contains("..") else {
      return false
    }
    guard let first = scheme.unicodeScalars.first, first.value >= 97 && first.value <= 122 else {
      return false
    }
    let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-")
    return scheme.unicodeScalars.allSatisfy { allowed.contains($0) }
  }

  public static func validateAuthorizeUrl(_ raw: String) throws -> URL {
    guard !raw.isEmpty, raw.count <= 4096, !raw.contains("#") else {
      throw PasskeyModelError.invalidAuthorizeUrl("invalid_authorize_url")
    }
    guard let url = URL(string: raw),
          let scheme = url.scheme?.lowercased(),
          scheme == "https",
          let host = url.host,
          !host.isEmpty,
          url.user == nil,
          url.password == nil
    else {
      throw PasskeyModelError.invalidAuthorizeUrl("authorize_url_must_be_https")
    }
    return url
  }

  public static func validateCallbackTarget(_ args: StartWebAuthArgs) throws {
    let hasHttps = args.callbackHost != nil && args.callbackPath != nil
    let hasScheme = args.callbackUrlScheme != nil
    guard hasHttps || hasScheme else {
      throw PasskeyModelError.invalidCallbackTarget("missing_callback_target")
    }
    if let host = args.callbackHost {
      guard !host.isEmpty, !host.contains("/"), !host.contains("*"), !host.contains(":") else {
        throw PasskeyModelError.invalidCallbackTarget("invalid_callback_host")
      }
    }
    if let path = args.callbackPath {
      guard !path.isEmpty, path.hasPrefix("/"), !path.contains("?"), !path.contains("#") else {
        throw PasskeyModelError.invalidCallbackTarget("invalid_callback_path")
      }
    }
    if let scheme = args.callbackUrlScheme {
      guard isValidPrivateUseScheme(scheme) else {
        throw PasskeyModelError.invalidCallbackTarget("invalid_callback_scheme")
      }
    }
  }

  public static let supportedApplePlatformCoseAlgs: Set<Int32> = [-7]
  private static let allowedUserVerificationValues: Set<String> = [
    "required", "preferred", "discouraged",
  ]

  public static func supportsPlatformRegistrationAlgorithms(_ params: [PubKeyCredParamDto]) -> Bool {
    params.contains { param in
      param.type == "public-key" && supportedApplePlatformCoseAlgs.contains(param.alg)
    }
  }

  public static func isValidRpId(_ rpId: String) -> Bool {
    guard !rpId.isEmpty, rpId.count <= 253 else {
      return false
    }
    guard !rpId.hasPrefix("."), !rpId.hasSuffix(".") else {
      return false
    }
    let allowedChars = CharacterSet(
      charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-"
    )
    guard rpId.unicodeScalars.allSatisfy({ allowedChars.contains($0) }) else {
      return false
    }
    for label in rpId.split(separator: ".", omittingEmptySubsequences: false) {
      guard !label.isEmpty, label.count <= 63, !label.hasPrefix("-"), !label.hasSuffix("-") else {
        return false
      }
    }
    return true
  }

  public static func validateCreationOptions(
    _ options: PublicKeyCredentialCreationOptionsDto
  ) throws -> (challenge: Data, userId: Data, excludedCredentialIds: [Data]) {
    guard isValidRpId(options.rp.id) else {
      throw PasskeyModelError.invalidOptions("invalid_rp_id")
    }
    guard options.timeout > 0 && options.timeout <= 600_000 else {
      throw PasskeyModelError.invalidOptions("invalid_timeout")
    }
    guard options.attestation == "none" else {
      throw PasskeyModelError.invalidOptions("invalid_attestation")
    }
    guard allowedUserVerificationValues.contains(options.authenticatorSelection.userVerification) else {
      throw PasskeyModelError.invalidOptions("invalid_user_verification")
    }
    guard !options.pubKeyCredParams.isEmpty else {
      throw PasskeyModelError.invalidOptions("empty_pub_key_cred_params")
    }
    for param in options.pubKeyCredParams {
      guard param.type == "public-key" else {
        throw PasskeyModelError.invalidOptions("invalid_pub_key_cred_param_type")
      }
    }
    guard let challenge = Data(base64UrlEncoded: options.challenge) else {
      throw PasskeyModelError.invalidBase64Url("invalid_challenge")
    }
    guard let userId = Data(base64UrlEncoded: options.user.id), userId.count <= 64 else {
      throw PasskeyModelError.invalidOptions("invalid_user_id")
    }
    var excludedIds: [Data] = []
    if let excluded = options.excludeCredentials {
      guard excluded.count <= 64 else {
        throw PasskeyModelError.invalidOptions("too_many_excluded_credentials")
      }
      for descriptor in excluded {
        guard descriptor.type == "public-key",
              let idData = Data(base64UrlEncoded: descriptor.id)
        else {
          throw PasskeyModelError.invalidOptions("invalid_excluded_credential")
        }
        excludedIds.append(idData)
      }
    }
    return (challenge, userId, excludedIds)
  }

  public static func validateRequestOptions(
    _ options: PublicKeyCredentialRequestOptionsDto
  ) throws -> (challenge: Data, allowedCredentialIds: [Data]) {
    guard isValidRpId(options.rpId) else {
      throw PasskeyModelError.invalidOptions("invalid_rp_id")
    }
    guard options.timeout > 0 && options.timeout <= 600_000 else {
      throw PasskeyModelError.invalidOptions("invalid_timeout")
    }
    guard allowedUserVerificationValues.contains(options.userVerification) else {
      throw PasskeyModelError.invalidOptions("invalid_user_verification")
    }
    guard let challenge = Data(base64UrlEncoded: options.challenge) else {
      throw PasskeyModelError.invalidBase64Url("invalid_challenge")
    }
    var allowedIds: [Data] = []
    if let allowed = options.allowCredentials {
      guard allowed.count <= 64 else {
        throw PasskeyModelError.invalidOptions("too_many_allowed_credentials")
      }
      for descriptor in allowed {
        guard descriptor.type == "public-key",
              let idData = Data(base64UrlEncoded: descriptor.id)
        else {
          throw PasskeyModelError.invalidOptions("invalid_allowed_credential")
        }
        allowedIds.append(idData)
      }
    }
    return (challenge, allowedIds)
  }
}
