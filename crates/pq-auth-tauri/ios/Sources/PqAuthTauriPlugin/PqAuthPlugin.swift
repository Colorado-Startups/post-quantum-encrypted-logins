// SPDX-License-Identifier: Apache-2.0
// Tauri Mobile Swift plugin bridging ASWebAuthenticationSession and
// ASAuthorizationController passkey ceremonies via structured JSON callbacks.

import AuthenticationServices
import Foundation
import Tauri

#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

private enum PendingAuthorization {
  case registration(Invoke)
  case assertion(Invoke)
}

@available(iOS 16.0, macOS 13.0, *)
final class PqAuthPlugin: Plugin {
  private var activeWebAuthSession: ASWebAuthenticationSession?
  private var activeAuthorizationController: ASAuthorizationController?
  private var pendingAuthorization: PendingAuthorization?

  @objc public func checkPasskeyAvailability(_ invoke: Invoke) {
    #if os(iOS)
    let platform = "ios"
    #elseif os(macOS)
    let platform = "macos"
    #else
    let platform = "apple"
    #endif
    invoke.resolve(PasskeyAvailabilityResult(available: true, platform: platform))
  }

  @objc public func startWebAuthSession(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(StartWebAuthArgs.self)
    let authorizeUrl: URL
    do {
      authorizeUrl = try PasskeyValidation.validateAuthorizeUrl(args.authorizeUrl)
      try PasskeyValidation.validateCallbackTarget(args)
    } catch {
      invoke.reject("Invalid browser authentication arguments", code: "invalid_config")
      return
    }

    DispatchQueue.main.async { [weak self] in
      guard let self = self else {
        invoke.reject("Auth plugin deallocated", code: "platform_error")
        return
      }
      if self.activeWebAuthSession != nil {
        invoke.reject("A browser authentication session is already active", code: "session_in_progress")
        return
      }

      let completion: (URL?, Error?) -> Void = { [weak self] callbackURL, error in
        DispatchQueue.main.async { [weak self] in
          self?.activeWebAuthSession = nil
        }
        if let error = error as? ASWebAuthenticationSessionError,
           error.code == .canceledLogin {
          invoke.reject("Sign-in cancelled by user", code: "user_cancelled")
          return
        }
        if error != nil {
          invoke.reject("System browser authentication failed", code: "browser_launch_failed")
          return
        }
        guard let callbackURL = callbackURL else {
          invoke.reject("No callback URL returned", code: "malformed_callback")
          return
        }
        invoke.resolve(WebAuthCallbackResult(callbackUrl: callbackURL.absoluteString))
      }

      let session: ASWebAuthenticationSession
      if #available(iOS 17.4, macOS 14.4, *),
         let host = args.callbackHost,
         let path = args.callbackPath {
        session = ASWebAuthenticationSession(
          url: authorizeUrl,
          callback: .https(host: host, path: path),
          completionHandler: completion
        )
      } else if let scheme = args.callbackUrlScheme {
        session = ASWebAuthenticationSession(
          url: authorizeUrl,
          callbackURLScheme: scheme,
          completionHandler: completion
        )
      } else {
        invoke.reject(
          "Universal Links callback requires iOS 17.4+ or macOS 14.4+",
          code: "not_supported"
        )
        return
      }

      session.presentationContextProvider = self
      session.prefersEphemeralWebBrowserSession = args.prefersEphemeralWebBrowserSession ?? false
      self.activeWebAuthSession = session

      if !session.start() {
        self.activeWebAuthSession = nil
        invoke.reject("Failed to start ASWebAuthenticationSession", code: "browser_launch_failed")
      }
    }
  }

  @objc public func registerPasskey(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(PublicKeyCredentialCreationOptionsDto.self)
    let validated: (challenge: Data, userId: Data, excludedCredentialIds: [Data])
    do {
      validated = try PasskeyValidation.validateCreationOptions(args)
    } catch {
      invoke.reject("Invalid passkey registration options", code: "invalid_options")
      return
    }
    guard PasskeyValidation.supportsPlatformRegistrationAlgorithms(args.pubKeyCredParams) else {
      invoke.reject(
        "Apple platform passkeys do not support any requested COSE algorithm",
        code: "not_supported"
      )
      return
    }

    DispatchQueue.main.async { [weak self] in
      guard let self = self else {
        invoke.reject("Auth plugin deallocated", code: "platform_error")
        return
      }
      if self.pendingAuthorization != nil {
        invoke.reject("A passkey ceremony is already active", code: "session_in_progress")
        return
      }

      let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
        relyingPartyIdentifier: args.rp.id
      )
      let request = provider.createCredentialRegistrationRequest(
        challenge: validated.challenge,
        name: args.user.name,
        userID: validated.userId
      )
      request.userVerificationPreference = Self.mapUserVerification(
        args.authenticatorSelection.userVerification
      )
      if #available(iOS 17.4, macOS 14.4, *) {
        request.attestationPreference = .none
        if !validated.excludedCredentialIds.isEmpty {
          request.excludedCredentials = validated.excludedCredentialIds.map { idData in
            ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: idData)
          }
        }
      } else if !validated.excludedCredentialIds.isEmpty {
        invoke.reject(
          "excludeCredentials requires iOS 17.4+ or macOS 14.4+",
          code: "not_supported"
        )
        return
      }

      let controller = ASAuthorizationController(authorizationRequests: [request])
      controller.delegate = self
      controller.presentationContextProvider = self
      self.pendingAuthorization = .registration(invoke)
      self.activeAuthorizationController = controller
      controller.performRequests()
    }
  }

  @objc public func authenticatePasskey(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(PublicKeyCredentialRequestOptionsDto.self)
    let validated: (challenge: Data, allowedCredentialIds: [Data])
    do {
      validated = try PasskeyValidation.validateRequestOptions(args)
    } catch {
      invoke.reject("Invalid passkey authentication options", code: "invalid_options")
      return
    }

    DispatchQueue.main.async { [weak self] in
      guard let self = self else {
        invoke.reject("Auth plugin deallocated", code: "platform_error")
        return
      }
      if self.pendingAuthorization != nil {
        invoke.reject("A passkey ceremony is already active", code: "session_in_progress")
        return
      }

      let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
        relyingPartyIdentifier: args.rpId
      )
      let request = provider.createCredentialAssertionRequest(challenge: validated.challenge)
      request.userVerificationPreference = Self.mapUserVerification(args.userVerification)
      if !validated.allowedCredentialIds.isEmpty {
        request.allowedCredentials = validated.allowedCredentialIds.map { idData in
          ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: idData)
        }
      }

      let controller = ASAuthorizationController(authorizationRequests: [request])
      controller.delegate = self
      controller.presentationContextProvider = self
      self.pendingAuthorization = .assertion(invoke)
      self.activeAuthorizationController = controller
      controller.performRequests()
    }
  }

  private static func mapUserVerification(
    _ value: String
  ) -> ASAuthorizationPublicKeyCredentialUserVerificationPreference {
    switch value {
    case "required":
      return .required
    case "discouraged":
      return .discouraged
    default:
      return .preferred
    }
  }

  private func clearPendingAuthorization() -> PendingAuthorization? {
    let pending = pendingAuthorization
    pendingAuthorization = nil
    activeAuthorizationController = nil
    return pending
  }

  private func activePresentationAnchor() -> ASPresentationAnchor {
    #if canImport(UIKit)
    if let anchor = manager.viewController?.viewIfLoaded?.window {
      return anchor
    }
    return UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .flatMap { $0.windows }
      .first { $0.isKeyWindow } ?? UIWindow()
    #elseif canImport(AppKit)
    return NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first ?? NSWindow()
    #endif
  }
}

@available(iOS 16.0, macOS 13.0, *)
extension PqAuthPlugin: ASWebAuthenticationPresentationContextProviding {
  public func presentationAnchor(
    for session: ASWebAuthenticationSession
  ) -> ASPresentationAnchor {
    activePresentationAnchor()
  }
}

@available(iOS 16.0, macOS 13.0, *)
extension PqAuthPlugin: ASAuthorizationControllerPresentationContextProviding {
  public func presentationAnchor(
    for controller: ASAuthorizationController
  ) -> ASPresentationAnchor {
    activePresentationAnchor()
  }
}

@available(iOS 16.0, macOS 13.0, *)
extension PqAuthPlugin: ASAuthorizationControllerDelegate {
  public func authorizationController(
    controller: ASAuthorizationController,
    didCompleteWithAuthorization authorization: ASAuthorization
  ) {
    DispatchQueue.main.async { [weak self] in
      guard let self = self, let pending = self.clearPendingAuthorization() else {
        return
      }
      switch pending {
      case .registration(let invoke):
        guard let credential = authorization.credential
                as? ASAuthorizationPlatformPublicKeyCredentialRegistration,
              let rawAttestationObject = credential.rawAttestationObject
        else {
          invoke.reject("Missing platform passkey registration attestation", code: "invalid_response")
          return
        }
        let id = credential.credentialID.base64UrlEncodedString()
        let payload = RegistrationResponsePayloadDto(
          clientDataJSON: credential.rawClientDataJSON.base64UrlEncodedString(),
          attestationObject: rawAttestationObject.base64UrlEncodedString(),
          transports: ["internal"]
        )
        invoke.resolve(RegistrationResponseDto(id: id, rawId: id, type: "public-key", response: payload))

      case .assertion(let invoke):
        guard let credential = authorization.credential
                as? ASAuthorizationPlatformPublicKeyCredentialAssertion
        else {
          invoke.reject("Missing platform passkey assertion", code: "invalid_response")
          return
        }
        let id = credential.credentialID.base64UrlEncodedString()
        let userHandle = credential.userID.isEmpty ? nil : credential.userID.base64UrlEncodedString()
        let payload = AuthenticationResponsePayloadDto(
          clientDataJSON: credential.rawClientDataJSON.base64UrlEncodedString(),
          authenticatorData: credential.rawAuthenticatorData.base64UrlEncodedString(),
          signature: credential.signature.base64UrlEncodedString(),
          userHandle: userHandle
        )
        invoke.resolve(AuthenticationResponseDto(id: id, rawId: id, type: "public-key", response: payload))
      }
    }
  }

  public func authorizationController(
    controller: ASAuthorizationController,
    didCompleteWithError error: Error
  ) {
    DispatchQueue.main.async { [weak self] in
      guard let self = self, let pending = self.clearPendingAuthorization() else {
        return
      }
      let invoke: Invoke
      switch pending {
      case .registration(let inv), .assertion(let inv):
        invoke = inv
      }

      if let authError = error as? ASAuthorizationError {
        switch authError.code {
        case .canceled:
          invoke.reject("Passkey ceremony cancelled by user", code: "user_cancelled")
          return
        case .matchedExcludedCredential:
          invoke.reject("Passkey credential already registered", code: "duplicate_credential")
          return
        case .notHandled, .unknown:
          // Note: Apple also reports .notHandled/.unknown when the `webcredentials:`
          // associated-domains entitlement is missing or unverified for the RP ID.
          invoke.reject("No matching passkey credential found", code: "no_matching_credential")
          return
        default:
          break
        }
      }
      invoke.reject("Platform passkey ceremony failed", code: "platform_error")
    }
  }
}

@_cdecl("init_plugin_pq_auth_tauri")
func initPlugin() -> Plugin {
  if #available(iOS 16.0, macOS 13.0, *) {
    return PqAuthPlugin()
  }
  fatalError("pq-auth-tauri requires iOS 16.0+ or macOS 13.0+")
}
