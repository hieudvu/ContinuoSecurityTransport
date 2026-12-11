import CryptoKit
import Foundation

// Session proof and resume MAC (wire spec §3.1) and the call request's authentication (wire spec §4).

public enum AnywherePurpose: UInt8, Sendable, Equatable {
    case openSession = 1
    // 2 is reserved for a later password fill and is refused, like every value not listed here.

    public init(wire: UInt8) throws {
        guard let purpose = AnywherePurpose(rawValue: wire) else {
            throw AnywhereWireError.unknownValue(field: "purpose", value: wire)
        }
        self = purpose
    }
}

/// What the viewer's session key signs to open a session: the host's challenge, the TLS exporter of this exact QUIC
/// connection, and the host it believes it is talking to. A proof lifted from any other connection fails, because the
/// exporter differs.
public struct AnywhereProofInput: Sendable, Equatable {
    public let purpose: AnywherePurpose
    public let challenge: [UInt8]
    public let exporter: [UInt8]
    public let hostFingerprint: [UInt8]

    public init(purpose: AnywherePurpose, challenge: [UInt8], exporter: [UInt8], hostFingerprint: [UInt8]) throws {
        try AnywhereWire.requireLength(challenge, AnywhereWire.challengeLength, "challenge")
        try AnywhereWire.requireLength(exporter, AnywhereWire.exporterLength, "exporter")
        try AnywhereWire.requireLength(hostFingerprint, AnywhereWire.fingerprintLength, "hostFingerprint")
        self.purpose = purpose
        self.challenge = challenge
        self.exporter = exporter
        self.hostFingerprint = hostFingerprint
    }

    public func signedBytes() -> [UInt8] {
        AnywhereWire.labelled(.proof, [purpose.rawValue] + challenge + exporter + hostFingerprint)
    }

    var resumeMessage: [UInt8] {
        AnywhereWire.labelled(.resume, challenge + exporter + hostFingerprint)
    }
}

public enum AnywhereProof {
    public static func sign(_ input: AnywhereProofInput, signer: any AnywhereSigner,
                            authentication: (any AnywhereAuthentication)?) async throws -> [UInt8] {
        try await AnywhereWire.sign(input.signedBytes(), signer: signer, authentication: authentication)
    }

    public static func verify(_ input: AnywhereProofInput, signature: [UInt8], sessionKey: P256.Signing.PublicKey) -> Bool {
        AnywhereWire.isValid(signature: signature, over: input.signedBytes(), key: sessionKey)
    }

    /// `HMAC-SHA256(resumeSecret, "continuo-anywhere-resume-v1" ‖ 0x00 ‖ challenge ‖ exporter ‖ hostFp)`.
    public static func resumeMAC(_ input: AnywhereProofInput, secret: SymmetricKey) -> [UInt8] {
        AnywhereWire.mac(input.resumeMessage, secret: secret)
    }

    /// Constant-time comparison.
    public static func verifyResumeMAC(_ mac: [UInt8], input: AnywhereProofInput, secret: SymmetricKey) -> Bool {
        AnywhereWire.isValid(mac: mac, over: input.resumeMessage, secret: secret)
    }
}

/// Authentication of a `callRequest` body (wire spec §4). The caller passes every body byte that precedes `auth`; the
/// message layout itself is a codec concern outside this module.
public enum AnywhereCallAuth {
    /// Method 1: the viewer's session key over `"continuo-anywhere-call-v1" ‖ 0x00 ‖ body`.
    public static func signTouch(bodyBeforeAuth: [UInt8], sessionSigner: any AnywhereSigner,
                                 authentication: (any AnywhereAuthentication)?) async throws -> [UInt8] {
        try await AnywhereWire.sign(AnywhereWire.labelled(.call, bodyBeforeAuth), signer: sessionSigner,
                                    authentication: authentication)
    }

    public static func verifyTouch(bodyBeforeAuth: [UInt8], signature: [UInt8], sessionKey: P256.Signing.PublicKey) -> Bool {
        AnywhereWire.isValid(signature: signature, over: AnywhereWire.labelled(.call, bodyBeforeAuth), key: sessionKey)
    }

    /// Method 2: `HMAC-SHA256(resumeSecret, "continuo-anywhere-recall-v1" ‖ 0x00 ‖ body)`.
    public static func resumeMAC(bodyBeforeAuth: [UInt8], secret: SymmetricKey) -> [UInt8] {
        AnywhereWire.mac(AnywhereWire.labelled(.recall, bodyBeforeAuth), secret: secret)
    }

    public static func verifyResumeMAC(_ mac: [UInt8], bodyBeforeAuth: [UInt8], secret: SymmetricKey) -> Bool {
        AnywhereWire.isValid(mac: mac, over: AnywhereWire.labelled(.recall, bodyBeforeAuth), secret: secret)
    }
}

/// Key derivations (wire spec §2).
public enum AnywhereKeyDerivation {
    /// `HKDF-SHA256(ECDH, salt = "continuo-anywhere-pair-v1" ‖ 0x00, info = min(fpA,fpB) ‖ max(fpA,fpB), 32)`. Both Macs
    /// get the same key whichever order they pass the fingerprints in.
    public static func pairwiseKey(sharedSecret: SharedSecret, fingerprintA: [UInt8], fingerprintB: [UInt8]) -> SymmetricKey {
        let (low, high) = fingerprintA.lexicographicallyPrecedes(fingerprintB)
            ? (fingerprintA, fingerprintB) : (fingerprintB, fingerprintA)
        return sharedSecret.hkdfDerivedSymmetricKey(using: SHA256.self,
                                                    salt: AnywhereWire.labelled(.pair, []),
                                                    sharedInfo: low + high,
                                                    outputByteCount: 32)
    }

    /// `HKDF-SHA256(pairwise key, salt = callID, info = "continuo-anywhere-ice-v1" ‖ 0x00, 32)`.
    public static func iceCheckKey(pairwiseKey: SymmetricKey, callID: [UInt8]) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: pairwiseKey, salt: callID,
                               info: AnywhereWire.labelled(.ice, []), outputByteCount: 32)
    }
}
