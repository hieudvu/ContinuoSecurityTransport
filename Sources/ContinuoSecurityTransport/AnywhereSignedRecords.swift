import CryptoKit
import Foundation

// Key announce (wire spec §3.2), call ticket (§3.4) and server revocation (§3.3).

public enum AnywhereSessionKeyKind: UInt8, Sendable, Equatable {
    /// This Mac only hosts; its announce carries no session key.
    case none = 0
    case touchID = 1
    case passwordOnly = 2

    public init(wire: UInt8) throws {
        guard let kind = AnywhereSessionKeyKind(rawValue: wire) else {
            throw AnywhereWireError.unknownValue(field: "sessionKind", value: wire)
        }
        self = kind
    }
}

/// A Mac's Anywhere public keys, signed by its device key and sent only over a pinned LAN session (tag 83).
public struct AnywhereKeyAnnounce: Sendable, Equatable {
    public static let version: UInt8 = 1

    public let senderFingerprint: [UInt8]
    public let devicePublicKey: [UInt8]
    public let keyAgreementPublicKey: [UInt8]
    public let sessionKind: AnywhereSessionKeyKind
    public let sessionPublicKey: [UInt8]?
    public let issuedAt: UInt64
    public let signature: [UInt8]
    public let deviceID: AnywhereDeviceID

    public static func make(senderFingerprint: [UInt8], keyAgreementPublicKey: [UInt8],
                            sessionKind: AnywhereSessionKeyKind, sessionPublicKey: [UInt8]?,
                            issuedAt: UInt64, deviceSigner: any AnywhereSigner) async throws -> AnywhereKeyAnnounce {
        let devicePublicKey = Array(deviceSigner.publicKey.x963Representation)
        let deviceID = try validate(senderFingerprint, devicePublicKey, keyAgreementPublicKey, sessionKind, sessionPublicKey)
        let body = fields(senderFingerprint, devicePublicKey, keyAgreementPublicKey, sessionKind, sessionPublicKey, issuedAt)
        let signature = try await AnywhereWire.sign(AnywhereWire.labelled(.announce, body), signer: deviceSigner,
                                                    authentication: nil)
        return AnywhereKeyAnnounce(senderFingerprint: senderFingerprint, devicePublicKey: devicePublicKey,
                                   keyAgreementPublicKey: keyAgreementPublicKey, sessionKind: sessionKind,
                                   sessionPublicKey: sessionPublicKey, issuedAt: issuedAt, signature: signature,
                                   deviceID: deviceID)
    }

    public func encoded() -> [UInt8] {
        Self.fields(senderFingerprint, devicePublicKey, keyAgreementPublicKey, sessionKind, sessionPublicKey, issuedAt)
            + signature
    }

    /// Parses, checks every key is a valid point, and verifies the signature with the announced device key. Whether the
    /// sender fingerprint matches the session it arrived on, and whether it is newer than the last one kept, is the
    /// caller's check (it knows the session and the store).
    public static func decodeAndVerify(_ bytes: [UInt8]) throws -> AnywhereKeyAnnounce {
        var reader = AnywhereReader(bytes)
        let version = try reader.u8()
        guard version == Self.version else { throw AnywhereWireError.unsupportedVersion(version) }
        let fingerprint = try reader.take(AnywhereWire.fingerprintLength)
        let devicePub = try reader.take(AnywhereWire.publicKeyLength)
        let agreementPub = try reader.take(AnywhereWire.publicKeyLength)
        let kind = try AnywhereSessionKeyKind(wire: reader.u8())
        let sessionPub = kind == .none ? nil : try reader.take(AnywhereWire.publicKeyLength)
        let issuedAt = try reader.u64()
        let signed = reader.consumed
        let signature = try reader.take(AnywhereWire.signatureLength)
        try reader.finish()

        let deviceID = try validate(fingerprint, devicePub, agreementPub, kind, sessionPub)
        let deviceKey = try AnywhereWire.signingKey(devicePub, field: "devicePub")
        guard AnywhereWire.isValid(signature: signature, over: AnywhereWire.labelled(.announce, signed), key: deviceKey) else {
            throw AnywhereWireError.badSignature
        }
        return AnywhereKeyAnnounce(senderFingerprint: fingerprint, devicePublicKey: devicePub,
                                   keyAgreementPublicKey: agreementPub, sessionKind: kind, sessionPublicKey: sessionPub,
                                   issuedAt: issuedAt, signature: signature, deviceID: deviceID)
    }

    private static func validate(_ fingerprint: [UInt8], _ devicePub: [UInt8], _ agreementPub: [UInt8],
                                 _ kind: AnywhereSessionKeyKind, _ sessionPub: [UInt8]?) throws -> AnywhereDeviceID {
        try AnywhereWire.requireLength(fingerprint, AnywhereWire.fingerprintLength, "senderFingerprint")
        _ = try AnywhereWire.agreementKey(agreementPub, field: "kaPub")
        switch (kind, sessionPub) {
        case (.none, nil): break
        case (.none, .some): throw AnywhereWireError.inconsistent("sessionKind none carries no session key")
        case (_, nil): throw AnywhereWireError.inconsistent("sessionKind \(kind.rawValue) needs a session key")
        case (_, .some(let key)): _ = try AnywhereWire.signingKey(key, field: "sessionPub")
        }
        return try AnywhereDeviceID.of(devicePublicKey: devicePub)
    }

    private static func fields(_ fingerprint: [UInt8], _ devicePub: [UInt8], _ agreementPub: [UInt8],
                               _ kind: AnywhereSessionKeyKind, _ sessionPub: [UInt8]?, _ issuedAt: UInt64) -> [UInt8] {
        var writer = AnywhereWriter()
        writer.u8(Self.version)
        writer.raw(fingerprint)
        writer.raw(devicePub)
        writer.raw(agreementPub)
        writer.u8(kind.rawValue)
        if let sessionPub { writer.raw(sessionPub) }
        writer.u64(issuedAt)
        return writer.bytes
    }
}

/// The host's permission for one call to use the relay, signed by the host's device key. No ticket, no TURN.
public struct AnywhereCallTicket: Sendable, Equatable {
    public static let version: UInt8 = 1
    public static let maximumLifetime: UInt64 = 120

    public let callID: [UInt8]
    public let viewer: AnywhereDeviceID
    public let host: AnywhereDeviceID
    public let expiresAt: UInt64
    public let signature: [UInt8]

    public static func make(callID: [UInt8], viewer: AnywhereDeviceID, host: AnywhereDeviceID, now: UInt64,
                            lifetime: UInt64, hostSigner: any AnywhereSigner) async throws -> AnywhereCallTicket {
        try AnywhereWire.requireLength(callID, AnywhereWire.callIDLength, "callID")
        guard lifetime <= maximumLifetime else {
            throw AnywhereWireError.inconsistent("a ticket lives at most \(maximumLifetime) s")
        }
        let (expiresAt, overflow) = now.addingReportingOverflow(lifetime)
        guard !overflow else { throw AnywhereWireError.inconsistent("expiry overflows") }
        let body = fields(callID, viewer, host, expiresAt)
        let signature = try await AnywhereWire.sign(AnywhereWire.labelled(.ticket, body), signer: hostSigner,
                                                    authentication: nil)
        return AnywhereCallTicket(callID: callID, viewer: viewer, host: host, expiresAt: expiresAt, signature: signature)
    }

    public func encoded() -> [UInt8] { Self.fields(callID, viewer, host, expiresAt) + signature }

    /// Structure only; `verify` checks the signature and the time.
    public static func decode(_ bytes: [UInt8]) throws -> AnywhereCallTicket {
        var reader = AnywhereReader(bytes)
        let version = try reader.u8()
        guard version == Self.version else { throw AnywhereWireError.unsupportedVersion(version) }
        let callID = try reader.take(AnywhereWire.callIDLength)
        let viewer = try AnywhereDeviceID(bytes: reader.take(AnywhereWire.deviceIDLength))
        let host = try AnywhereDeviceID(bytes: reader.take(AnywhereWire.deviceIDLength))
        let expiresAt = try reader.u64()
        let signature = try reader.take(AnywhereWire.signatureLength)
        try reader.finish()
        return AnywhereCallTicket(callID: callID, viewer: viewer, host: host, expiresAt: expiresAt, signature: signature)
    }

    /// True while `now ≤ expiresAt ≤ now + 120` and the signature is the host's.
    public func verify(hostDeviceKey: P256.Signing.PublicKey, now: UInt64) -> Bool {
        guard now <= expiresAt, expiresAt - now <= Self.maximumLifetime else { return false }
        return AnywhereWire.isValid(signature: signature,
                                    over: AnywhereWire.labelled(.ticket, Self.fields(callID, viewer, host, expiresAt)),
                                    key: hostDeviceKey)
    }

    private static func fields(_ callID: [UInt8], _ viewer: AnywhereDeviceID, _ host: AnywhereDeviceID,
                               _ expiresAt: UInt64) -> [UInt8] {
        var writer = AnywhereWriter()
        writer.u8(Self.version)
        writer.raw(callID)
        writer.raw(viewer.bytes)
        writer.raw(host.bytes)
        writer.u64(expiresAt)
        return writer.bytes
    }
}

/// A server-signed instruction to remove one device's Anywhere access. Remove-only: a host acting on it drops that
/// device's grant and Anywhere session and nothing else (design §9); what to remove is the caller's decision.
public struct AnywhereServerRevocation: Sendable, Equatable {
    public static let version: UInt8 = 1
    public static let nonceLength = 16
    /// Two keys per environment, so one can be rotated without an app update.
    public static let maximumKeyIndex: UInt8 = 1

    public let revoked: AnywhereDeviceID
    public let issuedAt: UInt64
    public let nonce: [UInt8]
    public let keyIndex: UInt8
    public let signature: [UInt8]

    /// The Worker signs these in production; this exists for vectors and tests.
    public static func make(revoked: AnywhereDeviceID, issuedAt: UInt64, nonce: [UInt8], keyIndex: UInt8,
                            serverSigner: any AnywhereSigner) async throws -> AnywhereServerRevocation {
        try AnywhereWire.requireLength(nonce, nonceLength, "nonce")
        guard keyIndex <= maximumKeyIndex else { throw AnywhereWireError.unknownValue(field: "keyIndex", value: keyIndex) }
        let body = fields(revoked, issuedAt, nonce, keyIndex)
        let signature = try await AnywhereWire.sign(AnywhereWire.labelled(.revoke, body), signer: serverSigner,
                                                    authentication: nil)
        return AnywhereServerRevocation(revoked: revoked, issuedAt: issuedAt, nonce: nonce, keyIndex: keyIndex,
                                        signature: signature)
    }

    public func encoded() -> [UInt8] { Self.fields(revoked, issuedAt, nonce, keyIndex) + signature }

    /// `serverKeys` are the environment's compiled-in public keys, indexed by `keyIndex`.
    public static func decodeAndVerify(_ bytes: [UInt8], serverKeys: [P256.Signing.PublicKey]) throws -> AnywhereServerRevocation {
        var reader = AnywhereReader(bytes)
        let version = try reader.u8()
        guard version == Self.version else { throw AnywhereWireError.unsupportedVersion(version) }
        let revoked = try AnywhereDeviceID(bytes: reader.take(AnywhereWire.deviceIDLength))
        let issuedAt = try reader.u64()
        let nonce = try reader.take(nonceLength)
        let keyIndex = try reader.u8()
        let signed = reader.consumed
        let signature = try reader.take(AnywhereWire.signatureLength)
        try reader.finish()
        guard keyIndex <= maximumKeyIndex else { throw AnywhereWireError.unknownValue(field: "keyIndex", value: keyIndex) }
        guard Int(keyIndex) < serverKeys.count,
              AnywhereWire.isValid(signature: signature, over: AnywhereWire.labelled(.revoke, signed),
                                   key: serverKeys[Int(keyIndex)])
        else { throw AnywhereWireError.badSignature }
        return AnywhereServerRevocation(revoked: revoked, issuedAt: issuedAt, nonce: nonce, keyIndex: keyIndex,
                                        signature: signature)
    }

    private static func fields(_ revoked: AnywhereDeviceID, _ issuedAt: UInt64, _ nonce: [UInt8],
                               _ keyIndex: UInt8) -> [UInt8] {
        var writer = AnywhereWriter()
        writer.u8(Self.version)
        writer.raw(revoked.bytes)
        writer.u64(issuedAt)
        writer.raw(nonce)
        writer.u8(keyIndex)
        return writer.bytes
    }
}
