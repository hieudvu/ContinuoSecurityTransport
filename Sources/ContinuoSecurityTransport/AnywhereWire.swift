import CryptoKit
import Foundation

// Continuo Anywhere trust primitives: byte rules shared by every structure.
// Contract: docs/superpowers/specs/2026-12-06-anywhere-wire-spec.md, sections 1 and 2.
//
// This file and its siblings are part of the public security-core mirror. They do no I/O, hold no keys and import no
// other Continuo module; callers hand in signers, keys and clocks.

/// Domain-separation labels. Every signature, MAC and derivation input starts with `label ‖ 0x00`, so bytes signed for
/// one purpose can never verify as another.
public enum AnywhereLabel: String, Sendable, CaseIterable {
    case device = "continuo-anywhere-device-v1"
    case pair = "continuo-anywhere-pair-v1"
    case ice = "continuo-anywhere-ice-v1"
    case proof = "continuo-anywhere-proof-v1"
    case resume = "continuo-anywhere-resume-v1"
    case announce = "continuo-anywhere-announce-v1"
    case revoke = "continuo-anywhere-revoke-v1"
    case ticket = "continuo-anywhere-ticket-v1"
    case call = "continuo-anywhere-call-v1"
    case recall = "continuo-anywhere-recall-v1"
    case enroll = "continuo-anywhere-enroll-v1"
    case webSocket = "continuo-anywhere-ws-v1"
    case turn = "continuo-anywhere-turn-v1"
    case status = "continuo-anywhere-status-v1"
    case devices = "continuo-anywhere-devices-v1"
}

public enum AnywhereWireError: Error, Equatable, Sendable {
    case truncated
    case trailingBytes(Int)
    case unsupportedVersion(UInt8)
    case invalidLength(field: String, expected: Int, actual: Int)
    case invalidPublicKey(field: String)
    case unknownValue(field: String, value: UInt8)
    case inconsistent(String)
    case badSignature
}

/// Something a Touch ID or password check produced (in the app: an evaluated `LAContext`), passed through to the signer
/// untouched. The primitives never look inside it.
public protocol AnywhereAuthentication: Sendable {}

/// A P-256 signing key the primitives may use without holding it. In the app these wrap Secure Enclave keys; signing is
/// asynchronous because a key that needs a finger may have to wait for one.
public protocol AnywhereSigner: Sendable {
    var publicKey: P256.Signing.PublicKey { get }
    /// Returns the raw 64-byte `r ‖ s` ECDSA P-256 / SHA-256 signature over `bytes`.
    func sign(_ bytes: [UInt8], authentication: (any AnywhereAuthentication)?) async throws -> [UInt8]
}

public enum AnywhereWire {
    public static let deviceIDLength = 16
    public static let fingerprintLength = 32
    public static let publicKeyLength = 65
    public static let signatureLength = 64
    public static let callIDLength = 16
    public static let challengeLength = 32
    public static let exporterLength = 32
    public static let macLength = 32

    /// `label ‖ 0x00 ‖ fields`.
    public static func labelled(_ label: AnywhereLabel, _ fields: [UInt8]) -> [UInt8] {
        Array(label.rawValue.utf8) + [0x00] + fields
    }

    static func requireLength(_ bytes: [UInt8], _ length: Int, _ field: String) throws {
        guard bytes.count == length else {
            throw AnywhereWireError.invalidLength(field: field, expected: length, actual: bytes.count)
        }
    }

    /// A 65-byte uncompressed point (`0x04 ‖ X ‖ Y`) on P-256, and nothing else.
    static func signingKey(_ bytes: [UInt8], field: String) throws -> P256.Signing.PublicKey {
        guard bytes.count == publicKeyLength, bytes.first == 0x04,
              let key = try? P256.Signing.PublicKey(x963Representation: bytes)
        else { throw AnywhereWireError.invalidPublicKey(field: field) }
        return key
    }

    static func agreementKey(_ bytes: [UInt8], field: String) throws -> P256.KeyAgreement.PublicKey {
        guard bytes.count == publicKeyLength, bytes.first == 0x04,
              let key = try? P256.KeyAgreement.PublicKey(x963Representation: bytes)
        else { throw AnywhereWireError.invalidPublicKey(field: field) }
        return key
    }

    /// Exactly 64 raw bytes, valid for `key` over `message`. High and low S are both accepted (wire spec §1).
    static func isValid(signature: [UInt8], over message: [UInt8], key: P256.Signing.PublicKey) -> Bool {
        guard signature.count == signatureLength,
              let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: signature)
        else { return false }
        return key.isValidSignature(parsed, for: Data(message))
    }

    static func sign(_ message: [UInt8], signer: any AnywhereSigner,
                     authentication: (any AnywhereAuthentication)?) async throws -> [UInt8] {
        let signature = try await signer.sign(message, authentication: authentication)
        try requireLength(signature, signatureLength, "signature")
        return signature
    }

    static func mac(_ message: [UInt8], secret: SymmetricKey) -> [UInt8] {
        Array(HMAC<SHA256>.authenticationCode(for: message, using: secret))
    }

    static func isValid(mac: [UInt8], over message: [UInt8], secret: SymmetricKey) -> Bool {
        guard mac.count == macLength else { return false }
        return HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: message, using: secret)
    }
}

/// First 16 bytes of `SHA-256("continuo-anywhere-device-v1" ‖ 0x00 ‖ devicePub)` (wire spec §2).
public struct AnywhereDeviceID: Hashable, Sendable, CustomStringConvertible {
    public let bytes: [UInt8]

    public init(bytes: [UInt8]) throws {
        try AnywhereWire.requireLength(bytes, AnywhereWire.deviceIDLength, "deviceID")
        self.bytes = bytes
    }

    public static func of(devicePublicKey: [UInt8]) throws -> AnywhereDeviceID {
        _ = try AnywhereWire.signingKey(devicePublicKey, field: "devicePub")
        let digest = SHA256.hash(data: AnywhereWire.labelled(.device, devicePublicKey))
        return try AnywhereDeviceID(bytes: Array(digest.prefix(AnywhereWire.deviceIDLength)))
    }

    public var description: String { bytes.prefix(4).map { String(format: "%02x", $0) }.joined() + "…" }
}

/// Big-endian writer for the fixed layouts in the wire spec.
struct AnywhereWriter {
    private(set) var bytes: [UInt8] = []
    mutating func u8(_ v: UInt8) { bytes.append(v) }
    mutating func u32(_ v: UInt32) { for shift in stride(from: 24, through: 0, by: -8) { bytes.append(UInt8(truncatingIfNeeded: v >> UInt32(shift))) } }
    mutating func u64(_ v: UInt64) { for shift in stride(from: 56, through: 0, by: -8) { bytes.append(UInt8(truncatingIfNeeded: v >> UInt64(shift))) } }
    mutating func raw(_ b: [UInt8]) { bytes.append(contentsOf: b) }
}

/// Big-endian reader that refuses short input and, at `finish()`, any byte left over.
struct AnywhereReader {
    private let bytes: [UInt8]
    private(set) var cursor = 0
    init(_ bytes: [UInt8]) { self.bytes = bytes }

    /// Everything read so far: the signed part of a structure whose signature comes last.
    var consumed: [UInt8] { Array(bytes[0 ..< cursor]) }

    mutating func take(_ count: Int) throws -> [UInt8] {
        guard count >= 0, bytes.count - cursor >= count else { throw AnywhereWireError.truncated }
        defer { cursor += count }
        return Array(bytes[cursor ..< cursor + count])
    }
    mutating func u8() throws -> UInt8 { try take(1)[0] }
    mutating func u32() throws -> UInt32 { try take(4).reduce(0) { $0 << 8 | UInt32($1) } }
    mutating func u64() throws -> UInt64 { try take(8).reduce(0) { $0 << 8 | UInt64($1) } }
    func finish() throws {
        guard cursor == bytes.count else { throw AnywhereWireError.trailingBytes(bytes.count - cursor) }
    }
}
