import CryptoKit
import Foundation
@testable import ContinuoSecurityTransport

/// A software P-256 key standing in for a Secure Enclave key in tests. Production signers live in the app
/// target and wrap Secure Enclave keys; the trust primitives only ever see `AnywhereSigner`.
struct SoftwareAnywhereSigner: AnywhereSigner {
    let key: P256.Signing.PrivateKey
    init(_ key: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) { self.key = key }
    var publicKey: P256.Signing.PublicKey { key.publicKey }
    func sign(_ bytes: [UInt8], authentication: (any AnywhereAuthentication)?) async throws -> [UInt8] {
        Array(try key.signature(for: Data(bytes)).rawRepresentation)
    }
}

/// A signer whose public key does not match the key it signs with (a forged announce).
struct MismatchedAnywhereSigner: AnywhereSigner {
    let claimed = P256.Signing.PrivateKey()
    let actual = P256.Signing.PrivateKey()
    var publicKey: P256.Signing.PublicKey { claimed.publicKey }
    func sign(_ bytes: [UInt8], authentication: (any AnywhereAuthentication)?) async throws -> [UInt8] {
        Array(try actual.signature(for: Data(bytes)).rawRepresentation)
    }
}

enum AnywhereFixtures {
    static func bytes(_ count: Int, _ seed: UInt8) -> [UInt8] { (0 ..< count).map { UInt8(truncatingIfNeeded: Int(seed) &+ $0) } }
    static func pub(_ key: P256.Signing.PrivateKey) -> [UInt8] { Array(key.publicKey.x963Representation) }
    static func kaPub(_ key: P256.KeyAgreement.PrivateKey) -> [UInt8] { Array(key.publicKey.x963Representation) }
    static func flip(_ bytes: [UInt8], at index: Int) -> [UInt8] { var b = bytes; b[index] ^= 0x01; return b }
}
