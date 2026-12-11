import CryptoKit
import Foundation
import Testing
@testable import ContinuoSecurityTransport

@Suite struct AnywhereIdentityTests {
    @Test func deviceIDIsTheFirst16BytesOfTheLabelledHash() throws {
        let key = P256.Signing.PrivateKey()
        let pub = AnywhereFixtures.pub(key)
        let digest = Array(SHA256.hash(data: Array("continuo-anywhere-device-v1".utf8) + [0x00] + pub))
        #expect(try AnywhereDeviceID.of(devicePublicKey: pub).bytes == Array(digest.prefix(16)))
    }

    @Test func deviceIDRefusesAKeyThatIsNotAnUncompressedPoint() {
        let key = P256.Signing.PrivateKey()
        #expect(throws: AnywhereWireError.self) { try AnywhereDeviceID.of(devicePublicKey: Array(key.publicKey.compressedRepresentation)) }
        var bad = AnywhereFixtures.pub(key); bad[0] = 0x05
        #expect(throws: AnywhereWireError.self) { try AnywhereDeviceID.of(devicePublicKey: bad) }
    }

    @Test func bothMacsDeriveTheSamePairwiseKeyWhicheverOrderTheFingerprintsComeIn() throws {
        let a = P256.KeyAgreement.PrivateKey(), b = P256.KeyAgreement.PrivateKey()
        let fpA = AnywhereFixtures.bytes(32, 200), fpB = AnywhereFixtures.bytes(32, 10)
        let kA = AnywhereKeyDerivation.pairwiseKey(sharedSecret: try a.sharedSecretFromKeyAgreement(with: b.publicKey), fingerprintA: fpA, fingerprintB: fpB)
        let kB = AnywhereKeyDerivation.pairwiseKey(sharedSecret: try b.sharedSecretFromKeyAgreement(with: a.publicKey), fingerprintA: fpB, fingerprintB: fpA)
        #expect(kA.withUnsafeBytes { Array($0) } == kB.withUnsafeBytes { Array($0) })
    }

    @Test func thePairwiseKeyIsBoundToThePairOfFingerprints() throws {
        let a = P256.KeyAgreement.PrivateKey(), b = P256.KeyAgreement.PrivateKey()
        let secret = try a.sharedSecretFromKeyAgreement(with: b.publicKey)
        let k1 = AnywhereKeyDerivation.pairwiseKey(sharedSecret: secret, fingerprintA: AnywhereFixtures.bytes(32, 1), fingerprintB: AnywhereFixtures.bytes(32, 2))
        let k2 = AnywhereKeyDerivation.pairwiseKey(sharedSecret: secret, fingerprintA: AnywhereFixtures.bytes(32, 1), fingerprintB: AnywhereFixtures.bytes(32, 3))
        #expect(k1.withUnsafeBytes { Array($0) } != k2.withUnsafeBytes { Array($0) })
    }

    @Test func theICECheckKeyDiffersPerCall() {
        let pair = SymmetricKey(data: AnywhereFixtures.bytes(32, 4))
        let c1 = AnywhereKeyDerivation.iceCheckKey(pairwiseKey: pair, callID: AnywhereFixtures.bytes(16, 1))
        let c2 = AnywhereKeyDerivation.iceCheckKey(pairwiseKey: pair, callID: AnywhereFixtures.bytes(16, 2))
        #expect(c1.withUnsafeBytes { Array($0) } != c2.withUnsafeBytes { Array($0) })
        let expected = HKDF<SHA256>.deriveKey(inputKeyMaterial: pair, salt: AnywhereFixtures.bytes(16, 1),
                                              info: Array("continuo-anywhere-ice-v1".utf8) + [0x00], outputByteCount: 32)
        #expect(c1.withUnsafeBytes { Array($0) } == expected.withUnsafeBytes { Array($0) })
    }
}

@Suite struct AnywhereKeyAnnounceTests {
    private struct Keys {
        let device = SoftwareAnywhereSigner()
        let ka = P256.KeyAgreement.PrivateKey()
        let session = P256.Signing.PrivateKey()
    }

    private func make(_ k: Keys, kind: AnywhereSessionKeyKind = .touchID, issuedAt: UInt64 = 1_765_000_000) async throws -> AnywhereKeyAnnounce {
        try await AnywhereKeyAnnounce.make(senderFingerprint: AnywhereFixtures.bytes(32, 7),
                                           keyAgreementPublicKey: AnywhereFixtures.kaPub(k.ka),
                                           sessionKind: kind,
                                           sessionPublicKey: kind == .none ? nil : AnywhereFixtures.pub(k.session),
                                           issuedAt: issuedAt, deviceSigner: k.device)
    }

    @Test func anAnnounceRoundTripsAndVerifies() async throws {
        let k = Keys()
        let a = try await make(k)
        let decoded = try AnywhereKeyAnnounce.decodeAndVerify(a.encoded())
        #expect(decoded == a)
        #expect(decoded.devicePublicKey == AnywhereFixtures.pub(k.device.key))
        #expect(decoded.deviceID == (try AnywhereDeviceID.of(devicePublicKey: decoded.devicePublicKey)))
    }

    @Test func aHostOnlyAnnounceCarriesNoSessionKeyAtAll() async throws {
        let a = try await make(Keys(), kind: .none)
        #expect(a.sessionPublicKey == nil)
        // 1 + 32 + 65 + 65 + 1 + 8 + 64: no 65-byte placeholder for the absent session key.
        #expect(a.encoded().count == 236)
        #expect(try AnywhereKeyAnnounce.decodeAndVerify(a.encoded()) == a)
    }

    @Test func kindAndSessionKeyMustAgree() async {
        let k = Keys()
        await #expect(throws: AnywhereWireError.self) {
            _ = try await AnywhereKeyAnnounce.make(senderFingerprint: AnywhereFixtures.bytes(32, 7), keyAgreementPublicKey: AnywhereFixtures.kaPub(k.ka),
                                                   sessionKind: .touchID, sessionPublicKey: nil, issuedAt: 1, deviceSigner: k.device)
        }
        await #expect(throws: AnywhereWireError.self) {
            _ = try await AnywhereKeyAnnounce.make(senderFingerprint: AnywhereFixtures.bytes(32, 7), keyAgreementPublicKey: AnywhereFixtures.kaPub(k.ka),
                                                   sessionKind: .none, sessionPublicKey: AnywhereFixtures.pub(k.session), issuedAt: 1, deviceSigner: k.device)
        }
    }

    @Test func everySingleByteChangeIsRefused() async throws {
        let wire = try await make(Keys()).encoded()
        for index in 0 ..< wire.count {
            #expect(throws: AnywhereWireError.self, "byte \(index)") { try AnywhereKeyAnnounce.decodeAndVerify(AnywhereFixtures.flip(wire, at: index)) }
        }
    }

    @Test func truncatedOrTrailingBytesAreRefused() async throws {
        let wire = try await make(Keys()).encoded()
        #expect(throws: AnywhereWireError.self) { try AnywhereKeyAnnounce.decodeAndVerify(Array(wire.dropLast())) }
        #expect(throws: AnywhereWireError.self) { try AnywhereKeyAnnounce.decodeAndVerify(wire + [0]) }
        #expect(throws: AnywhereWireError.self) { try AnywhereKeyAnnounce.decodeAndVerify([]) }
    }

    @Test func anAnnounceSignedByAKeyOtherThanItsDeviceKeyIsRefused() async throws {
        let k = Keys()
        let forged = try await AnywhereKeyAnnounce.make(senderFingerprint: AnywhereFixtures.bytes(32, 7), keyAgreementPublicKey: AnywhereFixtures.kaPub(k.ka),
                                                        sessionKind: .none, sessionPublicKey: nil, issuedAt: 1, deviceSigner: MismatchedAnywhereSigner())
        #expect(throws: AnywhereWireError.badSignature) { try AnywhereKeyAnnounce.decodeAndVerify(forged.encoded()) }
    }

    @Test func unknownVersionAndKindAreRefused() async throws {
        var wire = try await make(Keys()).encoded()
        wire[0] = 2
        #expect(throws: AnywhereWireError.unsupportedVersion(2)) { try AnywhereKeyAnnounce.decodeAndVerify(wire) }
        #expect(throws: AnywhereWireError.unknownValue(field: "sessionKind", value: 3)) { try AnywhereSessionKeyKind(wire: 3) }
    }
}
