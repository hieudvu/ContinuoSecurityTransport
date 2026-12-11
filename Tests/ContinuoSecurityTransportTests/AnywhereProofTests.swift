import CryptoKit
import Foundation
import Testing
@testable import ContinuoSecurityTransport

@Suite struct AnywhereProofTests {
    private func input(_ seed: UInt8 = 1) throws -> AnywhereProofInput {
        try AnywhereProofInput(purpose: .openSession,
                               challenge: AnywhereFixtures.bytes(32, seed),
                               exporter: AnywhereFixtures.bytes(32, seed &+ 50),
                               hostFingerprint: AnywhereFixtures.bytes(32, seed &+ 100))
    }

    @Test func signedBytesStartWithTheLabelAndANulAndCarryTheFieldsInOrder() throws {
        let i = try input()
        let expected = Array("continuo-anywhere-proof-v1".utf8) + [0x00, 0x01] + i.challenge + i.exporter + i.hostFingerprint
        #expect(i.signedBytes() == expected)
    }

    @Test func aProofSignedByTheSessionKeyVerifies() async throws {
        let signer = SoftwareAnywhereSigner()
        let i = try input()
        let sig = try await AnywhereProof.sign(i, signer: signer, authentication: nil)
        #expect(sig.count == 64)
        #expect(AnywhereProof.verify(i, signature: sig, sessionKey: signer.publicKey))
    }

    @Test func aProofFromAnotherKeyFails() async throws {
        let i = try input()
        let sig = try await AnywhereProof.sign(i, signer: SoftwareAnywhereSigner(), authentication: nil)
        #expect(!AnywhereProof.verify(i, signature: sig, sessionKey: P256.Signing.PrivateKey().publicKey))
    }

    @Test func changingAnyBoundFieldBreaksTheProof() async throws {
        let signer = SoftwareAnywhereSigner()
        let i = try input()
        let sig = try await AnywhereProof.sign(i, signer: signer, authentication: nil)
        let variants = [
            try AnywhereProofInput(purpose: .openSession, challenge: AnywhereFixtures.flip(i.challenge, at: 0), exporter: i.exporter, hostFingerprint: i.hostFingerprint),
            try AnywhereProofInput(purpose: .openSession, challenge: i.challenge, exporter: AnywhereFixtures.flip(i.exporter, at: 31), hostFingerprint: i.hostFingerprint),
            try AnywhereProofInput(purpose: .openSession, challenge: i.challenge, exporter: i.exporter, hostFingerprint: AnywhereFixtures.flip(i.hostFingerprint, at: 7)),
        ]
        for v in variants { #expect(!AnywhereProof.verify(v, signature: sig, sessionKey: signer.publicKey)) }
    }

    @Test func aSignatureThatIsNot64BytesIsRefused() async throws {
        let signer = SoftwareAnywhereSigner()
        let i = try input()
        let sig = try await AnywhereProof.sign(i, signer: signer, authentication: nil)
        #expect(!AnywhereProof.verify(i, signature: Array(sig.dropLast()), sessionKey: signer.publicKey))
        #expect(!AnywhereProof.verify(i, signature: sig + [0], sessionKey: signer.publicKey))
    }

    @Test func purposeTwoIsReservedAndRefusedLikeAnyUnknownValue() {
        #expect(throws: AnywhereWireError.unknownValue(field: "purpose", value: 2)) { try AnywherePurpose(wire: 2) }
        #expect(throws: AnywhereWireError.unknownValue(field: "purpose", value: 3)) { try AnywherePurpose(wire: 3) }
        #expect(throws: AnywhereWireError.unknownValue(field: "purpose", value: 0)) { try AnywherePurpose(wire: 0) }
        #expect((try? AnywherePurpose(wire: 1)) == .openSession)
    }

    @Test func wrongSizedFieldsAreRefused() {
        #expect(throws: AnywhereWireError.self) {
            try AnywhereProofInput(purpose: .openSession, challenge: AnywhereFixtures.bytes(31, 0), exporter: AnywhereFixtures.bytes(32, 0), hostFingerprint: AnywhereFixtures.bytes(32, 0))
        }
        #expect(throws: AnywhereWireError.self) {
            try AnywhereProofInput(purpose: .openSession, challenge: AnywhereFixtures.bytes(32, 0), exporter: AnywhereFixtures.bytes(33, 0), hostFingerprint: AnywhereFixtures.bytes(32, 0))
        }
        #expect(throws: AnywhereWireError.self) {
            try AnywhereProofInput(purpose: .openSession, challenge: AnywhereFixtures.bytes(32, 0), exporter: AnywhereFixtures.bytes(32, 0), hostFingerprint: [])
        }
    }

    @Test func theResumeMACVerifiesOnlyWithTheSameSecretAndConnection() throws {
        let secret = SymmetricKey(size: .bits256)
        let i = try input()
        let mac = AnywhereProof.resumeMAC(i, secret: secret)
        #expect(mac.count == 32)
        #expect(AnywhereProof.verifyResumeMAC(mac, input: i, secret: secret))
        #expect(!AnywhereProof.verifyResumeMAC(mac, input: i, secret: SymmetricKey(size: .bits256)))
        let otherConnection = try AnywhereProofInput(purpose: .openSession, challenge: i.challenge, exporter: AnywhereFixtures.flip(i.exporter, at: 3), hostFingerprint: i.hostFingerprint)
        #expect(!AnywhereProof.verifyResumeMAC(mac, input: otherConnection, secret: secret))
    }

    @Test func theResumeMACIsTheSpecifiedHMAC() throws {
        let secret = SymmetricKey(data: AnywhereFixtures.bytes(32, 9))
        let i = try input()
        let message = Array("continuo-anywhere-resume-v1".utf8) + [0x00] + i.challenge + i.exporter + i.hostFingerprint
        let expected = Array(HMAC<SHA256>.authenticationCode(for: message, using: secret))
        #expect(AnywhereProof.resumeMAC(i, secret: secret) == expected)
    }
}
