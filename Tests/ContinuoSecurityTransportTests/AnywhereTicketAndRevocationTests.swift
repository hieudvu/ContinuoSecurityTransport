import CryptoKit
import Foundation
import Testing
@testable import ContinuoSecurityTransport

@Suite struct AnywhereCallTicketTests {
    private let now: UInt64 = 1_765_000_000

    private func ids() throws -> (AnywhereDeviceID, AnywhereDeviceID) {
        (try AnywhereDeviceID(bytes: AnywhereFixtures.bytes(16, 1)), try AnywhereDeviceID(bytes: AnywhereFixtures.bytes(16, 2)))
    }

    @Test func aTicketSignedByTheHostVerifiesUntilItExpires() async throws {
        let host = SoftwareAnywhereSigner()
        let (v, h) = try ids()
        let t = try await AnywhereCallTicket.make(callID: AnywhereFixtures.bytes(16, 9), viewer: v, host: h, now: now, lifetime: 120, hostSigner: host)
        let decoded = try AnywhereCallTicket.decode(t.encoded())
        #expect(decoded == t)
        #expect(decoded.verify(hostDeviceKey: host.publicKey, now: now))
        #expect(decoded.verify(hostDeviceKey: host.publicKey, now: now + 120))
        #expect(!decoded.verify(hostDeviceKey: host.publicKey, now: now + 121))
    }

    @Test func aTicketLivingLongerThan120SecondsIsRefused() async throws {
        let (v, h) = try ids()
        await #expect(throws: AnywhereWireError.self) {
            _ = try await AnywhereCallTicket.make(callID: AnywhereFixtures.bytes(16, 9), viewer: v, host: h, now: now, lifetime: 121, hostSigner: SoftwareAnywhereSigner())
        }
        // A verifier refuses one whose expiry sits more than 120 s in its future, whoever made it.
        let host = SoftwareAnywhereSigner()
        let t = try await AnywhereCallTicket.make(callID: AnywhereFixtures.bytes(16, 9), viewer: v, host: h, now: now + 500, lifetime: 120, hostSigner: host)
        #expect(!t.verify(hostDeviceKey: host.publicKey, now: now))
    }

    @Test func aTicketFromAnotherKeyOrWithAnyByteChangedFails() async throws {
        let host = SoftwareAnywhereSigner()
        let (v, h) = try ids()
        let wire = try await AnywhereCallTicket.make(callID: AnywhereFixtures.bytes(16, 9), viewer: v, host: h, now: now, lifetime: 60, hostSigner: host).encoded()
        #expect(!(try AnywhereCallTicket.decode(wire)).verify(hostDeviceKey: P256.Signing.PrivateKey().publicKey, now: now))
        for index in 1 ..< wire.count {
            let t = try? AnywhereCallTicket.decode(AnywhereFixtures.flip(wire, at: index))
            #expect(t?.verify(hostDeviceKey: host.publicKey, now: now) != true, "byte \(index)")
        }
        #expect(throws: AnywhereWireError.self) { try AnywhereCallTicket.decode(wire + [0]) }
    }
}

@Suite struct AnywhereServerRevocationTests {
    private let keys = [P256.Signing.PrivateKey(), P256.Signing.PrivateKey()]
    private var publicKeys: [P256.Signing.PublicKey] { keys.map(\.publicKey) }

    private func make(index: UInt8) async throws -> AnywhereServerRevocation {
        try await AnywhereServerRevocation.make(revoked: try AnywhereDeviceID(bytes: AnywhereFixtures.bytes(16, 3)), issuedAt: 1_765_000_000,
                                                nonce: AnywhereFixtures.bytes(16, 40), keyIndex: index,
                                                serverSigner: SoftwareAnywhereSigner(keys[Int(index)]))
    }

    @Test func aRevocationVerifiesWithEitherCompiledInKey() async throws {
        for index: UInt8 in [0, 1] {
            let r = try await make(index: index)
            #expect(try AnywhereServerRevocation.decodeAndVerify(r.encoded(), serverKeys: publicKeys) == r)
        }
    }

    @Test func aRevocationSignedByAnyOtherKeyIsRefused() async throws {
        let r = try await AnywhereServerRevocation.make(revoked: try AnywhereDeviceID(bytes: AnywhereFixtures.bytes(16, 3)), issuedAt: 1,
                                                        nonce: AnywhereFixtures.bytes(16, 40), keyIndex: 0, serverSigner: SoftwareAnywhereSigner())
        #expect(throws: AnywhereWireError.badSignature) { try AnywhereServerRevocation.decodeAndVerify(r.encoded(), serverKeys: publicKeys) }
    }

    @Test func aKeyIndexAboveOneIsRefused() async throws {
        var wire = try await make(index: 1).encoded()
        wire[1 + 16 + 8 + 16] = 2
        #expect(throws: AnywhereWireError.unknownValue(field: "keyIndex", value: 2)) { try AnywhereServerRevocation.decodeAndVerify(wire, serverKeys: publicKeys) }
    }

    @Test func everySingleByteChangeIsRefused() async throws {
        let wire = try await make(index: 0).encoded()
        for index in 0 ..< wire.count {
            #expect(throws: AnywhereWireError.self, "byte \(index)") { try AnywhereServerRevocation.decodeAndVerify(AnywhereFixtures.flip(wire, at: index), serverKeys: publicKeys) }
        }
    }
}

@Suite struct AnywhereCallAuthTests {
    private let body = AnywhereFixtures.bytes(120, 5)

    @Test func aTouchSignatureCoversTheLabelAndEveryBodyByte() async throws {
        let session = SoftwareAnywhereSigner()
        let sig = try await AnywhereCallAuth.signTouch(bodyBeforeAuth: body, sessionSigner: session, authentication: nil)
        #expect(AnywhereCallAuth.verifyTouch(bodyBeforeAuth: body, signature: sig, sessionKey: session.publicKey))
        #expect(!AnywhereCallAuth.verifyTouch(bodyBeforeAuth: AnywhereFixtures.flip(body, at: 60), signature: sig, sessionKey: session.publicKey))
        // A proof signature over the same bytes must not pass as a call signature (labels differ).
        let proofLabelled = try await session.sign(Array("continuo-anywhere-proof-v1".utf8) + [0] + body, authentication: nil)
        #expect(!AnywhereCallAuth.verifyTouch(bodyBeforeAuth: body, signature: proofLabelled, sessionKey: session.publicKey))
    }

    @Test func theResumeMACUsesTheRecallLabel() {
        let secret = SymmetricKey(data: AnywhereFixtures.bytes(32, 8))
        let mac = AnywhereCallAuth.resumeMAC(bodyBeforeAuth: body, secret: secret)
        let expected = Array(HMAC<SHA256>.authenticationCode(for: Array("continuo-anywhere-recall-v1".utf8) + [0] + body, using: secret))
        #expect(mac == expected)
        #expect(AnywhereCallAuth.verifyResumeMAC(mac, bodyBeforeAuth: body, secret: secret))
        #expect(!AnywhereCallAuth.verifyResumeMAC(mac, bodyBeforeAuth: AnywhereFixtures.flip(body, at: 0), secret: secret))
    }
}
