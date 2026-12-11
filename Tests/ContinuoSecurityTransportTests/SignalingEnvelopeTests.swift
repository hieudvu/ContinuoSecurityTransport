import CryptoKit
import Foundation
import Testing
@testable import ContinuoSecurityTransport

@Suite struct SignalingEnvelopeTests {
    private let viewer = try! AnywhereDeviceID(bytes: AnywhereFixtures.bytes(16, 1))
    private let host = try! AnywhereDeviceID(bytes: AnywhereFixtures.bytes(16, 2))
    private let stranger = try! AnywhereDeviceID(bytes: AnywhereFixtures.bytes(16, 3))
    private let pairKey = SymmetricKey(data: AnywhereFixtures.bytes(32, 77))
    private let now: UInt64 = 1_765_000_000
    private let message: [UInt8] = Array("call me".utf8)

    private func keys(_ id: AnywhereDeviceID) -> SymmetricKey? { id == viewer ? pairKey : nil }

    private func seal(_ plaintext: [UInt8]? = nil, at time: UInt64? = nil, nonce: [UInt8]? = nil) throws -> [UInt8] {
        try SignalingEnvelope.seal(plaintext ?? message, pairwiseKey: pairKey, sender: viewer, recipient: host, timestamp: time ?? now, nonce: nonce)
    }

    private func open(_ wire: [UInt8], at time: UInt64? = nil, cache: inout SignalingReplayCache) throws -> SignalingEnvelope.Opened {
        try SignalingEnvelope.open(wire, me: host, now: time ?? now, pairwiseKey: keys, replay: &cache)
    }

    @Test func aSealedEnvelopeOpensForItsRecipient() throws {
        var cache = SignalingReplayCache()
        let opened = try open(try seal(), cache: &cache)
        #expect(opened.plaintext == message)
        #expect(opened.sender == viewer)
        #expect(opened.timestamp == now)
    }

    @Test func theLayoutIsHeaderThenLengthPrefixedCiphertext() throws {
        let nonce = AnywhereFixtures.bytes(12, 30)
        let wire = try seal(nonce: nonce)
        #expect(wire[0] == 1)
        #expect(Array(wire[1 ..< 17]) == viewer.bytes)
        #expect(Array(wire[17 ..< 33]) == host.bytes)
        #expect(Array(wire[41 ..< 53]) == nonce)
        let ctLength = Int(wire[53]) << 24 | Int(wire[54]) << 16 | Int(wire[55]) << 8 | Int(wire[56])
        #expect(ctLength == message.count + 16)
        #expect(wire.count == 57 + ctLength)
    }

    @Test func randomNoncesDifferBetweenEnvelopes() throws {
        #expect(Array(try seal()[41 ..< 53]) != Array(try seal()[41 ..< 53]))
    }

    @Test func anEnvelopeForSomeoneElseIsRefusedBeforeDecryption() throws {
        var cache = SignalingReplayCache()
        let wire = try SignalingEnvelope.seal(message, pairwiseKey: pairKey, sender: viewer, recipient: stranger, timestamp: now)
        #expect(throws: SignalingEnvelopeError.wrongRecipient) { try open(wire, cache: &cache) }
    }

    @Test func anEnvelopeFromAnUnknownSenderIsRefused() throws {
        var cache = SignalingReplayCache()
        let wire = try SignalingEnvelope.seal(message, pairwiseKey: pairKey, sender: stranger, recipient: host, timestamp: now)
        #expect(throws: SignalingEnvelopeError.unknownSender) { try open(wire, cache: &cache) }
    }

    @Test func anyChangedByteFailsAuthentication() throws {
        let wire = try seal()
        // Bytes 0 (version), 1–16 (sender), 17–32 (recipient) and 53–56 (length) fail earlier checks; everything
        // else that the AEAD covers must fail authentication.
        for index in Array(33 ..< 53) + Array(57 ..< wire.count) {
            var cache = SignalingReplayCache()
            #expect(throws: SignalingEnvelopeError.authenticationFailed, "byte \(index)") { try open(AnywhereFixtures.flip(wire, at: index), cache: &cache) }
        }
    }

    @Test func aSkewedClockIsReportedAfterAuthenticationWithThePlaintext() throws {
        var cache = SignalingReplayCache()
        let wire = try seal(at: now - 121)
        do {
            _ = try open(wire, cache: &cache)
            Issue.record("expected clockSkew")
        } catch let SignalingEnvelopeError.clockSkew(opened) {
            #expect(opened.plaintext == message)
            #expect(opened.timestamp == now - 121)
        }
        var fresh = SignalingReplayCache()
        #expect((try? open(try seal(at: now - 120), cache: &fresh)) != nil)
        #expect((try? open(try seal(at: now + 120), cache: &fresh)) != nil)
    }

    @Test func aReplayedEnvelopeIsRefusedWithinTheWindowAndForgottenAfterIt() throws {
        var cache = SignalingReplayCache()
        let wire = try seal()
        _ = try open(wire, cache: &cache)
        #expect(throws: SignalingEnvelopeError.replayed) { try open(wire, at: now + 100, cache: &cache) }
        // After 240 s the cache forgets it, and the ±120 s clock rule refuses the old envelope instead.
        #expect(throws: SignalingEnvelopeError.self) { try open(wire, at: now + 241, cache: &cache) }
    }

    @Test func oversizedTruncatedAndTrailingInputIsRefused() throws {
        var cache = SignalingReplayCache()
        let wire = try seal()
        #expect(throws: SignalingEnvelopeError.malformed) { try open(Array(wire.dropLast()), cache: &cache) }
        #expect(throws: SignalingEnvelopeError.malformed) { try open(wire + [0], cache: &cache) }
        #expect(throws: SignalingEnvelopeError.malformed) { try open([], cache: &cache) }
        #expect(throws: SignalingEnvelopeError.tooLarge) { try open([UInt8](repeating: 0, count: 4097), cache: &cache) }
        #expect(throws: SignalingEnvelopeError.tooLarge) { _ = try seal([UInt8](repeating: 1, count: 4096)) }
        var badVersion = wire; badVersion[0] = 2
        #expect(throws: SignalingEnvelopeError.malformed) { try open(badVersion, cache: &cache) }
    }
}

@Suite struct SignalingReplayCacheTests {
    private let a = try! AnywhereDeviceID(bytes: AnywhereFixtures.bytes(16, 1))
    private let b = try! AnywhereDeviceID(bytes: AnywhereFixtures.bytes(16, 2))

    @Test func theSameNonceFromTwoSendersIsTwoEntries() {
        var cache = SignalingReplayCache()
        let nonce = AnywhereFixtures.bytes(12, 0)
        // `#expect` cannot wrap a mutating call, so each result is taken first.
        let first = cache.admit(sender: a, nonce: nonce, now: 100)
        let otherSender = cache.admit(sender: b, nonce: nonce, now: 100)
        let repeatInsideWindow = cache.admit(sender: a, nonce: nonce, now: 339)
        let repeatAfterWindow = cache.admit(sender: a, nonce: nonce, now: 341)
        #expect(first)
        #expect(otherSender)
        #expect(!repeatInsideWindow)
        #expect(repeatAfterWindow)
    }

    @Test func oldEntriesArePruned() {
        var cache = SignalingReplayCache()
        for i in 0 ..< 100 { _ = cache.admit(sender: a, nonce: AnywhereFixtures.bytes(12, UInt8(i)), now: 0) }
        _ = cache.admit(sender: a, nonce: AnywhereFixtures.bytes(12, 250), now: 1_000)
        #expect(cache.count == 1)
    }
}
