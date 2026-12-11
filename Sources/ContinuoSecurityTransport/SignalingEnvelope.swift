import CryptoKit
import Foundation

// Sealed signaling envelope and its replay cache (wire spec §3.5).
//
// AEAD only: the pairwise key is known to the two Macs alone and `sender`/`recipient` sit in the associated data, so a
// successful open authenticates the sender and stops reflection. The relay in between sees who talks to whom and
// ciphertext.

public enum SignalingEnvelopeError: Error, Equatable, Sendable {
    case tooLarge
    case malformed
    case wrongRecipient
    case unknownSender
    case authenticationFailed
    /// Authentic, but its timestamp is more than 120 s from this Mac's clock. Carries what was opened so a call request
    /// can still be answered with the host's time instead of a silent timeout.
    case clockSkew(SignalingEnvelope.Opened)
    case replayed
}

public enum SignalingEnvelope {
    public static let version: UInt8 = 1
    public static let maximumBytes = 4096
    public static let nonceLength = 12
    public static let tagLength = 16
    public static let maximumClockSkew: UInt64 = 120
    /// `version | sender | recipient | timestamp | nonce`, the associated data.
    static let headerLength = 1 + AnywhereWire.deviceIDLength * 2 + 8 + nonceLength

    public struct Opened: Sendable, Equatable {
        public let sender: AnywhereDeviceID
        public let timestamp: UInt64
        public let nonce: [UInt8]
        public let plaintext: [UInt8]
    }

    /// `nonce` is for tests and vectors only; production passes nil and gets 96 random bits.
    public static func seal(_ plaintext: [UInt8], pairwiseKey: SymmetricKey, sender: AnywhereDeviceID,
                            recipient: AnywhereDeviceID, timestamp: UInt64, nonce: [UInt8]? = nil) throws -> [UInt8] {
        let nonceBytes = nonce ?? Array(ChaChaPoly.Nonce())
        guard nonceBytes.count == nonceLength else { throw SignalingEnvelopeError.malformed }
        guard headerLength + 4 + plaintext.count + tagLength <= maximumBytes else { throw SignalingEnvelopeError.tooLarge }

        var header = AnywhereWriter()
        header.u8(version)
        header.raw(sender.bytes)
        header.raw(recipient.bytes)
        header.u64(timestamp)
        header.raw(nonceBytes)

        let box = try ChaChaPoly.seal(plaintext, using: pairwiseKey, nonce: ChaChaPoly.Nonce(data: nonceBytes),
                                      authenticating: header.bytes)
        let ciphertext = Array(box.ciphertext) + Array(box.tag)
        var out = header
        out.u32(UInt32(ciphertext.count))
        out.raw(ciphertext)
        return out.bytes
    }

    /// Checks in the fixed order of wire spec §3.5: size and layout, recipient, known sender, AEAD, clock, replay.
    /// `pairwiseKey` returns nil for a sender this Mac holds no announce record for.
    public static func open(_ bytes: [UInt8], me: AnywhereDeviceID, now: UInt64,
                            pairwiseKey: (AnywhereDeviceID) -> SymmetricKey?,
                            replay: inout SignalingReplayCache) throws -> Opened {
        guard bytes.count <= maximumBytes else { throw SignalingEnvelopeError.tooLarge }
        guard bytes.count >= headerLength + 4 + tagLength, bytes[0] == version else { throw SignalingEnvelopeError.malformed }

        let sender: AnywhereDeviceID, recipient: AnywhereDeviceID, timestamp: UInt64, nonce: [UInt8], ciphertext: [UInt8]
        do {
            var reader = AnywhereReader(bytes)
            _ = try reader.u8()
            sender = try AnywhereDeviceID(bytes: reader.take(AnywhereWire.deviceIDLength))
            recipient = try AnywhereDeviceID(bytes: reader.take(AnywhereWire.deviceIDLength))
            timestamp = try reader.u64()
            nonce = try reader.take(nonceLength)
            let length = Int(try reader.u32())
            guard length >= tagLength else { throw SignalingEnvelopeError.malformed }
            ciphertext = try reader.take(length)
            try reader.finish()
        } catch {
            throw SignalingEnvelopeError.malformed
        }

        guard recipient == me else { throw SignalingEnvelopeError.wrongRecipient }
        guard let key = pairwiseKey(sender) else { throw SignalingEnvelopeError.unknownSender }

        let plaintext: [UInt8]
        do {
            let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce),
                                               ciphertext: ciphertext.dropLast(tagLength),
                                               tag: ciphertext.suffix(tagLength))
            plaintext = Array(try ChaChaPoly.open(box, using: key, authenticating: bytes[0 ..< headerLength]))
        } catch {
            throw SignalingEnvelopeError.authenticationFailed
        }

        let opened = Opened(sender: sender, timestamp: timestamp, nonce: nonce, plaintext: plaintext)
        let skew = now >= timestamp ? now - timestamp : timestamp - now
        guard skew <= maximumClockSkew else { throw SignalingEnvelopeError.clockSkew(opened) }
        guard replay.admit(sender: sender, nonce: nonce, now: now) else { throw SignalingEnvelopeError.replayed }
        return opened
    }
}

/// `(sender, nonce)` pairs seen in the last 240 s, in memory only. Twice the clock-skew limit, so an envelope is refused
/// either as a replay or as too old, never accepted twice.
public struct SignalingReplayCache: Sendable {
    public static let window: UInt64 = 2 * SignalingEnvelope.maximumClockSkew

    private struct Entry: Hashable {
        let sender: AnywhereDeviceID
        let nonce: [UInt8]
    }

    private var seen: [Entry: UInt64] = [:]

    public init() {}

    public var count: Int { seen.count }

    /// True the first time a pair is seen within the window; false for a repeat.
    public mutating func admit(sender: AnywhereDeviceID, nonce: [UInt8], now: UInt64) -> Bool {
        seen = seen.filter { _, seenAt in seenAt > now || now - seenAt <= Self.window }
        let entry = Entry(sender: sender, nonce: nonce)
        guard seen[entry] == nil else { return false }
        seen[entry] = now
        return true
    }
}
