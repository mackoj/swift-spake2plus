public import Crypto

/// SPAKE2+ ([RFC 9383](https://www.rfc-editor.org/rfc/rfc9383)): a prover who knows a password and a verifier who
/// only stores a value derived from it agree on a key, and neither a listener nor an active attacker can test
/// password guesses offline.
///
/// The ciphersuite is P-256, SHA-256, HKDF-SHA256 and HMAC-SHA256.
///
/// 1. Prover sends ``Prover/share``.
/// 2. Verifier calls ``Verifier/respond(to:)`` and sends its share and confirmation.
/// 3. Prover calls ``Prover/finish(share:confirmation:)`` and sends its own confirmation.
/// 4. Verifier checks it with ``Verifier/Response/verify(_:)`` and only then gets the shared key.
public enum SPAKE2Plus {
    /// How the transcript hash becomes the confirmation and shared keys.
    public enum KeySchedule: Hashable, Sendable {
        /// RFC 9383, section 3.4.
        case rfc9383
        /// `draft-bar-cfrg-spake2plus-01`, which Matter uses: the transcript hash is split in two halves, one for
        /// confirmation and one for the shared key.
        case draft01
    }

    /// What both sides must agree on before the exchange. A difference makes confirmation fail.
    public struct Parameters: Hashable, Sendable {
        public var context: [UInt8]
        public var proverIdentity: [UInt8]
        public var verifierIdentity: [UInt8]
        public var keySchedule: KeySchedule

        public init(
            context: [UInt8], proverIdentity: [UInt8] = [], verifierIdentity: [UInt8] = [],
            keySchedule: KeySchedule = .rfc9383
        ) {
            self.context = context
            self.proverIdentity = proverIdentity
            self.verifierIdentity = verifierIdentity
            self.keySchedule = keySchedule
        }
    }

    public enum Failure: Error, Hashable, Sendable {
        /// A scalar is not 32 bytes below the group order, or is zero.
        case invalidScalar
        /// The bytes are not a point of P-256 in uncompressed form, or the exchange led to the point at infinity.
        case invalidPoint
        /// The peer's confirmation is wrong: another password, another context, or an attack.
        case confirmationFailed
    }

    /// The prover's secrets, `w0` and `w1`, each derived from the password with a memory- or time-hard function.
    public struct ProverSecret: Hashable, Sendable {
        let w0: Scalar
        let w1: Scalar

        /// Reduces two halves of a password hash modulo the group order. RFC 9383 asks for at least 40 bytes each,
        /// so that the result is not biased.
        public init(w0s: [UInt8], w1s: [UInt8]) throws(Failure) {
            w0 = Scalar(reducing: w0s)
            w1 = Scalar(reducing: w1s)
            guard !w0.isZero, !w1.isZero else { throw .invalidScalar }
        }

        /// The record to give the verifier. It lets its holder play the verifier, not the prover.
        public func verifierRecord() throws(Failure) -> VerifierRecord {
            try VerifierRecord(w0: w0.bytes, l: basePointMultiple(w1))
        }
    }

    /// What the verifier stores: `w0` and `L = w1·P`.
    public struct VerifierRecord: Hashable, Sendable {
        /// 32 bytes, big-endian.
        public let w0: [UInt8]
        /// An uncompressed point, 65 bytes.
        public let l: [UInt8]

        public init(w0: [UInt8], l: [UInt8]) throws(Failure) {
            guard let scalar = Scalar(canonical: w0), !scalar.isZero else { throw .invalidScalar }
            guard P256Point(x963: l) != nil else { throw .invalidPoint }
            self.w0 = w0
            self.l = l
        }
    }

    /// The side that knows the password.
    public struct Prover: Sendable {
        /// `shareP`, to send to the verifier: an uncompressed point, 65 bytes.
        public let share: [UInt8]
        private let secret: ProverSecret
        private let parameters: Parameters
        private let x: Scalar

        public init(secret: ProverSecret, parameters: Parameters) throws(Failure) {
            try self.init(secret: secret, parameters: parameters, x: randomScalar())
        }

        /// `x` is the ephemeral scalar, fixed by the test vectors only.
        init(secret: ProverSecret, parameters: Parameters, x: Scalar) throws(Failure) {
            self.secret = secret
            self.parameters = parameters
            self.x = x
            share = try encode(point(basePointMultiple(x)) + secret.w0 * pointM)
        }

        /// Checks the verifier's confirmation, and returns this side's confirmation and the shared key.
        public func finish(
            share verifierShare: [UInt8], confirmation: [UInt8]
        ) throws(Failure) -> (confirmation: [UInt8], sharedKey: SymmetricKey) {
            let y = try point(verifierShare) + -(secret.w0 * pointN)
            let keys = Keys(
                parameters: parameters, shareP: share, shareV: verifierShare, z: try encode(x * y),
                v: try encode(secret.w1 * y), w0: secret.w0)
            guard keys.isVerifierConfirmation(confirmation) else { throw .confirmationFailed }
            return (keys.proverConfirmation, keys.shared)
        }
    }

    /// The side that holds a ``VerifierRecord``.
    public struct Verifier: Sendable {
        /// `shareV`, to send to the prover: an uncompressed point, 65 bytes.
        public let share: [UInt8]
        private let w0: Scalar
        private let l: P256Point
        private let parameters: Parameters
        private let y: Scalar

        public init(record: VerifierRecord, parameters: Parameters) throws(Failure) {
            try self.init(record: record, parameters: parameters, y: randomScalar())
        }

        /// `y` is the ephemeral scalar, fixed by the test vectors only.
        init(record: VerifierRecord, parameters: Parameters, y: Scalar) throws(Failure) {
            guard let w0 = Scalar(canonical: record.w0) else { throw .invalidScalar }
            self.w0 = w0
            self.l = try point(record.l)
            self.parameters = parameters
            self.y = y
            share = try encode(point(basePointMultiple(y)) + w0 * pointN)
        }

        /// Computes the confirmation to send with ``share``.
        public func respond(to proverShare: [UInt8]) throws(Failure) -> Response {
            let x = try point(proverShare) + -(w0 * pointM)
            return Response(
                keys: Keys(
                    parameters: parameters, shareP: proverShare, shareV: share, z: try encode(y * x),
                    v: try encode(y * l), w0: w0))
        }

        /// The verifier after it has seen the prover's share, and before the prover has proved anything.
        public struct Response: Sendable {
            fileprivate let keys: Keys

            public var confirmation: [UInt8] { keys.verifierConfirmation }

            /// Returns the shared key once the prover's confirmation is right.
            public func verify(_ proverConfirmation: [UInt8]) throws(Failure) -> SymmetricKey {
                guard keys.isProverConfirmation(proverConfirmation) else { throw .confirmationFailed }
                return keys.shared
            }
        }
    }
}

/// The two nothing-up-my-sleeve points of RFC 9383, section 4, for P-256.
private let pointM = P256Point(
    x963: [
        0x04, 0x88, 0x6e, 0x2f, 0x97, 0xac, 0xe4, 0x6e, 0x55, 0xba, 0x9d, 0xd7, 0x24, 0x25, 0x79, 0xf2, 0x99,
        0x3b, 0x64, 0xe1, 0x6e, 0xf3, 0xdc, 0xab, 0x95, 0xaf, 0xd4, 0x97, 0x33, 0x3d, 0x8f, 0xa1, 0x2f, 0x5f,
        0xf3, 0x55, 0x16, 0x3e, 0x43, 0xce, 0x22, 0x4e, 0x0b, 0x0e, 0x65, 0xff, 0x02, 0xac, 0x8e, 0x5c, 0x7b,
        0xe0, 0x94, 0x19, 0xc7, 0x85, 0xe0, 0xca, 0x54, 0x7d, 0x55, 0xa1, 0x2e, 0x2d, 0x20,
    ])!
private let pointN = P256Point(
    x963: [
        0x04, 0xd8, 0xbb, 0xd6, 0xc6, 0x39, 0xc6, 0x29, 0x37, 0xb0, 0x4d, 0x99, 0x7f, 0x38, 0xc3, 0x77, 0x07,
        0x19, 0xc6, 0x29, 0xd7, 0x01, 0x4d, 0x49, 0xa2, 0x4b, 0x4f, 0x98, 0xba, 0xa1, 0x29, 0x2b, 0x49, 0x07,
        0xd6, 0x0a, 0xa6, 0xbf, 0xad, 0xe4, 0x50, 0x08, 0xa6, 0x36, 0x33, 0x7f, 0x51, 0x68, 0xc6, 0x4d, 0x9b,
        0xd3, 0x60, 0x34, 0x80, 0x8c, 0xd5, 0x64, 0x49, 0x0b, 0x1e, 0x65, 0x6e, 0xdb, 0xe7,
    ])!

/// The confirmation and shared keys, from the transcript `TT` (RFC 9383, section 3.3).
private struct Keys: Sendable {
    let shared: SymmetricKey
    private let confirmP: SymmetricKey
    private let confirmV: SymmetricKey
    private let shareP: [UInt8]
    private let shareV: [UInt8]

    init(
        parameters: SPAKE2Plus.Parameters, shareP: [UInt8], shareV: [UInt8], z: [UInt8], v: [UInt8], w0: Scalar
    ) {
        var transcript = SHA256()
        let fields = [
            parameters.context, parameters.proverIdentity, parameters.verifierIdentity,
            pointM.x963!, pointN.x963!, shareP, shareV, z, v, w0.bytes,
        ]
        for field in fields {
            let length = UInt64(field.count)
            transcript.update(data: (0..<8).map { UInt8(truncatingIfNeeded: length >> (8 * $0)) })
            transcript.update(data: field)
        }
        let main = Array(transcript.finalize())
        let half: Int
        let confirmationInput: [UInt8]
        switch parameters.keySchedule {
        case .rfc9383:
            half = 32
            confirmationInput = main
            shared = Self.derive(main, info: "SharedKey", count: 32)
        case .draft01:
            half = 16
            confirmationInput = Array(main[..<16])
            shared = SymmetricKey(data: Array(main[16...]))
        }
        let confirmationKey = Self.derive(confirmationInput, info: "ConfirmationKeys", count: 2 * half)
        // The buffer is copied before the closure returns.
        let confirmation = unsafe confirmationKey.withUnsafeBytes { unsafe Array($0) }
        confirmP = SymmetricKey(data: Array(confirmation[..<half]))
        confirmV = SymmetricKey(data: Array(confirmation[half...]))
        self.shareP = shareP
        self.shareV = shareV
    }

    private static func derive(_ input: [UInt8], info: String, count: Int) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: input), info: Array(info.utf8), outputByteCount: count)
    }

    var proverConfirmation: [UInt8] {
        Array(HMAC<SHA256>.authenticationCode(for: shareV, using: confirmP))
    }

    var verifierConfirmation: [UInt8] {
        Array(HMAC<SHA256>.authenticationCode(for: shareP, using: confirmV))
    }

    // `isValidAuthenticationCode` compares in constant time.
    func isProverConfirmation(_ code: [UInt8]) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: shareV, using: confirmP)
    }

    func isVerifierConfirmation(_ code: [UInt8]) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: shareP, using: confirmV)
    }
}

private func point(_ bytes: [UInt8]) throws(SPAKE2Plus.Failure) -> P256Point {
    guard let point = P256Point(x963: bytes) else { throw .invalidPoint }
    return point
}

private func encode(_ point: P256Point) throws(SPAKE2Plus.Failure) -> [UInt8] {
    guard let bytes = point.x963 else { throw .invalidPoint }
    return bytes
}

/// `scalar·P`, by the platform's crypto library.
private func basePointMultiple(_ scalar: Scalar) throws(SPAKE2Plus.Failure) -> [UInt8] {
    do {
        return Array(try P256.KeyAgreement.PrivateKey(rawRepresentation: scalar.bytes).publicKey.x963Representation)
    } catch {
        throw .invalidScalar
    }
}

/// A uniform non-zero scalar: a private key is one.
private func randomScalar() -> Scalar {
    Scalar(reducing: Array(P256.KeyAgreement.PrivateKey().rawRepresentation))
}
