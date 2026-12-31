import Crypto
import Testing

@testable import SPAKE2Plus

func hex(_ text: String) -> [UInt8] {
    stride(from: 0, to: text.utf8.count, by: 2).map { offset in
        let start = text.index(text.startIndex, offsetBy: offset)
        return UInt8(text[start..<text.index(start, offsetBy: 2)], radix: 16)!
    }
}

func bytes(_ key: SymmetricKey) -> [UInt8] { unsafe key.withUnsafeBytes { unsafe Array($0) } }

@Suite struct SPAKE2PlusTests {
    @Test(arguments: vectors) func matchesPublishedVector(_ vector: Vector) throws {
        // Given
        let parameters = SPAKE2Plus.Parameters(
            context: Array(vector.context.utf8), proverIdentity: Array("client".utf8),
            verifierIdentity: Array("server".utf8), keySchedule: vector.keySchedule)
        let secret = try SPAKE2Plus.ProverSecret(w0s: hex(vector.w0), w1s: hex(vector.w1))
        let record = try secret.verifierRecord()

        // When
        let prover = try SPAKE2Plus.Prover(
            secret: secret, parameters: parameters, x: Scalar(reducing: hex(vector.x)))
        let verifier = try SPAKE2Plus.Verifier(
            record: record, parameters: parameters, y: Scalar(reducing: hex(vector.y)))
        let response = try verifier.respond(to: prover.share)
        let (confirmation, proverKey) = try prover.finish(share: verifier.share, confirmation: response.confirmation)

        // Then
        #expect(record.l == hex(vector.l))
        #expect(prover.share == hex(vector.shareP))
        #expect(verifier.share == hex(vector.shareV))
        #expect(response.confirmation == hex(vector.confirmV))
        #expect(confirmation == hex(vector.confirmP))
        #expect(bytes(proverKey) == hex(vector.shared))
        #expect(bytes(try response.verify(confirmation)) == hex(vector.shared))
    }

    @Test func wrongPasswordFailsConfirmationOnBothSides() throws {
        // Given
        let parameters = SPAKE2Plus.Parameters(context: [1])
        let right = try SPAKE2Plus.ProverSecret(
            w0s: Array(repeating: 1, count: 40), w1s: Array(repeating: 2, count: 40))
        let wrong = try SPAKE2Plus.ProverSecret(
            w0s: Array(repeating: 3, count: 40), w1s: Array(repeating: 2, count: 40))

        // When
        let prover = try SPAKE2Plus.Prover(secret: wrong, parameters: parameters)
        let verifier = try SPAKE2Plus.Verifier(record: right.verifierRecord(), parameters: parameters)
        let response = try verifier.respond(to: prover.share)

        // Then
        #expect(throws: SPAKE2Plus.Failure.confirmationFailed) {
            try prover.finish(share: verifier.share, confirmation: response.confirmation)
        }
        #expect(throws: SPAKE2Plus.Failure.confirmationFailed) { try response.verify(Array(repeating: 0, count: 32)) }
        #expect(throws: SPAKE2Plus.Failure.confirmationFailed) { try response.verify([]) }
    }

    @Test func rejectsPointsOffTheCurve() throws {
        // Given
        let secret = try SPAKE2Plus.ProverSecret(w0s: [1], w1s: [2])
        let verifier = try SPAKE2Plus.Verifier(record: secret.verifierRecord(), parameters: .init(context: []))
        var tampered = try SPAKE2Plus.Prover(secret: secret, parameters: .init(context: [])).share
        tampered[64] ^= 1

        // Then
        for share in [tampered, [], [0], Array(repeating: 0xff, count: 65), [4] + Array(repeating: 0, count: 64)] {
            #expect(throws: SPAKE2Plus.Failure.invalidPoint) { try verifier.respond(to: share) }
        }
    }

    @Test func rejectsAShareThatCancelsToInfinity() throws {
        // Given: shareP = w0·M makes X − w0·M the point at infinity.
        let secret = try SPAKE2Plus.ProverSecret(w0s: [1], w1s: [2])
        let verifier = try SPAKE2Plus.Verifier(record: secret.verifierRecord(), parameters: .init(context: []))
        let m = hex(
            "04886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"
                + "5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20")

        // Then
        #expect(throws: SPAKE2Plus.Failure.invalidPoint) { try verifier.respond(to: m) }
    }
}

@Suite struct P256ArithmeticTests {
    @Test func scalarMultiplicationAgreesWithCrypto() throws {
        // Given
        let one = Array(repeating: UInt8(0), count: 31) + [1]
        let generator = try #require(
            P256Point(x963: Array(P256.KeyAgreement.PrivateKey(rawRepresentation: one).publicKey.x963Representation)))

        for _ in 0..<20 {
            // When
            let key = P256.KeyAgreement.PrivateKey()
            let product = Scalar(reducing: Array(key.rawRepresentation)) * generator

            // Then
            #expect(product.x963 == Array(key.publicKey.x963Representation))
        }
    }

    @Test func additionIsComplete() throws {
        // Given
        let key = P256.KeyAgreement.PrivateKey()
        let point = try #require(P256Point(x963: Array(key.publicKey.x963Representation)))

        // Then
        #expect((point + .infinity).x963 == point.x963)
        #expect((point + -point).x963 == nil)
        #expect((point + point).x963 == (Scalar(reducing: [2]) * point).x963)
    }

    @Test func scalarReduction() {
        // Given
        let order = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")

        // Then
        #expect(Scalar(reducing: order).isZero)
        #expect(Scalar(reducing: order + [7]).bytes.last == 7)
        #expect(Scalar(canonical: order) == nil)
        #expect(Scalar(canonical: [1]) == nil)
    }
}
