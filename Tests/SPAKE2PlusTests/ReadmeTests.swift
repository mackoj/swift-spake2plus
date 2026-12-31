import Crypto
import SPAKE2Plus
import Testing

@Suite struct ReadmeTests {
    @Test func usage() throws {
        let context = Array("example".utf8)
        let w0s = [UInt8](repeating: 1, count: 40)
        let w1s = [UInt8](repeating: 2, count: 40)
        let parameters = SPAKE2Plus.Parameters(
            context: context, proverIdentity: [], verifierIdentity: [], keySchedule: .rfc9383)

        let secret = try SPAKE2Plus.ProverSecret(w0s: w0s, w1s: w1s)
        let record = try secret.verifierRecord()

        let prover = try SPAKE2Plus.Prover(secret: secret, parameters: parameters)
        let verifier = try SPAKE2Plus.Verifier(record: record, parameters: parameters)
        let response = try verifier.respond(to: prover.share)
        let (confirmation, proverKey) = try prover.finish(share: verifier.share, confirmation: response.confirmation)
        let verifierKey = try response.verify(confirmation)
        #expect(proverKey == verifierKey)
    }
}
