# swift-spake2plus

SPAKE2+ ([RFC 9383](https://www.rfc-editor.org/rfc/rfc9383)) in Swift: two sides that share a password agree on a key,
without revealing the password to whoever listens or pretends, and the side that checks it never stores it. On
[swift-crypto](https://github.com/apple/swift-crypto), without Foundation.

It implements the ciphersuite P256-SHA256-HKDF-SHA256-HMAC-SHA256, in its RFC form and in the one of draft 01, which
[Matter](https://github.com/mackoj/swift-matter) froze. Both pass their published test vectors.

> [!WARNING]
> No independent party has reviewed this code. Field arithmetic is written not to branch on secrets, but nobody has
> measured it for timing leaks.

## Usage

```swift
let parameters = SPAKE2Plus.Parameters(context: context, proverIdentity: [], verifierIdentity: [], keySchedule: .rfc9383)

// Once: derive the secret from the password with a slow function such as PBKDF2, and give the verifier its record.
let secret = try SPAKE2Plus.ProverSecret(w0s: w0s, w1s: w1s)
let record = try secret.verifierRecord()

// Each time:
let prover = try SPAKE2Plus.Prover(secret: secret, parameters: parameters)
let verifier = try SPAKE2Plus.Verifier(record: record, parameters: parameters)
let response = try verifier.respond(to: prover.share)
let (confirmation, proverKey) = try prover.finish(share: verifier.share, confirmation: response.confirmation)
let verifierKey = try response.verify(confirmation)  // the same key
```

A wrong password makes `finish` or `verify` throw.

## Installation

```swift
.package(url: "https://github.com/mackoj/swift-spake2plus", from: "0.1.0")
```

Swift 6.2 or later; macOS 13, iOS 16, tvOS 16, watchOS 9, visionOS 1, Linux.

## License

[MIT](LICENSE)
