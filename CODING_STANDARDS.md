# Coding standards

Read during review. Each rule is a judgement call; mechanical rules live in `CONSTRAINTS.md`.

## Simplicity

- **Boring code.** The minimum that solves the stated problem: no options, parameters or variants nobody asked for, no protocol or abstraction with a single user. If it could be a quarter of the length, it should be.
- **Surgical diffs.** Every changed line traces to the request; adjacent code, comments and formatting stay as they were.
- **Matches its surroundings.** New code follows the naming, comment density and idioms of the file it lands in.

## Standard fidelity

- **The standard decides.** RFC 9383 is the source of truth; cite the section a change follows. `.draft01` follows the draft that Matter froze.
- **Bytes from the network are hostile.** Decoding never traps, whatever the input: it throws or returns `nil`, and every length and count has a bound.

## Compile-time safety

- **Make misuse unrepresentable.** Distinct kinds of value have distinct types.
- **Failures are typed values.** An optional return is for genuine absence, not to hide why something failed. Errors never carry a secret.
- **Sendable value types.** Public types are `struct`/`enum`, `Sendable` and `Hashable`. Shared mutable state lives in an `actor`; `@unchecked Sendable` needs a comment proving safety.

## Docs

- **Docs in the same change.** A stale doc is a defect: wrong documentation is worse than none.
- **Doc comments explain why.** Document constraints and references; skip restating names and signatures.

## Tests

- **Swift Testing only.** `@Suite`, `@Test`, `#expect`, `#require`; no XCTest.
- **Given / When / Then.** Each test has those three phases (comments when the test is longer than a few lines) and asserts one behaviour.
- **Isolated.** Each test builds its own values, so any order passes.
- **Published vectors first.** Where the standard or its reference implementation has test vectors, use them.
