# Agent notes

`swift-spake2plus` is a Swift library, not an app: the SPAKE2+ password-authenticated key exchange on P-256. Usage is in `README.md`.

Read `CONSTRAINTS.md` before writing code. Do not weaken it to make a change pass.

## Project conventions
- Consult `CODING_STANDARDS.md` for review rules.
- Before the first edit of any task, create a sibling worktree on its own branch: `git worktree add -b <topic> ../swift-spake2plus-<topic> main`, and make every change there. The main checkout stays clean on `main`.
- RFC 9383 is the source of truth; cite the section a change follows. `.draft01` follows the draft that Matter froze.

## How to work
- **Plan first.** For a change spanning several files or with more than one reasonable reading, state your assumptions and a short plan (`step → verify: check`), then wait for approval. Name what is unclear instead of guessing.
- **Test first.** A bug gets a failing test that reproduces it; a feature gets a test that exercises it; a refactor keeps every existing test green before and after.
- **Smallest diff.** Every changed line traces to the request. Remove what your change orphans; mention, rather than delete, pre-existing dead code.

## Docs travel with code
`README.md` is the user documentation and DocC comments are the API reference. Update both in the same change as any API or behaviour change.

## Build and test
- `swift build` and `swift test`; one test with `swift test --filter <Suite>/<test>`. Pipe through `xcsift` for compact errors.
- CI tests Linux on each push and pull request. Its macOS job is started by hand: run `swift test` on a Mac before pushing.
- Format before handing back Swift changes, with the Swift 6.3 toolchain's swift-format, whose line wrapping the format check expects: `swiftly run swift-format format --in-place --parallel --recursive Sources Tests Package.swift +6.3`.

## Agent skills
Issues live in GitHub Issues (`docs/agents/issue-tracker.md`), with the default triage labels (`docs/agents/triage-labels.md`). Domain docs: `docs/agents/domain.md`.
