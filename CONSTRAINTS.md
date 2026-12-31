# Constraints

Last reviewed: 2026-12-31

## Floor

- No new checker suppressions, disabled or skipped tests (`.disabled`, `withKnownIssue` without a linked issue), `fatalError("TODO")`-style stubs, or secrets in source.
- No deleted tests or removed assertions without a reason in the commit message.
- Test vectors stay identical to their published source.
- Do not weaken this file to make a change pass.

## Enforced checks

Run these before handing back a code change; each must pass.

| Dimension | Rule | Checked by |
|-----------|------|------------|
| Diff integrity | 0 whitespace errors | `git diff --check main` |
| Compilation | 0 errors, debug and release; warnings are errors | `swift build --build-tests` and `swift build -c release` |
| Behaviour | 0 failing tests, on macOS and Linux | `swift test` |
| Formatting | 0 lint findings, with swift-format 6.3 | `swift-format lint --strict --parallel --recursive Sources Tests Package.swift` |
| Public API | 0 breaking changes against the base branch, unless intended and called out in the pull request | `swift package diagnose-api-breaking-changes main` |
| Workflows and YAML | 0 findings | `actionlint`, `zizmor .github/workflows` and `yamllint --strict .` |
| Dependency budget | `SPAKE2Plus` imports only swift-crypto; no Foundation in `Sources/` | `! grep -rnE 'import Foundation' Sources` |
