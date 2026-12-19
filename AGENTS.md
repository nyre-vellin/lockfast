# Lockfast contributor instructions

## Current authorization

The user approved implementation of the full roadmap with “so implement all and get me summary what you did” and asked to continue. Proceed through the roadmap with tested, reviewable changes and keep PROGRESS.md current. Preserve pre-existing edits and use synthetic vaults only. Deployment and release are separate from local implementation.

## Product and implementation rules

- Build an independent password manager using public 1Password 8 documentation as behavioral reference. Do not copy proprietary code, branding, or artwork, or claim compatibility beyond verified behavior.
- Preserve CLI, TUI, agent, web, recovery, and existing transfer workflows. Existing working-tree edits belong to the user: inspect them, never reset, overwrite, or commit them incidentally.
- Read ARCHITECTURE.md, MASTER_PLAN.md, FEATURE_PARITY.md, SECURITY.md, and PROGRESS.md before implementation. Work in independently testable phases with explicit acceptance evidence.
- No placeholder features, mock production services, fake dashboards, abandoned implementations, or inactive controls presented as working features. Synthetic fixtures and test doubles belong only in tests.
- Prefer existing libsodium and SQLite facilities. Every new dependency needs a concrete purpose, maintenance/license/security evaluation, and an explanation of why existing facilities are insufficient.
- Keep cryptography and storage policy in the C core; clients adapt commands and render results. Do not add separate security semantics in TypeScript or browser code.
- C11 + TypeScript is the approved incremental direction. Bun FFI is not approved for production key handling. See architecture decision A1.

## Secrets and trust boundaries

- Use only newly generated synthetic vaults under a private temporary directory. Never read the user's default vault, credential environment files, production agent socket, real keys, or decrypted data.
- Never print plaintext credentials, keys, recovery shares, secret-bearing requests, or vault contents in logs, screenshots, command arguments, crash artifacts, or reports. Tests report assertions and counts.
- Use explicit test paths and a test-specific agent socket. Do not repurpose HOME or connect tests to existing services. Review tests for external tools and filesystem effects before execution.
- Use authenticated encryption and bounded parsing. Fail closed on corruption and unsupported versions. Do not silently truncate input or ignore failed writes.
- One logical item mutation must atomically preserve base data, extended fields, revisions, and lifecycle state. Vault identity and revision belong on every mutation request.
- No guarantee of JavaScript memory wiping, SSD secure erasure, protection against a compromised unlocked host, or revocation of previously copied secrets.

## Validation and delivery

- Before changes, record dirty files and baseline revision. Run builds/tests in an isolated source copy when validating an unapproved audit.
- After approved implementation, run checks appropriate to the affected layer: native ASan/UBSan tests, protocol and web tests, migration/restore tests, browser accessibility and workflow tests, and relevant parser fuzzing. Do not equate C unit tests with end-to-end coverage.
- Add meaningful regression tests for security, persistence, concurrency, and migration defects. Test invariants and failure modes, not implementation shape.
- Edit browser source modules and style modules; rebuild generated app.js/styles.css deliberately. Verify generated assets match source. Do not hand-edit both independently.
- Keep each phase reviewable and preserve migration rollback. Destructive conversion requires a verified backup and explicit handling of unsupported data.
- Update PROGRESS.md with completed work, commands/results, limitations, pending findings, and next phase. Update FEATURE_PARITY.md when acceptance evidence changes, and SECURITY.md when a threat or finding changes.
- Report observed facts, design risks, and unverified hypotheses separately. Never claim that an audit finds every possible defect or certifies security.

## Completion gate

A phase is complete only when its acceptance criteria pass, the result works through the relevant real client paths, documentation is current, and material limitations are disclosed. Do not publish, deploy, or release as part of a local implementation phase without authorization.
