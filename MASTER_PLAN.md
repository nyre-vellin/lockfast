# Lockfast modernization master plan

Date: 2026-12-19. Status: implementation authorized by the user. P1, P2, and P3 complete and verified; ready for P4.

## Outcome and sequencing

Evolve the existing offline manager into a comprehensive independent alternative to the public 1Password 8 experience. Preserve working capabilities, make data loss and trust-boundary defects the first priority, and establish one domain model before multiplying clients or adding network services. Visual reconstruction is a full workflow phase, not the program's definition.

Recommended architecture: retain C11/libsodium/SQLite, introduce checked TypeScript contracts and clients incrementally, and harden the existing process boundary. Do not move key handling to experimental Bun FFI. ARCHITECTURE.md defines the proposal; SECURITY.md and FEATURE_PARITY.md provide the defect and capability registers.

The phases below are delivery gates, not calendar estimates. P0 is this initial authorized assignment. The user approved the full roadmap. Preserve progress and acceptance evidence in PROGRESS.md. Remote services, platform clients and enterprise features remain explicitly planned work, not promises that the current stack already supplies them.

## P0 — Repository audit and baseline (this assignment)

Deliver all six persistent documents, current/target architecture, evidence-classified findings, feature register, threat model, proposed stack decision and phased tests. Preserve dirty application files and inspect only synthetic test data. Acceptance: documents exist and cross-reference each other; exact baseline and test outcomes/limitations recorded; final approval request comes before source modification. Exit: user reviews findings and selects implementation scope.

## P1 — Prevent data loss and context errors

Depends on P0 approval. Addresses S01–S03 and F05/F41–F43 before schema redesign.

- Move whole-item create/update/duplicate into a single core transaction, including extension JSON and password history. Propagate read/write/allocation/commit errors; do not synthesize empty metadata after failed reads.
- Add explicit vault identity/session generation and expected revision to mutations; fence queued requests after lock/switch. Even before the full UUID registry, reject stale context deterministically.
- Design a complete encrypted backup version for all current persisted data, preserving BK1/2/3 reading. Describe excluded device-local secrets/recovery policy explicitly; a plaintext 1PUX file is not a replacement for encrypted backup.

Acceptance: inject failures after base write, extension write and commit; operation reports failure and original state remains. Restore a synthetic vault with every type, long notes, custom secrets, tags, flags, URLs, passkeys, OTP, preferences and history and deep-compare logical content. Open old fixtures unchanged. Two tabs with equal row IDs in different vaults cannot read/write the wrong item through stale requests. No new secrets in logs/temp files. Rollback: current v3 vault remains usable; new backup writer is versioned independently.

## P2 — Harden existing trust boundaries and delivery

Depends on P1. Addresses S04–S10/S14/S15/S17/S19.

- Authenticate WebSockets; introduce per-launch/session token lifecycle, resource/queue limits and typed transport errors. Stream transfers without routine plaintext temp staging.
- Unify lock policy and foreground activity semantics. Make status, passive refresh, OTP display and audit behavior explicit; preserve idle and hard TTL. Lock/suspend/agent death invalidates active reveals and pending replies.
- Analyze same-user DEK access, filesystem open races and handwritten crypto. Add adversarial tests and document residual risk; use independent crypto review to prioritize fixes.
- Pin supported compiler/libsodium/SQLite/Bun matrix and CI inputs, build browser assets in CI, check source/bundle drift, add redacted diagnostics and dependency/SBOM generation.

Acceptance: forged origin/host/token, unauthenticated WS, oversized frames/bodies, stalled worker and queue flood fail safely; no background unlock extension; no secret temp files during imports/exports except explicitly requested user export. Symlink/rename/WAL/SHM tests reproduce or close S10. Session/recovery/rotation failures leave a usable vault. All native suites pass under ASan/UBSan and leak checking on a supported environment. Existing nine fuzz targets pass smoke runs; bridge/1PUX/extension parsers gain bounded harnesses. A clean pinned build produces matching assets and installable artifacts. Independent review findings have explicit disposition; no unsupported security claims.

## P3 — Canonical model and application service

Depends on P1/P2. Addresses S11/S12/S20 and F06–F17/F21/F25/F26/F38.

- Specify logical schema, category/field registry, limits, lifecycle and query grammar. Use stable vault/item/field UUIDs and revisions. Consolidate all validation and mutation policy in core service operations.
- Introduce versioned storage migration and bounded IPC runtime schema; share TypeScript types with browser clients and validate at both ends. Migrate browser modules incrementally without adding a UI framework by default.
- Route CLI/TUI through the same service: category/section read/edit, lifecycle filters, history triggers, structured output/errors and explicit reveal controls. Consolidate parsers/runtime helpers only with preservation tests.

Acceptance: cross-client create/read/edit/archive/delete/restore conformance; Unicode byte boundaries and limits never silently lose data; unknown fields survive no-op edits. Migration on copies handles missing optional tables and corrupt records safely, preserves old data, verifies backup first and rolls back interrupted writes. CLI scripts receive documented stable exit codes/output. No parallel authoritative metadata representations remain without an explicit compatibility adapter.

## P4 — Multi-vault and collections

Depends on P3. Delivers F02–F04/F15/F16/F21.

Implement stable registry, enrollment, display metadata, rename/removal flow, independently keyed unlock state, All Vaults and real collection membership. Keep imported organization labels distinct. Add cross-vault search, copy/move, source/destination selection, per-vault state and cache isolation. Replace fixed four-slot assumptions with a bounded capacity policy supported by UX, not unlimited key retention.

Acceptance: at least three independently keyed synthetic vaults across two local namespaces; two collections with overlapping membership; locked vault contents never leak through lists/counts/search/security scans. Restart restores selected collection safely. Copy/move preserves every supported field and re-encrypts; terminate after each cross-file step and recover without data loss. Missing/offline vault and registry corruption have explicit states. Concurrent clients cannot confuse vault IDs or overwrite stale revisions.

## P5 — Reconstruct the complete local UI/UX

Depends on P3/P4; design specifications can start once P3 contracts stabilize. Delivers F05–F12/F19–F26.

Build original Lockfast tokens, pane layout, account/collection navigation, full category picker, list/search/sort, inspector, custom-field editor, notes, reveal/copy/large type, history, OTP, bulk organization, settings and onboarding. Keep terminal workflows first-class. Define and implement locked/loading/empty/error/corrupt/unsaved states, browser shortcut conflicts and narrow-screen navigation.

Acceptance: synthetic scripted task flows create/edit/find/copy/archive/restore/move items without mouse dependence; keyboard focus follows selection and returns after dialogs. WCAG 2.2 AA target includes manual screen-reader/contrast checks, zoom/reflow, reduced motion and concealed-value announcements. Approved reference-based screenshot matrix covers light/dark, cozy/compact, desktop/tablet/narrow layouts, long translated/Unicode text and empty/error states. Every displayed action has a working persistence path and survives reload; no fake data or inactive feature controls. Visual review does not waive backend criteria.

## P6 — Revisions, documents and reliable portability

Depends on P3–P5. Delivers F13/F14/F17–F19/F31/F41–F44.

Implement encrypted immutable revisions and restore, attachments/document records, item relations/custom icon assets, per-field password/OTP history policy, complete backup coverage and loss-aware imports. Preserve actual 1PUX file structure and source account/vault mapping where supported. Build a compatibility matrix for Bitwarden/Proton/CSV/1PUX: supported, rejected, or explicitly lossy per field/category/algorithm. No silent drops, no bogus hard-coded account identity as full fidelity.

Acceptance: all supported item types and files survive encrypted backup/restore; modified/missing chunks and manifest swaps fail authentication; quotas and interrupted upload cleanup work. Restore old revisions without discarding history. Malformed/oversized archives, unsupported compression/encryption and unmatched attachments report precise failure/loss before committing. Reference-derived synthetic fixtures, not only Lockfast's own writer, validate interoperability. Recovery kits and rotation include every new encrypted entity and prove rollback on failure.

## P7 — Accurate security assistance and measured performance

Depends on P3/P4/P6. Delivers F21/F27–F30 and S13.

Separate local strength/reuse/HTTP/expiry heuristics from verified breach/MFA/passkey availability. Add accurate password-change timestamps, duplicate-item analysis and encrypted suppression. Optional online data uses explicit opt-in, minimal disclosure and authenticated fresh datasets. Establish performance baselines and then optimize metadata search, audit scans, rendering, worker scheduling and transfer memory.

Acceptance: known positive/negative synthetic findings and explicit unknown/offline/stale states; no assertion that unstored MFA means disabled. Dataset tampering/rollback rejected according to documented policy. Record CPU/OS/memory/toolchain and p50/p95 for 1k/10k/50k datasets. Proposed initial targets on a documented desktop: 10k warm search p95 <=100 ms, selection <=100 ms, UI input <=100 ms, no >20% regression from P2 baseline; KDF latency measured separately and never weakened to meet UI targets. If baseline invalidates these targets, revise with evidence before optimization. Memory is bounded by documented quotas; no decrypted disk index.

## P8 — Browser credential integration

Depends on P2–P7. Delivers F10/F32/F33.

Implement browser extension and authenticated native messaging, login save/update/fill, card/identity filling, TOTP assistance, passkey registration/assertion and supported account-provider associations. Reuse core operations rather than expose a general vault API to content scripts. Specify iframe, origin/RP-ID, IDN and navigation behavior.

Acceptance: real synthetic websites and RP exercise save/fill/update and passkeys in each supported browser; deny wrong origin/RP ID, malicious frame, forged message, replay and absent user gesture; locked state blocks secret use. No private-key/raw-DEK delivery to page scripts. Compatibility limits are visible and documented. Browser review and independent protocol security review precede release.

## P9 — Desktop and developer integration

Depends on P2/P4/P6, and P8 where browser coordination is needed. Delivers F22/F23/F34–F40.

Select desktop host through a measured minimal-dependency spike. Implement global Quick Access, tray and session/suspend lock, OS-backed unlock, supported native app autofill, SSH key generation/import/signing with per-client approval, Git signing, stable Lockfast secret references and CLI read/inject/run. Keep account authentication, stored passkeys, and OS biometric key release distinct.

Acceptance: OS integration tests on each claimed desktop platform; user-authorized SSH/Git signing works without releasing keys; denied clients and expired approvals fail. Global shortcuts function outside browser focus. Biometrics cannot bypass locked/revoked key state and password fallback works. Child-process injection has documented exposure/redaction and exit/signal cleanup. No arbitrary shell execution from vault metadata. Unsupported platforms remain explicitly unsupported, not hidden behind compile guards.

## P10 — Account protocol and encrypted multi-device sync

Depends on P2/P3/P4/P6 and independent design review. Delivers F03/F44–F46.

Design self-hosted untrusted ciphertext service, authentication, device enrollment, optional second secret, account recovery, key distribution, offline operations, encrypted revisions/tombstones, conflicts, rate limits and replay/rollback detection. Choose established reviewed protocols/primitives; do not invent account auth or infer proprietary internals. Prototype against synthetic adversarial server only after protocol approval.

Acceptance: two devices create/edit offline, reconnect and resolve conflicts without silent overwrites; server database/logs cannot decrypt vault data. Replayed/stale state, revoked enrollment and cross-account access fail. Device loss/password/second-secret recovery flows are exercised; limitations of revoked access to previously downloaded data are explicit. Protocol and implementation receive independent review before any real-user service.

## P11 — Sharing and travel workflows

Depends on P10. Delivers F47–F49.

Implement shared vault membership and permissions, key grants/rotation, family/team recovery roles, expiring recipient-restricted encrypted share copies, share history/revocation, and device-specific Travel Mode removal/restoration. Do not use item labels as authorization or merely hide travel vaults.

Acceptance: authorization matrix covers every mutation/read/export/sign action; removed members receive no new keys; link expiry/recipient verification and replay tests pass. Share copies do not silently become live references. Travel removes designated local keys/data according to documented storage limits and restores only with fresh authorization. Previous copies/screenshots cannot be retroactively revoked; communicate this precisely.

## P12 — Cross-platform, enterprise and release readiness

Depends on relevant local/integration/account phases. Delivers F37/F40/F50/F51.

Complete platform-specific clients and mobile credential providers, secure updates, installation/uninstallation, redacted support diagnostics, backup operations and accessibility localization. Enterprise work includes scoped service accounts/API, organization policies, SSO/SCIM and audit trails under a separately reviewed authorization model. Ship capabilities in honest tiers; all missing parity rows stay tracked.

Acceptance: complete per-platform acceptance matrix, signed/verifiable artifacts and update rollback, dependency inventory/license review, reproducible build evidence, sustained fuzzing and independent security assessment, clean upgrade/restore drills and documented support/disclosure channels. No open P0 integrity/security blocker; P1 residual risks need explicit review disposition. Enterprise services require tenant isolation and least-privilege tests. Production source contains no placeholders/mocks, and obsolete paths are removed only after compatibility evidence.

## Test architecture and phase completion

| Layer | Required evidence |
| --- | --- |
| Cryptography | Known-answer and independent differential vectors; AEAD/AAD tamper, KDF bounds, nonce randomness tests; specialized external review of compatibility primitives. |
| Persistence | Transaction fault injection; corruption/swap/missing-table fixtures; schema upgrade/downgrade rejection; full encrypted restore comparison. |
| Session/agent/IPC | Fake clock, UID/socket permissions, max TTL, lock races, bounded framing, cancellation, stale generation, multi-process concurrency. |
| Transfers | Public-format synthetic fixtures and expected-loss matrix, malformed archives/CSV/JSON/PGP, cross-format preservation and parser fuzzing. |
| HTTP/browser | Authentication/origin/body limits, actual API workflows and browser DOM/focus/secret cleanup, stale-tab and switch races. |
| UX | Screenshot/task matrix, keyboard and assistive-technology checks; every visible action exercised through durable backend state. |
| Performance/release | Repeatable datasets/benchmarks, memory caps, pinned build/asset checks, SBOM/provenance/install/update/restore tests. |

For every completed phase, record revision, changed surfaces, exact checks, failure disposition, remaining risks and compatibility notes in PROGRESS.md. Link parity rows to executable evidence. Dependency additions and architectural departures get a concise ADR in ARCHITECTURE.md. Do not use a percentage-complete claim that conceals unimplemented account, platform or security work.

## Current execution

Implementation is authorized for the full roadmap. **P1, P2, and P3 changes and acceptance gates are complete and verified** in the working tree (`PROGRESS.md` and `PROGRESS_REPORT.md` record exact build, test, fuzz, differential crypto, SBOM, and residual-risk details). Execution is ready to advance to **P4 (Multi-vault and collections)** and continue sequentially through P12.
