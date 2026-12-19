# Lockfast architecture audit and proposal

Status: P1–P3 implemented and verified; P4–P12 queued under the approved architecture. The existing-system audit below records the original baseline (audit date: 2026-12-18; updated 2026-12-19).
Baseline HEAD: `272ec47136f382502f2502b40c07d4b32655ef44`, plus pre-existing working-tree changes. Findings describe that working tree, not merely HEAD.

## Existing system

Lockfast is a Linux-first, local password manager, not a network account service. Roughly 52,000 lines across the measured native sources/headers, tests, TUI, bridge, server, and browser modules represent substantial existing functionality. Generated assets and fuzz fixtures are additional material. The self-hosted parent repository launches the web service via blueprint.json; its token environment file and real vault directory were intentionally not read.

```mermaid
flowchart LR
  CLI[CLI: main.c] --> S[session.c]
  TUI[TUI: ANSI terminal] --> S
  Browser[Browser JS modules] --> HTTP[Bun server.ts: loopback HTTP]
  HTTP -->|framed stdin/stdout| Bridge[C bridge: command dispatch and policy]
  Bridge --> S
  Bridge --> DB[db.c and db_ext.c]
  S --> DB
  S --> Transfers[Transfer and recovery modules]
  Transfers --> DB
  DB --> SQLite[(SQLite: encrypted blobs)]
  DB --> Sodium[libsodium]
  S <-->|Unix socket: raw DEK cache| Agent[lockfast-agent]
```

The server spawns a persistent executable; it does not currently use Bun FFI. CLI/TUI link a shared static library. The bridge also links it, but contains business logic that other clients cannot reuse. One process-global web worker and active vault serve all tabs. Requests are serialized per bridge command, not bound to a client's vault context.

The v3 database wraps a random DEK with an Argon2id-derived KEK. XChaCha20-Poly1305 protects verifier, key wrapping, separate item metadata/secrets, recovery slots, extension blobs, and preferences with domain-separated AAD. Item UUID binding is a sound existing defense. SQLite structural data such as counts, sizes, IDs, and created_at remains observable. This is field encryption, not whole-file encryption.

VaultEntry is a fixed-size login-oriented struct: title 127, username 127, URL 255, password 255, notes 511 usable bytes; a single TOTP and passkey are supported. Separate encrypted entry_ext JSON holds item type, favorite/archive/trash flags, tags, extra URLs, long notes, sections, and password history. vault_prefs is another optional table. These additions are not a coherent versioned domain schema shared by all clients. Native encrypted backup serializes VaultEntry only.

## Repository coverage and quality

| Area | Files examined / inventory | Assessment |
| --- | --- | --- |
| Core contracts and session | include/*.h, src/vault.c, src/session.c | Useful UI-free foundation and guarded key ownership; session readiness and core types need to encompass newer semantics. |
| Storage | src/db.c, src/db_ext.c | Authenticated blobs, explicit SQL transactions in several paths, schema rejection and file checks; optional tables, split writes, fixed fields, and missing whole-domain backup create correctness gaps. db.c also has extensive indentation damage that obstructs review. |
| Crypto and recovery | crypto.c, bw_crypto.c, proton_crypto.c, pgp_sym.c, sss.c, totp.c | Primary vault uses established sodium primitives. Compatibility includes handwritten AES/Argon2/P-256/SHA-1/OpenPGP; tests and fuzzing help but are not independent cryptographic review. |
| Transfers | transfer.c, transfer_json.c, transfer_proton.c, transfer_1p.c, zip_mini.c | Broad real implementation. JSON/CSV parsing is repeated. 1PUX imports export.data, merges source vaults into the current database, and has no complete files/ attachment pipeline. Unsupported/lossy mappings require explicit reports. |
| Agent and runtime | agent_main.c, agent_client.c, runtime.c, sandbox.c, clipboard.c, service unit | Peer UID checks, bounded framing, monotonic expiration, max TTL, hardened unit, optional Landlock; same-user clients can retrieve raw DEKs. Four cache slots are a current capacity limit. |
| CLI and TUI | main.c, tui/*.c | Real operational clients, terminal sanitization and signal handling; legacy-only data views and duplicate UI/runtime orchestration need consolidation without losing terminal ergonomics. |
| Web transport and bridge | server.ts, lockfast_web_bridge.c, bridge_json.h | Strong host/origin/CSP checks exist. Large route/dispatch modules contain policy, custom parsing, global context, ignored errors, and plaintext temp transfer staging. |
| Browser UX | public/src/*.js, views/*.js, styles/*.css, index.html | Real three-pane app, ten templates, search, palette, editor, inspector, audit, TOTP, recovery, theme/density. Plain JS lacks a checked shared contract. app.js orchestration is large; accessibility and visual equivalence are not validated by code inspection. |
| Verification | tests/*.c, fuzz/*.c and corpora | Seven sanitizer suites and nine fuzz targets. Recent extensions have a small combined regression test; browser/HTTP/bridge failure and concurrency coverage is absent from CI. |
| Delivery and dependencies | Makefile, web/package.json, workflows, scripts, RPM spec, README/docs | Small runtime dependency set. Generated bundles can drift; CI builds bridge but does not bundle/check web assets. Releases package native clients only. Mutable workflow/container inputs and unpinned toolchain reduce reproducibility. |

Coverage is repository-wide inventory and targeted static review of architecture, trust boundaries, data flows, feature paths, and delivery, plus executable checks recorded in PROGRESS.md. It is not a line-by-line proof of every cryptographic implementation, a penetration test, or a completed visual/screen-reader review. No confirmed dead-code inventory can be inferred solely from text searches; removal requires call-graph/build and coverage evidence.

## A1: C11 + TypeScript + Bun FFI evaluation

| Option | Suitability | Decision |
| --- | --- | --- |
| C11 core + typed TS clients + bounded process IPC on Bun | Preserves investment and native clients, isolates native crashes, allows separate sandbox/lifecycle; incurs serialization and GC exposure for data deliberately sent to TS. | Recommended incremental baseline; strengthen existing IPC first. |
| C11 shared library through bun:ffi | Pointer/lifetime errors, shared address space, no key isolation, runtime ABI and callback risks; does not fix domain duplication or browser plaintext. | Do not commit. Bun explicitly marks it experimental and says not to rely on it in production. |
| Node-API addon | Bun documents this as the more stable native interface; still shares address space and adds binding/build maintenance. | Consider only for a measured bottleneck without raw-key API exposure. |
| Rewrite core in a memory-safe language | Could reduce memory corruption risk, but large compatibility/migration cost and no automatic crypto correctness. | Separate future ADR; no rewrite required for this roadmap. |

Reference: [Bun FFI documentation](https://bun.sh/docs/runtime/ffi), accessed 2026-12-18. There is no measured evidence that IPC is the current bottleneck. FFI reconsideration requires a supported-runtime matrix, independently reviewed handle-based API and ownership rules, sanitizer/fuzz/concurrency results, deployment provenance, and end-to-end benchmarks showing a material need. No DEKs, SQLite pointers, or caller-owned secret lifetimes may cross the proposed TS boundary.

C is conditionally suitable because the implementation already exists and uses sodium for vault cryptography. It requires strict ownership, checked arithmetic, explicit bounds, review of handwritten compatibility crypto, fuzzing, and independent review before a high-assurance release. TypeScript improves contracts but is not runtime validation or memory safety for native code. Bun remains a provisional web runtime, pinned and tested after approval; neither Bun nor JavaScript promises deterministic erasure of immutable strings.

## Proposed consolidation

One C application service owns validation, lifecycle, revisions, transfer mapping, vault identity, and transactions. db APIs become storage implementation details. CLI, TUI, and web call the same operations; UI templates consume a versioned category/field registry. Keep the static library for one-shot/offline CLI and TUI compatibility; evolve the local agent toward operation-oriented requests instead of widening raw key access.

Versioned IPC envelopes contain protocol version, request ID, operation, vault UUID, session generation, expected item revision, and bounded payload. Responses carry typed error codes and the same context. Enforce input/output/queue bounds, deadlines, cancellation, and fail-closed worker restart. Lock must fence queued operations and stale responses. Serialize complete mutations, not an arbitrary collection of transport calls. Events expose only minimal state and carry vault identity. Authenticate WebSocket handshakes as well as HTTP requests.

## Target logical domain model

| Entity | Identity and behavior |
| --- | --- |
| Profile / account namespace | Stable local UUID now; future remote identity is distinct. An account is not a vault filename. |
| Vault | Stable UUID, encrypted display metadata, key envelope, schema version, revision/generation and lock state. Initial implementation retains one independently keyed SQLite database per vault. |
| Collection | Local view of vault UUIDs across profiles; never grants access. Persist without leaking names of locked vaults. Existing entry.collection survives as a legacy organization label pending explicit migration. |
| Item | Stable UUID, vault UUID, category, revision, created/updated times, favorite, active/archive/deleted state, deletion time, sections and typed fields. Internal SQLite row ID is never global identity. |
| Field / section | Stable field IDs, type and concealment policy, ordered sections, explicit limits, multiple URLs/OTP/passkey fields where supported; lossless unknown-field preservation. |
| Revision | Encrypted immutable item snapshot, reason and sequence; atomic with mutation, retention explicit. Password history is a view over revisions, not a parallel authority. |
| Attachment / document | Random identity, encrypted manifest and chunked authenticated payload; quotas, hashes, interrupted-upload cleanup and revision references. Names/MIME are encrypted. |
| Tag | Encrypted organization metadata with stable semantics; nested tags supported. No accidental reinterpretation of Bitwarden organization permissions. |
| Recovery / device | Versioned key envelopes and revocation generations; device enrollment only when remote synchronization exists. |

Design new format/version and migration tests before DDL. Bind ciphertext to format, vault, item, field/blob kind, and revision using a reviewed construction; domain-specific subkeys may be derived with sodium rather than inventing primitives. Preserve legacy readers or fail safely before mutation. No plaintext disk search index. Cache only necessary decrypted summaries while unlocked and discard on lock; no assertion of perfect GC erasure.

## Multi-vault semantics and migration

Keep filenames as storage locations, UUIDs as identity. Registry discovers only explicitly enrolled paths; do not automatically open every .db file. Unlocking one vault never unlocks another implicitly. Collection/all-vault searches return only unlocked authorized summaries and identify their vault. Move/copy re-encrypts under the destination key, preserves supported data, and is resumable/idempotent. Across SQLite files, do not claim an atomic transaction: destination durability and verification precede source tombstone; an encrypted operation journal supports recovery and duplicate reconciliation.

Migration order: inventory formats; create synthetic fixture matrix; implement complete encrypted export/restore; verify integrity; migrate a copy transactionally; compare logical records/attachments; then switch the active path with rollback. Do not upgrade a live vault in place without a validated recovery path. Password changes rewrap keys; DEK rotation includes extensions, preferences, revisions, attachments, and cache invalidation. Revoking a recovery slot cannot invalidate old database copies.

## UI/UX reconstruction specification

Use public desktop documentation and screenshots to build an original Lockfast interface with familiar workflow structure: profile/collection switcher, navigation sidebar, scoped searchable item list, inspector, and explicit edit mode. Follow view scope consistently through search, counts, keyboard actions, security findings, and new-item destination. Reconstruct behavior before marking a screen complete.

Specify tokens for typography, spacing, color, elevation, focus, density, and light/dark/high-contrast themes. Support desktop three panes, tablet list/detail, and narrow single-pane navigation; selection and focus survive resize. Define empty/loading/error/locked/corrupt/read-only states, unsaved-change prompts, reversible archive/delete, field reveal/copy, large type, password history, OTP countdown, and bulk operations. Preserve per-vault view state without persisting secrets. Use WCAG 2.2 AA as the proposed acceptance target, semantic controls, visible focus, keyboard navigation, reduced motion, zoom/reflow, and screen-reader announcements that never announce concealed values automatically.

Global Quick Access, system tray, biometric unlock and platform autofill need actual OS/browser integration. An in-page palette and responsive browser layout do not satisfy desktop or mobile parity. Select a desktop host only after an integration/security spike; do not add a heavyweight UI runtime merely to resemble the reference.

## Performance and operational design

Measure synthetic 1k/10k/50k-item datasets, with environment and KDF timings separated. Investigate full metadata decrypt scans, per-item audit queries, full list DOM rerenders, whole-buffer transfer parsing, single-worker queue latency, and attachment memory use. Pagination/virtualization and an in-memory unlocked index must preserve Unicode matching and scope. Use bounded streaming and cancellation for large transfers. Optimize only against measured baselines; preserve authentication and validation checks.

Network synchronization, sharing, device enrollment, business permissions, and recovery are separate protocol projects. A loopback web server is not an E2EE sync backend. Before remote services, approve key distribution, authentication, replay/rollback detection, conflict/tombstone semantics, revocation limitations, and untrusted-server tests. Do not deploy the present server on a LAN or public interface as a shortcut.

## Implemented storage and transport changes

BK4 retains the 55-byte authenticated backup header and uses magic LOCKFASTBK4 with the existing header version field. Its plaintext payload begins with a nullable preferences string. Each item then contains a 16-byte UUID, the BK3 base item encoding, a creation-time string, nullable extension metadata and nullable extension secrets. Text lengths are unsigned little-endian 32-bit byte counts. UINT32_MAX denotes absence. Embedded NUL bytes, mismatched extension presence, trailing bytes, oversized fields and invalid counts fail the entire restore. Restore identity is UUID-based. Existing destination preferences take precedence and conflicting item contents abort the transaction.

Core `service.c` (`include/service.h`) and `model.c` (`include/model.h`) establish the shared domain and application layer across CLI, TUI, and `web/lockfast_web_bridge.c`, backed by `include/json_mini.h` for shared bounded JSON formatting/scanning. `model.c` owns the canonical 23-category and 11-field-type registry, strict UTF-8 byte validation, unknown-field preservation, `ModelQuery` grammar, CSPRNG secret generation, heuristic strength evaluation, and schema emission (`model_emit_schema_json`). At build time, `scripts/sync_web_schema.py` syncs the compiled C bridge schema into `web/shared/schema.json` and `web/public/src/schema_data.js` alongside checked TypeScript contracts in `web/shared/types.ts` (verified via `make web-ui-check web-check`). `db_ext.c` extends SQLite storage with additive encrypted v4 tables (`vault_schema_meta`, `entry_links`) and transactional `db_ext_migrate_to_v4`, invoked through `service_migrate_v4` only after master-password re-verification and `0600` pre-migration BK4 backup creation. Core `session_save_item` / `service_save_item` atomically write base and extension fields, update `pwHistory`, and check optimistic ciphertext-nonce revisions. Database opens use the `"lockfast_unix"` `sqlite3_vfs` wrapper with `SQLITE_OPEN_NOFOLLOW`, `-wal`/`-shm`/`-journal` symlink rejection, forced `0600` sidecar modes, and `dev`/`ino` continuity verification. Plaintext transfer staging on disk is eliminated via locked `sodium_malloc` buffer APIs (`*_buf`) streamed over bridge stdio (`import-buf`/`export-buf`). The HTTP service tracks random per-session cookies, binds WebSocket lifetimes, enforces passive vs. active idle/hard TTLs plus streaming route body caps, fences stale queues across lock/switch generation changes, and isolates `agentAllowed=false` vaults inside `--serve` without agent DEK caching. Multi-vault registry/collections, P5 UI reconstruction, and P6 immutable revision snapshots/attachments follow in P4–P6.

## P4 implementation and recovery semantics

Explicit registry enrollment maps stable vault UUIDs to paths and local namespaces. Collections persist UUID membership and the selected scope. Vault display names/icons/colors are encrypted within each vault and omitted while locked. Browser item keys combine vault UUID and item identity. CLI, TUI and web expose registry management and scoped workflows, with a bounded configurable unlocked-session cache.

Registry replacement uses a separate persistent lock inode and a fingerprint of the loaded JSON to reject stale writers. Workers re-read registry state and fence operations after external changes. Passive enumeration cannot evict unlocked sessions held by pending search results.

Cross-vault copy/move assigns a destination item UUID before writing a durable journal. Recovery reuses that identity and compares all supported item data before marking verification. Source/destination databases are locked against concurrent writers through final comparison and source deletion commit. A missing or edited destination preserves the source. An edited source causes a conflict and retains both copies for reconciliation. A persisted step marker alone never authorizes source deletion.

The local registry/journal stores plaintext identifiers, paths, namespace/collection names and operation state under 0600 permissions. It stores no item payload, display name or key. This deliberately uses the same local metadata boundary as existing plaintext database identifiers instead of adding another recovery key. Cross-vault associations remain observable to someone who can read this local configuration. Initial design language proposing an encrypted operation journal is superseded by this implementation decision. Cross-vault bulk metadata updates commit per vault and do not claim distributed atomicity.
