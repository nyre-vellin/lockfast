# Lockfast Engineering Progress Report (P0–P4 Milestone)

**Date:** 2026-12-19
**Repository:** `/home/atlas/self-hosted/lockfast` (`v3.0.0-4-g272ec47-dirty`)
**Status:** **P0–P4 implemented and verified. P5–P12 remain.**

---

## 1. Executive Summary & Honest Completion Scope

Lockfast has completed the foundational stabilization, trust-boundary hardening, and canonical domain unification milestones (**P0–P3**) defined in [MASTER_PLAN.md](MASTER_PLAN.md):

- **Completed Phases (4 of 13 roadmap stages; 3 of 12 implementation phases P1–P12):**
  - **P0 — Audit & Architecture Baseline:** Complete (`AGENTS.md`, `ARCHITECTURE.md`, `MASTER_PLAN.md`, `FEATURE_PARITY.md`, `SECURITY.md`, `PROGRESS.md`).
  - **P1 — Data Integrity & Stale-Context Prevention (`S01`–`S03`):** Complete. Atomic whole-item persistence, complete BK4 encrypted backups, optimistic revision checks, HTTP/bridge generation fencing, and commit/trigger/OOM fault injection.
  - **P2 — Trust-Boundary & Delivery Hardening (`S04`–`S10`, `S14`–`S15`, `S17`–`S19`):** Complete. Hardened SQLite POSIX VFS (`lockfast_unix`), zero-temp-file in-memory transfers, per-session auth cookies, authenticated WebSocket revocation, server-enforced idle/hard TTLs, ownership-aware clipboard clearing, agent slot/rate controls, differential crypto verification, 3 new fuzzers (12 total), CycloneDX 1.5 SBOM, and redacted diagnostics.
  - **P3 — Canonical Domain Model, v4 Storage Migration & Cross-Client Service (`S11`, `S12`, `S20`):** Complete. Single-source C11 registry of **23 item categories** and **11 typed fields**, unified `service.c` transaction/lifecycle/query engine, additive encrypted v4 schema migration (`vault_schema_meta`, `entry_links`) gated by master-password verification + BK4 backup, build-time checked schema sync to JSON/TypeScript/JS, CLI conformance (`exit 0..5` & `--json`/`--reveal`), TUI parity, and updated WebUI.
- **Unimplemented Roadmap Phases (P4–P12):** Multi-vault registry & collections (`P4`), full desktop UI/UX reconstruction & WCAG 2.2 AA audit (`P5`), immutable item revision history/attachments & full 1PUX fidelity (`P6`), Watchtower heuristics calibration & performance benchmarks (`P7`), browser extension & WebAuthn passkeys (`P8`), desktop SSH/Git signing/Quick Access/biometrics (`P9`), remote E2EE sync & two-secret protocol (`P10`), vault sharing & Travel Mode (`P11`), and multi-platform/enterprise/reproducible release packaging (`P12`).

In plain engineering terms, **the offline cryptographic core, storage engine, IPC security boundary, canonical schema, and CLI/TUI/Web CRUD parity are now complete and hardened** (~25–30% of the total P1–P12 1Password 8 parity surface, reflecting completed core local foundations while UI reconstruction, multi-vault collections, revisions/attachments, browser extensions, desktop OS hooks, and network/team services remain queued in P4–P12).

---

## 2. Completed Deliverables by Phase

### P1 — Data Durability, Encrypted Backup & Context Isolation (`S01`, `S02`, `S03`)

- **Atomic Whole-Item Writes (`src/session.c`, `web/lockfast_web_bridge.c`):** `session_save_item` wraps SQLite base (`entries`) and encrypted extension (`entry_ext`) writes inside `SAVEPOINT save_item`. Fixed OOM propagation in `web/bridge_json.h` (`bjson_member_ex`) so memory exhaustion never silently drops keys or password history. Verified with `sqlite3_commit_hook` and SQLite trigger fault injection plus exhaustive C-heap/SQLite OOM sweeps.
- **BK4 Complete Encrypted Backup (`src/transfer.c`):** Retains the 55-byte authenticated header (`LOCKFASTBK4`) while serializing nullable `vault_prefs`, 16-byte item `entry_uuid`, base fields, passkeys, TOTP parameters, creation timestamps, nullable `entry_ext` metadata/secrets, and encrypted `pwHistory`, while preserving `BK1`–`BK3` backward-compatible reads and rejecting conflicts under existing UUIDs transactionally.
- **Generation & Optimistic Revision Fencing (`web/server.ts`, `src/db.c`):** Server tracks a worker vault generation checked at request ingress and queue execution (`409` on context drift); entry edits check ciphertext-nonce-derived revisions inside `BEGIN IMMEDIATE` to prevent blind overwrites across concurrent tabs or native clients.

### P2 — Security Hardening, Differential Verification & Supply Chain (`S04`–`S10`, `S14`, `S15`, `S17`–`S19`)

- **Filesystem & Sidecar Symlink Safety (`S10` — `src/db.c`):** Implemented `"lockfast_unix"` custom POSIX `sqlite3_vfs` + `sqlite3_io_methods` enforcing `SQLITE_OPEN_NOFOLLOW` on database and `-wal`/`-shm`/`-journal` sidecars, forcing `0600` sidecar permissions regardless of `umask`, validating parent directory chain ownership/mode via `O_DIRECTORY | O_NOFOLLOW`, and verifying `st_dev`/`st_ino` continuity across preflight open and SQLite handle bind.
- **Zero-Temp-File Plaintext Transfers (`S04` — `web/server.ts`, `src/transfer*.c`, `src/zip_mini.c`):** Removed all server-side `os.tmpdir()` / `fs.mkdtempSync()` staging. Implemented `sodium_malloc`-backed `*_buf` export/import/probe pipelines streamed as base64 chunks over hardened bridge stdio (`import-buf`/`export-buf`), with mandatory `confirmPlaintextExport: true` gating unencrypted formats.
- **HTTP Session Lifecycle, WebSockets, TTL & Body Caps (`S06`, `S09`, `S14`, `S15` — `web/server.ts`):**
  - Bounded 32-slot random per-session cookie store (`lockfast_sid`, `HttpOnly; SameSite=Strict`), `POST /api/auth/logout`, authenticated `/__webapp_ping` and `/__webapp_bye`.
  - Authenticated WebSocket upgrades (`/__webapp_ws`) bound to session SID, closing immediately with `4401` on sign-out/expiry and `1009` on frames >1024 bytes.
  - Server-side idle and hard TTL enforcement unified across `LOCKFAST_WEB_IDLE_LOCK_SEC`, `LOCKFAST_WEB_HARD_TTL_SEC`, and `vault_prefs.lockTimeoutSec`; passive endpoints (`/api/status`, `/api/audit`, `/api/totp-all`, `?passive=1`) never extend idle lifetime; lock cancels queued operations (`423`).
  - Streaming `readBoundedJson` enforces route-specific payload limits (`16 KiB`–`2 MiB`, returning `413`).
- **Clipboard, Memory Lifetime & Agent Controls (`S05`, `S08`, `S18`, `S19`):**
  - `src/clipboard.c` resolves `wl-copy`/`wl-paste`/`xclip` exclusively along verified owner/permission directory chains and invokes them via `execv()`, hashing copied secrets with `crypto_generichash` and wiping clipboard on expiry only when the live selection hash still matches `sodium_memcmp`.
  - `src/transfer_1p.c` eliminated realloc-grown secret copies on rich import arrays and guarantees `crypto_wipe` cleanup across all parser error exits.
  - `agent/agent_main.c`, `src/agent_client.c`, and `web/lockfast_web_bridge.c` add `--max-slots` (`1..4`), miss-burst cooldown throttling on `AGENT_OP_GET_DEK`, `SO_PEERCRED` PID checks (`cred.pid > 0`), and `LOCKFAST_NO_AGENT` + per-vault `vault_prefs.agentAllowed` DEK eviction while keeping `lockfast-agent` Landlocked strictly to its socket directory and `PR_SET_DUMPABLE=0`.
- **Differential Crypto, Fuzzing & Release Hygiene (`S07`, `S17`):**
  - Added `tests/crypto_oracle.c` & `tests/test_crypto_differential.py` cross-verifying Bitwarden AES-CBC/HKDF/PBKDF2/Argon2, OpenPGP symmetric encryption (+ real `gpg`), ZIP Deflate/Store, and Proton NIST P-256 / PKCS#8 DER against Python `cryptography`/`zipfile` and GnuPG.
  - Expanded fuzzing to **12 Clang libFuzzer + ASan + UBSan harnesses** by adding `fuzz_bridge_json`, `fuzz_1pux`, and `fuzz_ext_blobs` with seed corpora.
  - Added deterministic `make web-ui-check`, `make web-check`, `scripts/generate_sbom.sh` (CycloneDX 1.5 JSON), `scripts/diagnostics.sh` (redacted), and updated `.github/workflows/ci.yml`.

### P3 — Canonical Model, Application Service, v4 Schema & Client Parity (`S11`, `S12`, `S20`)

- **Shared Domain Model (`include/model.h`, `src/model.c`, `include/json_mini.h`):**
  - Consolidated JSON writer/scanner primitives in `include/json_mini.h` (including dynamic `vsnprintf` fallback for `bj_buf_fmt >= 128` bytes), removing duplicate encoding/entropy/validation routines across CLI, TUI, and bridge.
  - Defined the authoritative **23 item categories** (`login`, `note`, `card`, `identity`, `passkey`, `ssh`, `api`, `license`, `wifi`, `bank`, `password`, `document`, `crypto_wallet`, `database`, `driver_license`, `email_account`, `membership`, `outdoor_license`, `passport`, `reward_program`, `server`, `ssn`, `medical_record` + normalized aliases) and **11 custom field types** (`text`, `concealed`, `url`, `totp`, `email`, `date`, `monthYear`, `phone`, `address`, `sshKey`, `reference`).
  - Added strict UTF-8 and byte-length validators (`title` 127 B, `username`/`folder` 127 B, `url`/`collection`/`password`/`totp` 255 B, `notes` 511 B, `longNotes` 65,536 B, `extMeta` 65,536 B, `extSec` 131,072 B, `sections` 24, `fieldsPerSection` 32, `tagLength` 160 B, `tags` 32, `extraUrls` 16, `pwHistory` 20) that reject overflow rather than silently slicing multibyte text, plus UUIDv4 field/item IDs, unknown-field preservation across edits, canonical query matching (`ModelQuery`: `type:`, `tag:`, `status:`, `has:`, `is:`, `fav:`, `folder:`), unified `model_generate_secret`, and heuristic `model_eval_password_strength`.
- **v4 Encrypted Schema & Service Engine (`include/db.h`, `src/db_ext.c`, `include/service.h`, `src/service.c`):**
  - Added additive encrypted v4 tables `vault_schema_meta` and `entry_links`, wired DEK rotation over new blobs, and implemented `db_ext_migrate_to_v4` (transactional backfill verifying/synthesizing v4 metadata and UUIDs cleanly).
  - Implemented `service.c` with documented `ServiceStatus` codes (`SVC_OK=0`, `SVC_ERR=1`, `SVC_INVALID=2`, `SVC_LOCKED=3`, `SVC_NOT_FOUND=4`, `SVC_CONFLICT=5`) and unified `service_resolve_item_id`, `service_list_items`, `service_get_item`, `service_save_item` (auto-maintaining 20-entry `pwHistory`), `service_set_lifecycle`, and `service_migrate_v4` (verifying master password via `db_unlock_vault` + `sodium_memcmp` and writing a `0600` pre-migration BK4 backup before migration).
- **Single-Source Schema Sync & Web/Bridge Convergence (`scripts/sync_web_schema.py`, `web/shared/*`, `web/server.ts`, `web/lockfast_web_bridge.c`, `web/public/src/*`):**
  - `web/lockfast_web_bridge.c` exposes `schema`, `migrate-v4`, and `extSchemaVersion` in `status`, routes CRUD/list/reveal/totp/copy/gen/audit through `service.c`/`model.c`, and resolves individual secret fields via `sec:<field_uuid>`.
  - `scripts/sync_web_schema.py` extracts the live compiled C bridge schema into `web/shared/schema.json` and `web/public/src/schema_data.js`, verified via `--check` in `make web-ui-check` / `make web-check`; `web/shared/types.ts` defines checked TS schema/service contracts imported by `web/server.ts`.
  - `web/server.ts` enforces strict UTF-8 byte lengths, rejects `0x7f` DEL controls, supports all 11 field types and `sec:<uuid>` reveal/copy, and exposes `GET /api/schema` and `POST /api/migrate`. WebUI (`categories.js`, `icons.js`, `api.js`, `editor.js`, `inspector.js`, `views.css`) updated for all 23 categories, 11 field types, UUID field reveal/copy (`sshKey`, concealed), and re-bundled into `web/public/{app.js,styles.css}`.
- **CLI & TUI Conformance (`src/main.c`, `tui/tui_main.c`):**
  - CLI adds `schema`, canonical `list [query]`, `get <id|uuid> [--reveal]`, `totp`, `add`, `edit [--expected-rev]`, `item <archive|unarchive|trash|restore|delete> [--yes]`, and `migrate [--backup]` with `--json` mode (redacting secrets unless `--reveal`, routing prompts to `stderr`, returning deterministic JSON error `code` + exit codes `0..5`).
  - TUI adopts `service_list_items`/`service_get_item`/`service_save_item`/`service_set_lifecycle`, cycles all 23 categories in `EntryForm`, adds `tags` editing, `/` canonical operator queries, `'A'`/`'F'`/`'X'` archive/favorite/trash shortcuts, and sectioned detail inspection with concealed/`sshKey` masking.

---

## 3. Verification Matrix (Post-Final-Edit Execution)

All checks below ran after the final C/TS/JS/Python code edits under clean synthetic/temp vaults (`vault.db` remained untouched):

| Layer | Command / Harness | Exact Observed Result |
| --- | --- | --- |
| **Release & Debug Build + Bundle Determinism** | `make -j4 all tui agent web web-ui tui-debug agent-debug` + `make web-ui-check web-check` | **PASS** (exit `0`, zero warnings; `sync_web_schema.py --check` + Bun `server.ts`/ESM/test builds + byte-identical `app.js`/`styles.css` verified). |
| **Native ASan + UBSan + LSan Suites** | `make -j4 test` | **PASS** (`50/50` test functions across all **8** suites): `test_vault` (`22`, incl. `test_db_open_security_rejections`, `test_p1_commit_failure_and_full_bk4_matrix`, `test_p2_clipboard_security`, `test_p3_canonical_model_service_and_v4_migration`), `test_tui` (`5`, incl. `test_tui_canonical_queries_and_categories`), `test_agent` (`4`), `test_bw_crypto` (`6`), `test_proton_crypto` (`5`), `test_pgp_sym` (`3`, incl. `gpg` interop), `test_sss` (`3`), `test_fault_injection` (`2`, OOM sweeps `add=56`, `upd=59`, `bk4=65`, `rot=49`, `exp=51`). |
| **Differential Cryptography** | `make test-crypto-diff` (`tests/test_crypto_differential.py`) | **PASS** (`4/4`: `diff_bw_crypto`, `diff_pgp_sym`, `diff_zip_mini`, `diff_proton_ec_pkcs8` vs Python `cryptography`/`zipfile` & `gpg 2.4.9`). |
| **CLI Conformance & Cross-Client Parity** | `make test-cli` (`tests/test_cli_conformance.py`) | **PASS**: CLI `schema --json == web/shared/schema.json == /api/schema`, exit codes `0..5`, `--reveal` secret redaction, UTF-8 byte-limit rejection (`é`×64 = 128 B > 127 B), stale `--expected-rev` `5`, `--yes` delete safety, bidirectional CLI <-> Web mutations, `migrate --json` (`0600` backup + v4). |
| **Browser Logic Unit Tests** | `bun test tests/test_web_api.test.js` | **PASS** (`2 pass`, `0 fail`, `9 expect()` calls: context generation binding & reload, `?passive=1`, `/api/auth/logout`, WS `4401`). |
| **HTTP / Bridge E2E Workflows** | `python3 tests/test_web_workflows.py` | **PASS**: `workflows` + `workflows_security_policies` (save rollback, optimistic conflicts, 10-type BK4 export/import + all enc/plaintext streaming formats with `tmp_monitor` empty, `23`-cat/`11`-field/`sshKey` `sec:<uuid>` reveal, UTF-8 rejection, `/api/migrate`, WS `4401`, cookie expiry, `413` caps, idle lock vs passive polls, `agentAllowed=false` isolation). |
| **LibFuzzer ASan+UBSan Smoke (12 Targets)** | `make fuzz && make fuzz-smoke FUZZ_TIME=5` | **PASS** (**1,338,644** total runs, 0 crashes/leaks/UB): `fuzz_totp` (`181,166`), `fuzz_tui` (`127,451`), `fuzz_bw_json` (`62,430`), `fuzz_csv` (`38,991`), `fuzz_lockfast_backup` (`118,268`), `fuzz_bw_enc` (`103,291`), `fuzz_proton` (`54,442`), `fuzz_pgp` (`182,232`), `fuzz_sss` (`214,157`), `fuzz_bridge_json` (`174,956`), `fuzz_1pux` (`30,561`), `fuzz_ext_blobs` (`50,699`). |
| **SBOM, Diagnostics & Diff Hygiene** | `make sbom && make diagnostics && git diff --check` | **PASS**: CycloneDX 1.5 JSON written (`build/lockfast-sbom.cdx.json`: 3 dependencies, 7 artifact SHA-256 hashes, `0` npm deps); redacted diagnostics clean; zero whitespace errors. |

---

## 4. Security Posture & Disposition

- **Closed in P1–P3:** `S01` (atomic whole-item save + fault injection), `S02` (BK4 full domain backup/restore), `S03` (generation + revision concurrency fencing), `S04` (in-memory zero-temp-file transfer streaming), `S06` (authenticated WS + `4401` expiry revocation), `S09` (server-enforced idle/hard TTL vs non-extending passive routes), `S10` (`lockfast_unix` VFS `SQLITE_OPEN_NOFOLLOW` + sidecar `0600` + inode continuity), `S11` (cross-client lifecycle/query/history convergence), `S12` (single-source schema + UTF-8 byte validation without slicing + unknown-field retention), `S14` (route body limits, WS frame caps, queue cancellation on lock), `S15` (random per-session cookies + explicit logout), `S17` (SBOM, bundle determinism, CI pipeline gates), `S18` (verified-path `execv` clipboard + BLAKE2b digest clearing), `S19` (DEK rotation rollback/invalidation + full keyslot checks), and `S20` (consolidated JSON, validation, model, and service primitives).
- **Mitigated with Documented Residual Risk:**
  - `S05`: Hardened agent (`--max-slots`, cooldown throttling, `SO_PEERCRED`, `agentAllowed=false` bridge isolation), while preserving `PR_SET_DUMPABLE=0`. Residual risk: when `agentAllowed=true`, unsandboxed same-UID processes can still invoke `GET_DEK` over the user socket; operation-oriented signing/filling capabilities remain queued for P8–P9.
  - `S07`: Handwritten Bitwarden/Proton/OpenPGP/ZIP compatibility code passed KATs, differential Python/GPG tests, and continuous fuzzing; **independent external cryptographic review** remains required prior to broad release.
  - `S08`: C secret allocations use `sodium_malloc`/`crypto_wipe` with `realloc` leak paths eliminated; JavaScript/Bun immutable string lifetimes remain a platform limitation minimized by keeping secrets redacted unless explicitly revealed.
- **Open for P4–P12:** `S13` (P7 calibrated audit strength + optional opt-in breach/MFA datasets) and `S16` (P6/P10 full 1PUX archive/account/document fidelity & E2EE remote sync).

---

## 5. Toolchain, Artifacts & Source Snapshot

- **Measured Toolchain (`diagnostics.sh`):** Linux `7.3.9-300.fc45.x86_64`, GCC `16.2.1`, Clang `23.1.6`, Bun `1.4.5`, libsodium `1.0.22`, SQLite `3.54.1`, GnuPG `2.4.9`.
- **Source Footprint (`wc -l` across C/header/TUI/TS/JS/test/fuzz/scripts):** `64,552` lines; Web runtime npm dependencies: `0`.
- **Built Artifacts & Recorded SHA-256 (`build/lockfast-sbom.cdx.json`):**
  - `lockfast` (CLI, `591K`): `6bdc799a8992eb8de01155a73b78aab1f504f166287f481744019c09061996f1`
  - `lockfast-tui` (TUI, `278K`): `715aa1982458dee87ad3bf2ad62ff57861ab4e860327e97f62548d04ccbe23d7`
  - `lockfast-agent` (Agent, `37K`): `7eff38ae052dee8bc1693dacc38b2a3135ab9d788a3ff3996ac96e73a32c1491`
  - `web/lockfast-web-bridge` (Bridge, `656K`): `ebe9c8cd78df8e48fb0b28c0059ef7a0bdb54bdadddd20b915a70784fed6bf1d`
  - `web/server.ts`: `eb141201b86918cc8250708c0d3e325dd75797000b58ce7a20f66db8bee8184f`
  - `web/public/app.js` (`263K` bundled): `e75e5c1e8a2fa81cc048a47798f1b0db2c0794fd820227929286f3897623bdcf`
  - `web/public/styles.css` (`89K` bundled): `8c33dbf42ad6de283665cfd48769c7ba8ceaa029b10d889002140280232395d5`

---

## 6. Readiness Checklist for Next Milestone: Phase P4 (Multi-Vault & Collections)

With **P1–P3** merged and verified in the workspace, **P4** (`MASTER_PLAN.md` lines 48–55; capabilities `F02`–`F04`, `F15`, `F16`, `F21`) can begin cleanly with no blocking prerequisite defects:

1. **Encrypted Vault & Collection Registry:** Enroll vault paths by stable vault UUID + encrypted display metadata (`All Vaults`, explicit collections across overlapping vaults), preventing automatic directory scanning of unenrolled `.db` files or name leakage of locked vaults.
2. **Independent Unlock & Context Routing:** Route Web/IPC/service commands by explicit `vaultUuid`, preserve independent unlock state per vault (never auto-unlocking peers), and support concurrent unlocked capacity beyond fixed four-slot limits with bounded eviction UX.
3. **Cross-Vault Operations & Crash Recovery:** Implement cross-vault item search, scoped bulk actions, and re-encrypting copy/move with an encrypted operation journal ensuring crash-resumable durability and duplicate reconciliation across separate SQLite files.
4. **P4 Acceptance Gate:** Verify >=3 independently keyed synthetic vaults across >=2 local namespaces, >=2 overlapping collections, zero locked-vault metadata disclosure, restart view persistence, stale-revision/vault-ID rejection, and cross-file crash-step recovery.

## P4 completion review — 2026-12-19

The existing P4 branch work was reviewed and completed with move-recovery conflict protection, durable registry concurrency checks, worker fencing after external changes and safe bounded enumeration. CLI, TUI, HTTP and browser adapter paths use stable vault context and collections. All eight native suites passed, final targeted sanitizer regressions passed, and CLI/HTTP/browser adapter/build/schema checks passed. Detailed evidence and remaining boundaries are in PROGRESS.md. The preceding P0–P3 report and its proposed P4 next steps are retained as historical context.
