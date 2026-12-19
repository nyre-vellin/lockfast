# Lockfast progress and audit record

Last updated: 2026-12-19. Current phase: P1–P4 implemented and verified (see PROGRESS_REPORT.md). P0 audit complete. The user authorized the full roadmap.

## Initial audit record

User authorized an initial repository audit and master plan, with findings presented for approval before application source changes. This task created only:

- AGENTS.md — contributor rules, current authorization, preservation and security invariants.
- ARCHITECTURE.md — existing system, repository coverage, stack evaluation, proposed service/data/IPC/UI architecture.
- MASTER_PLAN.md — P0–P12, dependencies, acceptance gates, rollback and validation requirements.
- FEATURE_PARITY.md — 51 capability rows, implementation evidence, gaps and public references.
- SECURITY.md — threat model, 20 findings, evidence classes, priorities and closure criteria.
- PROGRESS.md — this record.

No application source, generated browser asset, dependency, build/release configuration, deployment or real vault was intentionally modified. No commit, reset, installation or release was performed. A dedicated temporary source copy was used for executable checks. Initial file comparison after its release build found no differences between copied application/build sources and the working tree; regenerated app.js/styles.css also matched exactly.

## Audited baseline

- Repository: `/home/atlas/self-hosted/lockfast` (nested Git repository inside `/home/atlas/self-hosted`).
- HEAD: `272ec47136f382502f2502b40c07d4b32655ef44`.
- Existing changes: 36 modified tracked files and five untracked application files before this task; approximately 16,996 insertions / 14,336 deletions in tracked diff. They were preserved, not treated as audit changes.
- Existing untracked files: `src/db_ext.c`, `src/transfer_1p.c`, `web/bridge_json.h`, `web/public/src/categories.js`, `web/public/src/qr.js`. The new documentation adds six more untracked files.
- Measured native/header/test/TUI/server/browser module selection: about 52,000 lines (includes a small number of pre-existing object/dependency artifacts in the wc total). This is an approximate size, not a completeness metric.
- Runtime libraries observed through pkg-config: SQLite 3.54.1 and libsodium 1.0.22; Bun 1.4.5. These are local test versions, not a compatibility guarantee or vulnerability clearance.
- No pre-existing applicable AGENTS.md found in the project. New project instructions live under lockfast/ to avoid imposing password-manager rules on unrelated self-hosted applications.

Pre-existing modified tracked files:

```text
Makefile
agent/agent_main.c
include/agent.h include/db.h include/session.h include/totp.h include/transfer.h
src/agent_client.c src/db.c src/session.c src/totp.c
tests/test_agent.c tests/test_vault.c
web/lockfast_web_bridge.c web/server.ts
web/public/app.js web/public/index.html
web/public/src/api.js web/public/src/app.js web/public/src/dom.js
web/public/src/format.js web/public/src/icons.js web/public/src/state.js
web/public/src/views/command-palette.js web/public/src/views/editor.js
web/public/src/views/inspector.js web/public/src/views/item-list.js
web/public/src/views/lock-screen.js web/public/src/views/sidebar.js
web/public/src/views/totp-grid.js web/public/src/views/watchtower.js
web/public/styles.css web/public/styles/components.css
web/public/styles/layout.css web/public/styles/tokens.css web/public/styles/views.css
```

## Audit work completed

Repository-wide file inventory; architecture/module/build contract review; targeted cryptography/storage/session/agent/runtime/clipboard/sandbox review; CLI/TUI and transfer capability assessment; web HTTP/IPC/authentication and item mutation review; browser state/category/editor/inspector/list/navigation/audit/style inspection; test/fuzz/CI/release/install/RPM evaluation; parent launch configuration review without reading credential env files. Public 1Password desktop, categories, collections, history, shortcuts, Quick Access, browser fill/passkeys, Watchtower/privacy, 1PUX, SSH/CLI, Secret Key/security design, sharing and Travel Mode documentation was consulted. References and retrieval date are in FEATURE_PARITY.md.

The audit established real existing features and material divergence rather than treating Lockfast as an empty scaffold. It did not certify every line, independently review all custom crypto, execute production services, render a real user vault, or claim that static inspection discovers every possible defect.

## Verification performed

All executable checks used newly created temporary paths or in-memory synthetic databases. The temporary source workspace was `/tmp/lockfast-audit-1w32jaqv`, copied from the current source rather than git archive so existing untracked implementation files were included. No default vault or production agent socket was used by these checks.

| Check | Command / method | Result |
| --- | --- | --- |
| Clean native release and web bundles | `make -j2 all tui agent web web-ui` in temporary copy | PASS, exit 0, no warning/error lines in captured build log. CLI/TUI/agent/bridge linked and browser JS/CSS bundled. |
| Generated asset consistency | Compare rebuilt app.js/styles.css and copied source bytes with project | PASS; no differences. |
| First native sanitizer run | `make test` in temporary copy under sandbox | Environment-blocked: LeakSanitizer reported fatal ptrace/tracing incompatibility; make exit 2. Not classified as a product assertion failure or a passing run. |
| Native sanitizer rerun | User-approved `make test` outside sandbox tracing, same temporary copy | PASS, exit 0, all seven suites (vault, TUI, agent, Bitwarden crypto, Proton crypto/ZIP, PGP, Shamir/keyslots). ASan/UBSan instrumentation from Makefile; leak checking was not disabled. GnuPG bidirectional synthetic interoperability test also passed. |
| Native encrypted backup extension preservation | Temporary C harness linked against freshly built release core; creates two in-memory vaults, one synthetic base item plus extension metadata/long notes, exports .lockfast and restores into second vault | Reproduced S02: one exported, one imported, `extension_present=false`. This is a confirmed functional loss, despite passing existing suite. No secret values printed. |
| Small crypto API probe | Synthetic fixed-input libsodium call, prints return code only | An 8-byte keyed generic-hash tag is accepted by installed sodium (return 0). No false defect filed about current reuse-tag length. This does not establish collision resistance appropriate to every future use. |

Native suites include KDF/AEAD tamper checks, filesystem rejection cases, RFC TOTP, passkey and transfer roundtrips, Landlock, session/agent/CLI integration, extension rotation/deletion, simple 1PUX/CSV, AES/PBKDF2/Argon2/P-256 vectors, PGP interoperability and Shamir/keyslot recovery. Passing them does not close S01/S02/S03 or verify full reference compatibility.

Not performed: fresh fuzz campaigns, browser end-to-end/visual/screen-reader testing, HTTP/WS penetration tests, stale-tab concurrency reproduction, performance benchmarking, CVE/SBOM scan, cross-platform builds, destructive/crash migration drills, full independent crypto review or live remote-service testing. Nine fuzz harnesses and existing corpora were inventoried; their existence is not reported as a run. Scope-appropriate follow-up checks are acceptance gates in MASTER_PLAN.md.

## Findings and proposed decisions

Highest priorities:

1. **S01:** atomicity and ignored extension-write errors can cause incomplete saves presented as successful.
2. **S02:** encrypted backup omits newer extension data; confirmed by synthetic restore.
3. **S03:** global active-vault worker plus row-ID-only operations creates a stale-context integrity risk; adversarial reproduction remains pending.
4. **S04–S10/S14/S15:** plaintext transfer staging, same-user raw-key cache boundary, unauthenticated WebSocket status, crypto assurance, secret memory lifetime, lock policy, file-open races and resource/token lifecycle require hardening.
5. **S11–S20:** unify lifecycle/models/transfers, improve audit accuracy, validate migrations and delivery, and remove duplication with compatibility evidence.

Recommended stack decision: preserve C11/libsodium/SQLite, migrate browser contracts/modules toward TypeScript, and harden process IPC. Do not adopt bun:ffi for production key handling: [Bun's current documentation](https://bun.sh/docs/runtime/ffi) explicitly warns against relying on it in production. The user subsequently approved the roadmap. The implementation continues with C11, TypeScript and process IPC.

Feature priorities: complete local durability/security and shared domain behavior first; then real multi-vault collections and UI reconstruction; revisions/documents/portability and measured security/performance; browser/passkey integration; OS/developer tools; finally independently reviewed encrypted account sync, sharing/travel and cross-platform/enterprise work. The complete sequence and criteria are in MASTER_PLAN.md.

## Implementation authorization

The user approved the full roadmap with “so implement all and get me summary what you did” and asked to continue. The earlier audit-only authorization is historical. Work proceeds in dependency order with synthetic vaults. There is no pending approval request for local implementation.

## Implemented changes

- BK4 encrypted backup captures a consistent SQLite snapshot containing item UUIDs, creation times, all base fields/passkeys, complete extension blobs and vault preferences. BK1–BK3 readers remain supported. A restore preserves UUIDs, re-encrypts with the destination key and rolls back on conflicting content under an existing UUID. Existing destination preferences take precedence. Recovery slots, account passwords and agent sessions belong to the destination and are excluded intentionally.
- Core session_save_item wraps base and extension writes in a savepoint. Browser add, edit and duplicate now use it inside an outer transaction. Extension read failures and failed commits return errors. Metadata operations and bulk actions roll back failed writes.
- Inspector snapshots return a revision derived from fresh ciphertext nonces. Edits check that revision while holding the SQLite write transaction. This detects intervening native or browser updates without a schema migration. It is optimistic concurrency, not the full revision-history feature planned in P6.
- The HTTP service binds operations to a worker generation, checks it again at queue execution and invalidates it after lock, switch, key/password transitions or worker loss. Browser documents reload when generation changes so editors cannot inherit a newly selected vault. Full UUID-addressed multi-vault APIs remain part of P4.
- WebSocket upgrades require authentication. Session cookies are random per launch. Request body size, worker output and command queue limits bound resources. The lock API propagates agent-lock failures.
- **P2-A (S10 Filesystem open/WAL/SHM symlink & race hardening)**: Added `"lockfast_unix"` POSIX `sqlite3_vfs` + `sqlite3_io_methods` wrapper (`src/db.c`) applying `SQLITE_OPEN_NOFOLLOW` to primary files and `-wal`, `-shm`, `-journal` sidecars, enforcing `0600` even under permissive `umask`, verifying parent directory chain/UID/permissions (`O_DIRECTORY | O_NOFOLLOW`), and confirming `dev`/`ino` continuity across `open_and_verify_vault_file` -> `sqlite3_open_v2`.
- **P2-B (S04 Zero-temp-file plaintext transfer staging)**: Eliminated `node:os`, `os.tmpdir()`, `fs.mkdtempSync`, and temporary plaintext files in `web/server.ts`. Added `sodium_malloc` in-memory `*_buf` export/import/probe helpers across `src/zip_mini.c`, `src/transfer.c`, `src/transfer_json.c`, `src/transfer_proton.c`, and `src/transfer_1p.c` with base64 chunked streaming (`import-buf`, `export-buf` in `web/lockfast_web_bridge.c`), wiping every secret allocation in C and enforcing explicit server/UI `confirmPlaintextExport` consent for unencrypted formats.
- **P2-C (S06/S09/S14/S15 Cookie lifecycle, WS binding, idle/hard TTL & route caps)**: Replaced static launch cookies with bounded 32-slot `webSessions` tracking per-session idle/hard expiry (`POST /api/auth/logout`, authenticated `/__webapp_ping` & `/__webapp_bye`), bound WebSocket connections to cookie SID (`ws.close(4401)` on logout/expiry, `1009` on oversized frames), unified `LOCKFAST_WEB_IDLE_LOCK_SEC` / `LOCKFAST_WEB_HARD_TTL_SEC` / `vault_prefs.lockTimeoutSec`, enforced non-extending passive semantics (`status`, `audit`, `totp-all`, `list passive`, `totp passive`, `?passive=1`), queued-task lock fencing (`423`), visibility/wake expiry checks, and streaming `readBoundedJson` route body limits (`16 KiB` / `32 KiB` / `64 KiB` / `2 MiB` -> `413`).
- **P2-D (S05/S07/S08/S17/S18/S19 Clipboard, secret lifetimes, agent hardening, differential crypto, fuzzers & delivery)**:
  - Hardened `src/clipboard.c` to resolve `wl-copy`/`wl-paste`/`xclip` strictly through verified owner/permission directory chains, invoke binaries with `execv()` (never `execvp()`), digest copied secret via `crypto_generichash`, and clear on expiry only if current clipboard digest matches `sodium_memcmp`.
  - Replaced `realloc` on `ImportedRichEntry` arrays and ensured `crypto_wipe` cleanup across CSV/1PUX error paths in `src/transfer_1p.c`.
  - Added `--max-slots` (`1..4`), miss-burst cooldown throttling on `AGENT_OP_GET_DEK`, `SO_PEERCRED` PID validation (`agent/agent_main.c`, `src/agent_client.c`), and `LOCKFAST_NO_AGENT` + per-vault `vault_prefs.agentAllowed` DEK eviction/bridge isolation in `web/lockfast_web_bridge.c` while keeping production `lockfast-agent` Landlock strictly confined to its socket directory.
  - Added `tests/crypto_oracle.c` & `tests/test_crypto_differential.py` cross-checking `bw_crypto`, `pgp_sym` + `gpg`, `zip_mini`, and `proton_crypto` NIST P-256 / PKCS#8 DER against Python `cryptography` / `zipfile` / GnuPG.
  - Added 3 bounded fuzzers (`fuzz/fuzz_bridge_json.c`, `fuzz/fuzz_1pux.c`, `fuzz/fuzz_ext_blobs.c`) with initial seed corpora, deterministic `make web-ui-check`, `make web-check`, `scripts/generate_sbom.sh` (CycloneDX 1.5 JSON), `scripts/diagnostics.sh` (redacted), and updated `.github/workflows/ci.yml`.
- **P3-A/B (S11/S12/S20 Canonical domain model, storage v4 migration & application service)**:
  - Added shared JSON writer/scanner primitives in `include/json_mini.h` (replacing duplicated encoders in `web/bridge_json.h` and callers with dynamic `vsnprintf` fallback on `bj_buf_fmt >= 128` bytes).
  - Created `include/model.h` & `src/model.c`: single-source registry of 23 categories (`login`..`medical_record` + aliases) and 11 typed custom fields (`text`, `concealed`, `url`, `totp`, `email`, `date`, `monthYear`, `phone`, `address`, `sshKey`, `reference`), strict UTF-8 & byte-limit validators (`title` 127, `username`/`folder` 127, `url`/`collection`/`password`/`totp` 255, `notes` 511, `longNotes` 65536, `extMeta` 65536, `extSec` 131072, `sections` 24, `fieldsPerSection` 32, `tagLength` 160, `tags` 32, `extraUrls` 16, `pwHistory` 20), UUIDv4 generator, unknown-field preservation across no-op edits, canonical query parser (`type:`, `tag:`, `status:`, `has:`, `is:`, `fav:`, `folder:`), unified `model_generate_secret`, `model_eval_password_strength`, and `model_emit_schema_json`.
  - Extended `include/db.h` & `src/db_ext.c`: added additive encrypted v4 tables `vault_schema_meta` and `entry_links`, updated DEK rotation across new v4 blobs, and implemented `db_ext_migrate_to_v4` (transactional backfill verifying/synthesizing v4 metadata and item `entry_uuid`s without altering readable v3 layouts).
  - Created `include/service.h` & `src/service.c`: shared application service exporting `ServiceStatus` (`SVC_OK=0`, `SVC_ERR=1`, `SVC_INVALID=2`, `SVC_LOCKED=3`, `SVC_NOT_FOUND=4`, `SVC_CONFLICT=5`) and `service_resolve_item_id`, `service_list_items`, `service_get_item`, `service_save_item` (including automatic 20-entry `pwHistory` push), `service_set_lifecycle`, and `service_migrate_v4` (requiring master password re-verification via `db_unlock_vault` + `sodium_memcmp` and writing a `0600` pre-migration BK4 backup first).
- **P3-C (Web bridge, checked TS/JS schema contracts & 23-category WebUI)**:
  - Refactored `web/lockfast_web_bridge.c` to delegate `list`, `inspect`, `reveal`, `totp`, `copy` (including `sec:<field_uuid>` resolution via `bridge_find_sec_field_value`), `add`, `update`, `set-meta`, `gen`, `gen-rich`, and `audit` to `model.c`/`service.c`, plus added `schema` and `migrate-v4` commands and `extSchemaVersion` in `status`.
  - Created `scripts/sync_web_schema.py` to generate `web/shared/schema.json` and `web/public/src/schema_data.js` from the compiled C bridge, created `web/shared/types.ts` with checked limits/categories/field-types/service exit codes, and added `web-schema` + `--check` enforcement in `Makefile`.
  - Updated `web/server.ts` (importing `./shared/types`, strict UTF-8 byte-length validation, rejecting `0x7f` DEL controls, supporting all 11 field types, `field.id`, `sec:<uuid>` reveal/copy, `GET /api/schema`, and `POST /api/migrate`) and updated browser modules `web/public/src/{categories.js,api.js,icons.js,views/editor.js,views/inspector.js}` + `web/public/styles/views.css`, re-bundling `web/public/app.js` and `web/public/styles.css`.
- **P3-D (CLI & TUI parity + conformance coverage)**:
  - Updated `src/main.c` (`schema`, canonical `list`, `get [--reveal] [--json]`, `totp [--json]`, `add`, `edit [--expected-rev]`, `item <archive|unarchive|trash|restore|delete> [--yes]`, `migrate [--backup] [--json]`), deterministic JSON errors (`ok`/`code`/`status`/`error`) & exit codes `0..5`, `--json` prompt routing to `stderr`, secret redaction unless `--reveal`, and `tui/tui_main.c` (all 23 categories cycle in `EntryForm`, `tags`, `service_*` CRUD/lifecycle shortcuts `'A'`/`'F'`/`'X'`, `/` canonical operator queries, sectioned inspector with concealed/`sshKey` masking).
- Partial note/metadata edits preserve unrelated extension fields. The server rejects oversized custom fields/arrays rather than silently slicing them. The editor retains all seven supported field types, including concealed OTP fields.
- Extension getters release unrequested decrypted buffers and propagate optional-table inspection errors. Audit date conversion uses SQLite unixepoch. MFA labels describe stored OTP/passkey data without claiming to know a provider's actual MFA state.
- CI now builds browser assets with a pinned Bun version, checks bundle drift and runs a Python integration test against the real service/agent/bridge. The backup fuzzer exercises BK4 as well as legacy payloads.

## Implementation verification

- Release builds (`make -j4 all tui agent web web-ui`) passed without compiler warnings, and browser source/bundle verification (`make web-ui` diff check) confirmed `web/public/app.js` (243.96 KB, 16 modules) and `web/public/styles.css` (89.95 KB, 5 modules) match deterministically.
- Completed P1 remaining acceptance gates and fixes:
  - Fixed a real OOM bug caught by fault injection in `web/bridge_json.h`: added `bjson_member_ex` (with zero-allocation unescaped key matching plus explicit `-1` OOM/error propagation) so `bjson_merge_objects`, `bridge_rebuild_ext_meta_json`, and `bridge_rebuild_ext_sec` never silently treat OOM as "key missing" and duplicate/drop keys or password history.
  - Hardened `session_rotate_dek` (`src/session.c`) to verify writable DEK page access before committing `db_rotate_dek` and invalidate agent cache consistently on disk rotation; wiped `old_pw`/`e` before freeing on `update`/`add`/`duplicate` error paths (`web/lockfast_web_bridge.c`).
  - Added `test_p1_commit_failure_and_full_bk4_matrix` in `tests/test_vault.c`: verifies `sqlite3_commit_hook` aborts on `session_save_item` create, `db_rotate_dek`, and `restore_snapshot` (`transfer_import_lockfast`), trigger-forced `SAVEPOINT save_item` rollback on `entry_ext`, full 10-item-type (`login`, `note`, `card`, `identity`, `passkey`, `ssh`, `api`, `license`, `wifi`, `bank`) + all 7 custom field types + multiline notes + tags + `favorite`/`archived`/`trashedAt` + `extraUrls` + passkey + 8-digit/45s TOTP + `vault_prefs` + `pwHistory` BK4 roundtrip with `entry_uuid`/`created_at` fidelity, idempotency, wrong-password rejection, and conflicting-UUID rollback.
  - Added `tests/test_fault_injection.c` (`test_fault_injection` in `Makefile`): wraps C heap/libsodium allocations (`--wrap=malloc/calloc/realloc/sodium_malloc/sodium_allocarray`) and SQLite allocator (`SQLITE_CONFIG_MALLOC`) to exhaustively inject OOMs across `bjson_merge_objects`, `bridge_rebuild_ext_meta_json`, `bridge_rebuild_ext_sec`, `session_save_item` create (`add=56`) and update (`upd=59`), BK4 `transfer_import_backup_payload` (`bk4=65`), plus sampled KDF paths `db_rotate_dek` (`rot=49`) and `transfer_export_lockfast` (`exp=50`), asserting integrity (`PRAGMA integrity_check == ok`) and intact baseline state.
  - Expanded `tests/test_web_workflows.py`: verified cross-vault `409` fencing across `GET`/`PUT`/`POST reveal`/`POST duplicate`/`DELETE` on colliding row IDs, masked `pwHistory` with `hist:0` reveal and `BEFORE UPDATE ON entry_ext` rollback, full 10-type matrix BK4 `/api/export` -> fresh vault `/api/import` fidelity, and zero plaintext secrets in `/api/status`.
- Full test execution after final P1 edits:
  - `make test`: all 8 native suites passed (`test_vault`, `test_tui`, `test_agent`, `test_bw_crypto`, `test_proton_crypto`, `test_pgp_sym` incl. `gpg`, `test_sss` under ASan+UBSan+LSan, plus `test_fault_injection`).
  - `build/fuzz/fuzz_lockfast_backup -max_total_time=5`: 122,118 executions in 6s, zero crashes/leaks.
  - `bun test tests/test_web_api.test.js`: 1 pass, 0 fail (4 `expect()` calls).
  - `python3 tests/test_web_workflows.py`: PASS.

- Full **P2 + P3** verification run after final code/test edits:
  - Release & debug builds (`make -j4 all tui agent web web-ui tui-debug agent-debug`, `make web-ui-check`, `make web-check`, `make sbom`, `make diagnostics`): PASS, zero compiler warnings; CycloneDX 1.5 SBOM built at `build/lockfast-sbom.cdx.json` (3 runtime dependencies, 7 binary/bundle SHA-256 hashes, 0 npm runtime deps); `scripts/sync_web_schema.py --check` passed.
  - Native ASan+UBSan+LSan suites & OOM fault injection (`make -j4 test`): all 8 suites passed cleanly — `test_vault` (incl. `test_db_open_security_rejections`, `test_p1_commit_failure_and_full_bk4_matrix`, `test_p2_clipboard_security`, `test_p3_canonical_model_service_and_v4_migration`), `test_tui` (incl. `test_tui_canonical_queries_and_categories`), `test_agent`, `test_bw_crypto`, `test_proton_crypto`, `test_pgp_sym` (incl. `gpg`), `test_sss`, and `test_fault_injection` (`add=56 upd=59 bk4=65 rot=49 exp=51`).
  - Differential crypto verification (`make test-crypto-diff`): `diff_bw_crypto`, `diff_pgp_sym`, `diff_zip_mini`, and `diff_proton_ec_pkcs8` ALL PASS.
  - CLI & Web conformance (`make test-cli`, `bun test tests/test_web_api.test.js`, `python3 tests/test_web_workflows.py`): `test_cli_conformance.py` PASS (schema parity vs `web/shared/schema.json`, exit codes `0..5`, `--reveal` redaction, UTF-8 byte-limit rejection, optimistic revision conflict, CLI <-> Web cross-client mutations, `migrate --json` backup + v4 upgrade); `test_web_api.test.js` 2 pass / 0 fail (9 assertions); `test_web_workflows.py` PASS (zero-temp-file `import-buf`/`export-buf`, WS `4401` / cookie expiry, `413` limits, server idle lock vs passive endpoints, `agentAllowed=false` isolation, 23-category/11-field CRUD, `sshKey` `sec:<uuid>` reveal, UTF-8 rejection, `/api/migrate` backup & v4 status).
  - 12-target Clang ASan+UBSan libFuzzer smoke campaign (`make fuzz && make fuzz-smoke FUZZ_TIME=5`): zero crashes, leaks, or UB across all 12 targets (`fuzz_totp`: 181,166; `fuzz_tui`: 127,451; `fuzz_bw_json`: 62,430; `fuzz_csv`: 38,991; `fuzz_lockfast_backup`: 118,268; `fuzz_bw_enc`: 103,291; `fuzz_proton`: 54,442; `fuzz_pgp`: 182,232; `fuzz_sss`: 214,157; `fuzz_bridge_json`: 174,956; `fuzz_1pux`: 30,561; `fuzz_ext_blobs`: 50,699 runs). `git diff --check` passed cleanly.

## P4 review and completion — 2026-12-19

The user requested review/completion of the existing P4 working tree and a GitHub push. The starting branch was gemini at 2e8b88d, tracking origin/gemini, with 34 modified P4 implementation/test/UI files. Those changes are included in this milestone along with the fixes below.

- Reviewed the enrolled UUID registry, namespaces, encrypted vault display metadata, persisted All Vaults/collection selection, independent unlock slots, vault-scoped item identities, CLI/TUI commands, UI management flows, aggregated search/audit/OTP and cross-vault copy/move.
- Fixed move recovery that trusted a persisted VERIFIED marker or merely decryptable destination. Recovery now compares all base fields, passkeys, creation time and full extension blobs with the current source, holds both databases against writers through comparison/source commit, resolves identities by UUID only and refuses changed/missing destination data. Wrong vault sessions and active outer transactions are rejected. Source link cleanup and deletion share the same transaction. Read-only destination errors propagate a failure status.
- Added process-level registry write locking and persisted-content fingerprints. A stale CLI/web snapshot cannot overwrite another client's registry mutation. Enrollment adopts an existing database's UUID and rejects mismatches.
- Long-lived web workers detect external registry changes, fence stale commands and refresh state. Fresh commands discard unpersisted in-memory registry mutations after failures. The HTTP generation changes when registry state changes.
- Fixed passive vault enumeration and scope search evicting sessions while result rows retained pointers into the slot array. Passive operations now respect capacity without eviction, while explicit unlock retains the bounded LRU policy.
- Rebuilt generated browser bundles and added CLI conformance to CI.

### P4 validation

- Release CLI/TUI/agent/bridge builds, make web-ui-check, make web-check, and git diff --check passed. Initial bundles were stale and were rebuilt. Some checks launched during linking hit a transient executable permission/startup error; sequential checks after the build passed.
- make test passed all eight native suites with ASan/UBSan/leak checks, including P4 registry/collection/crash-journal coverage and allocation-fault tests.
- A targeted sanitizer driver rebuilt from the final source passed additional registry lost-update, wrong-session, changed-source, changed-destination, missing-destination, read-only destination and resumed-move regressions.
- tests/test_cli_conformance.py passed, including namespace/vault/collection management, copy/move and CLI/web interoperability.
- bun test tests/test_web_api.test.js passed three tests and 16 assertions.
- tests/test_web_workflows.py passed, including >=3 independently keyed vaults across local namespaces, overlapping collection scope, locked-vault non-disclosure, scoped bulk actions, interrupted/resumed transfer, restart persistence, external CLI registry fencing and repeated searches at a two-slot limit.

### P4 boundaries

Registry namespace/collection names, file paths, UUIDs and transfer identifiers/state are local plaintext metadata protected by user ownership and 0600 permissions. Vault display metadata and item secrets remain encrypted. The journal contains no item payload or encryption key. This minimal-metadata design replaces the initial proposed encrypted journal and its privacy limitation is explicit in ARCHITECTURE.md. Cross-file transfer commits are recoverable steps. Multi-vault bulk metadata commits are per-vault and do not provide a distributed transaction. Browser visual/accessibility acceptance remains in P5.

## Outstanding work

P5–P12 remain on the approved roadmap, including UI/accessibility acceptance, immutable item history/documents, calibrated security assistance, browser/OS integrations, encrypted account sync, sharing and enterprise features. Existing residual risks in SECURITY.md remain tracked. This P4 milestone does not establish full 1Password parity.
