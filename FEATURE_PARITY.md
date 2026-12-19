# Lockfast feature parity register

Date: 2026-12-19. Status: P1–P3 complete and verified; P4–P12 authorized and queued. The register retains original audit evidence except where updated below.

The target is independently implemented behavioral, functional, architectural-property and visual parity where practical. Public documentation cannot establish proprietary internal architecture. The reference baseline is the 1Password 8 desktop experience, browser integration and developer workflows, with platform/plan restrictions retained in acceptance specifications. This is a capability inventory, not a claim that every undocumented behavior or future feature has been enumerated.

Evidence labels: **Implemented** = a real path exists, not necessarily fully validated; **Partial** = material limitation; **Missing** = no implementation found in repository; **Unverified** = cannot establish by static inspection. No row is certified full parity in this initial audit. Phase IDs refer to MASTER_PLAN.md. Security IDs refer to SECURITY.md.

## Local vault and item workflows

| ID | Reference capability | Current Lockfast evidence / gap | State | Phase / acceptance evidence |
| --- | --- | --- | --- | --- |
| F01 | Create/unlock/lock vault and change password [R1,R14] | C core, session, all frontends; key hierarchy real, policy differs between clients. | Implemented | P1/P2: shared lifecycle and tamper tests across clients. |
| F02 | Multiple vaults [R2] | Explicit UUID enrollment, encrypted display metadata, create/rename/remove, independent unlock and bounded slots across CLI/TUI/web. | Implemented (P4 local) | Native, CLI and HTTP P4 conformance. |
| F03 | Multiple accounts and All Accounts [R1,R2] | Local namespaces and All Vaults aggregation are implemented. Remote accounts remain in P10. | Partial (P4 local) | Namespace/scope persistence and isolation tests. |
| F04 | Collections as groups of vaults [R2] | Persisted overlapping UUID memberships and selected collection across restarts, distinct from imported organization labels. | Implemented (P4 local) | Native overlapping-collection and HTTP restart tests. |
| F05 | Login CRUD, concealed fields, reveal/copy [R1] | C core `service.c` transactional CRUD + CLI/TUI/Web reveal & copy incl. `sec:<uuid>`. UX large-type polish pending P5. | Partial | P1/P3: transactional rollback, OOM checks, `sec:<uuid>` reveal tests (`test_web_workflows.py`, `test_cli_conformance.py`). |
| F06 | Full item category registry [R3] | Single-source 23-category registry in `model.c` synced to `web/shared/{schema.json,types.ts}`, `schema_data.js`, CLI & TUI. | Implemented (Model/CLI/TUI/Web API) | P3/P5: schema parity & CRUD verified; bespoke P5 category picker/form layouts pending. |
| F07 | Password, Document, Crypto Wallet, Database, Driver License, Email Account, Medical Record, Membership, Outdoor License, Passport, Reward Program, Server, Social Security Number [R3] | All 23 reference categories modeled, validated (UTF-8 byte limits), serialized, and editable across CLI, TUI, and Web. Document file attachments wait for P6. | Partial (P3 Schema/CRUD) | P3/P5/P6: 23-category & `sshKey`/typed-field tests pass; bespoke P5 forms & P6 attachments pending. |
| F08 | Custom sections and typed fields [R1,R3] | `model.c`/`service.c`/`server.ts` enforce all 11 field types, UUID field IDs, UTF-8 byte bounds (reject overflow without slicing), and preserve unknown fields. | Implemented (P3) | P3: `test_vault.c`, `test_web_workflows.py`, `web-ui-check` verified unknown-field survival and `sshKey` reveal. |
| F09 | Long notes and Markdown [R3] | Lossless UTF-8 `longNotes` (64 KiB) across CLI, TUI, and Web; sanitized Markdown rendering pending P5. | Partial (P3) | P3/P5: multiline lossless tests pass; Markdown sanitization/UI pending P5. |
| F10 | Multiple websites and URL matching [R4] | `extraUrls` (16 max) stored/preserved across services & clients; browser domain-matching/IDN fill pending P8. | Partial | P3/P8: `extraUrls` verified in BK4/P3; extension origin/IDN matching pending P8. |
| F11 | Favorites and tags [R1] | Canonical favorites and up to 32 UTF-8 byte-validated tags unified across CLI, TUI (`F`), and Web (`PATCH /meta` & `service_set_lifecycle`); nested-tag UI pending P5. | Implemented (Core/CLI/TUI/Web) | P3/P5: cross-client tag/favorite filtering verified; nested-tag tree UI pending P5. |
| F12 | Archive and Recently Deleted [R1] | Unified active/archived/trashed state across CLI (`item archive/unarchive/trash/restore/delete`), TUI (`A`/`X`/`/`), and Web; retention policy pending P5/P6. | Implemented (Core/CLI/TUI/Web) | P3/P5: `test_vault.c`, `test_tui.c`, `test_cli_conformance.py`, `test_web_workflows.py`. |
| F13 | Password history [R5] | `service_save_item` automatically appends up to 20 encrypted `pwHistory` entries for CLI, TUI, and Web mutations; full revision snapshots in P6. | Partial (P3 Unified) | P3/P6: masked `pwHistory`, `hist:N` reveal, atomic rollback verified. |
| F14 | Full item revisions and restore [R5] | No revision table/snapshot restoration. | Missing | P6: edit/delete/recover revisions under fault injection. |
| F15 | Move/copy between vaults [R1] | Destination re-encryption, durable identity-based journal, conflict-aware verification and resumed source cleanup. | Implemented (P4 local) | Native interruption/concurrent-edit tests and CLI/HTTP transfer conformance. |
| F16 | Bulk organization/actions [R1] | Scoped multi-vault targets with per-vault transactions. Cross-vault bulk commits are not distributed atomic transactions. | Implemented (local actions) | CLI/web scope and bulk tests. |
| F17 | Related items and links [R1] | Encrypted v4 `entry_links` table & additive v4 migration landed; relation UI/CLI workflows pending P6. | Partial (v4 Storage P3) | P3/P6: `db_ext_migrate_to_v4` & DEK rotation verified; relation workflows P6. |
| F18 | File attachments and document items [R3,R11] | No complete encrypted blob storage/upload/download implementation. | Missing | P6: authenticated chunks, quotas, backup/restore and interrupted write tests. |
| F19 | Item icons/custom icons [R1] | Built-in category/site glyphs; full custom-icon pipeline not established. | Partial | P5/P6: encrypted assets, file limits, safe decoding/rendering. |

## Search, UI and security assistance

| ID | Reference capability | Current Lockfast evidence / gap | State | Phase / acceptance evidence |
| --- | --- | --- | --- | --- |
| F20 | Sidebar/list/inspector desktop workflow [R1] | Real browser three-pane layout, responsive CSS, theme/density. Exact visual/interaction parity not measured. | Partial | P5: synthetic screenshots, flow review, responsive and keyboard tests. |
| F21 | Scoped search, sorting and filtering [R1,R2] | Canonical queries across unlocked enrolled vaults and collection scopes, with composite vault/item keys and bounded enumeration. | Implemented (P4 local), P7 optimization pending | CLI, native and HTTP capacity/scoped-search tests. |
| F22 | Keyboard actions and navigation [R6] | In-page palette, shortcuts and TUI navigation; no comprehensive reference matrix. | Partial | P5: discoverable shortcut mapping, browser conflicts, focus/selection tests. |
| F23 | Global Quick Access [R7] | In-page command palette cannot launch from another app or identify foreground context. | Missing | P9: real global hotkey/window and active-app integration. |
| F24 | Accessible UI, zoom, contrast, reduced motion | Accessibility attributes/styles exist; screen-reader/focus/contrast audit not run. | Unverified | P5: WCAG 2.2 AA target, manual assistive-tech checks and keyboard workflows. |
| F25 | Password/passphrase/PIN generator [R1] | C CSPRNG `model_generate_secret` & `model_eval_password_strength` shared across CLI, TUI, bridge, and WebUI; 256-word passphrase list. | Implemented (Core/CLI/TUI/Web) | P2/P3/P5: shared policy verified; P5 UI polish pending. |
| F26 | OTP storage/generation [R1] | RFC 6238 vectors, SHA1/256/512, 6/8 digits, periods, web grid and QR module; one base TOTP per item. | Implemented | P3/P5: multi-field OTP policy, countdown/reveal/copy, QR interoperability and RFC checks. |
| F27 | Local weak/reused/insecure URL findings [R8] | Actual audit loop and keyed ephemeral reuse tags; heuristic strength, not validated reference scoring. | Partial | P2/P7: known weak-pattern and reuse fixtures, explicit limitations. |
| F28 | Breached sites/passwords [R8,R9] | No breach dataset or privacy-reviewed online lookup. | Missing | P7: opt-in privacy design, authenticated feed, offline/freshness states. |
| F29 | MFA/passkey availability guidance [R8,R9] | Missing stored TOTP/passkey is treated as missing MFA, without provider/account facts. | Partial | P7: separate unknown/enabled/stored state and supported-site data. |
| F30 | Expiring items, duplicates, ignored findings [R8] | Stale-password heuristic exists; no comprehensive expiry, item duplicate or suppression model. | Partial | P3/P7: category dates, content duplicate fixtures and encrypted exclusions. |

## Integrations, portability and account services

| ID | Reference capability | Current Lockfast evidence / gap | State | Phase / acceptance evidence |
| --- | --- | --- | --- | --- |
| F31 | Passkey storage/import/export [R10] | VaultPasskey and compatibility converters preserve supported data; no general provider. | Partial | P3/P6: algorithm/field fixture matrix and loss reports. |
| F32 | Passkey creation and sign-in [R10] | No browser extension/WebAuthn credential-provider path. | Missing | P8: real synthetic RP registration/assertion, origin isolation and user consent. |
| F33 | Browser save/fill and suggestions [R4] | Local web app is not a browser extension. | Missing | P8: native messaging, frame/origin/gesture checks, login/update/card/identity flows. |
| F34 | Desktop app autofill/auto-type [R7] | Clipboard operations only. | Missing | P9: OS-specific application targeting and explicit user action tests. |
| F35 | OS biometric/system unlock [R1] | Master password/agent caching only; no OS key-store integration. | Missing | P9: OS-authenticated key release, fallback/revocation/lock tests. |
| F36 | Tray/global lock/suspend lock [R6,R7] | User systemd agent; no complete desktop lifecycle integration. | Partial | P2/P9: session lock, sleep/wake and process-restart behavior. |
| F37 | Native Windows/macOS/iOS/Android [R1,R4] | Linux native clients and portable browser UI; some conditional C code is not platform support. | Missing | P9/P12: signed/installable clients, platform credential and accessibility tests. |
| F38 | CLI secret references/read/inject/run [R12] | Deterministic CLI JSON/exit codes `0..5`, `schema`, canonical `list`, `get [--reveal]`, `totp`, `add`, `edit --expected-rev`, `item`, `migrate`. Secret URI references & `inject`/`run` pending P9. | Partial (P3 CLI/JSON) | P3/P9: `tests/test_cli_conformance.py` passes exit codes, redaction & cross-client parity. |
| F39 | SSH key generation/import and signing agent [R13] | SSH category stores generic fields; lockfast-agent caches DEKs, does not implement SSH agent protocol. | Missing | P9: sign without raw-key export, consent and ssh-client interoperability. |
| F40 | Git signing/developer integrations [R13] | No signing service, SDK, shell/IDE integrations. | Missing | P9/P12: protocol tests and independently scoped developer API. |
| F41 | 1PUX/CSV transfer [R11] | Real parser/exporter and simple roundtrip test; vault hierarchy/files/unsupported categories not complete. | Partial | P1/P6: documented format fixtures, explicit loss inventory and hierarchy mapping. |
| F42 | Bitwarden/Proton/CSV transfer | Substantial existing native implementations and tests; newer extension model is not preserved uniformly. | Partial | P1/P6: compatibility field matrix and cross-format expected-loss tests. |
| F43 | Encrypted offline backup and restore | BK4 v3-domain backup preserves all 10 types, 7 custom field types, tags/flags/URLs, passkeys, TOTP, prefs, history and UUID/created_at; BK1–BK3 legacy compatibility and commit/OOM rollback verified. | Partial (v3 Met; v5 P6) | P6: extend snapshot v5 for v4 canonical fields, revisions and attachments. |
| F44 | Emergency access/recovery [R14] | Real Shamir kits/keyslots/password reset/rotation; not 1Password account recovery or Emergency Kit semantics. | Partial | P2/P10: local recovery drills; account recovery separately specified. |
| F45 | Secret Key / two-secret account protection [R14] | Password KEK + DEK, no equivalent additional account Secret Key. | Missing | P10: approved enrollment/KDF/auth/recovery protocol, independent review. |
| F46 | Offline access plus multi-device E2EE sync | Offline local access exists; no sync transport/account server. | Partial | P10: encrypted replay-resistant synchronization, conflicts and offline edits. |
| F47 | Shared vaults/family/team permissions [R15] | Organization collection strings preserve labels, not authorization or multi-user key distribution. | Missing | P11: membership/key grants, revoke/rotate, authorization tests. |
| F48 | Expiring recipient-restricted share links [R15] | No sharing backend/protocol. | Missing | P11: encrypted copy, expiry/recipient verification/revocation threat tests. |
| F49 | Travel Mode [R16] | No device-specific removal/key eviction/remote restore. A hidden vault would not satisfy it. | Missing | P11: device purge, offline residue policy and authorized restoration. |
| F50 | Business SSO/SCIM/policy/audit/service accounts [R8,R12] | No organization control plane. | Missing | P12: separately approved enterprise protocol, least-privilege/authz audit suite. |
| F51 | Reproducible releases, updates and diagnostics | Native archives/checksums/attestations and RPM spec exist; web packaging/update/security diagnostics incomplete. | Partial | P2/P12: provenance verification, redacted diagnostics, signed update/rollback policy. |

## Public reference baseline

All links consulted 2026-12-18. These describe public workflows; support pages are living documents and can include features/platform changes later than the original 1Password 8 launch. Pin behavior by platform and retrieval date during each implementation phase. Do not assume identical features on desktop, web, browser, mobile, or every subscription.

- R1: [Windows desktop guide](https://support.1password.com/getting-started-windows/).
- R2: [Collections](https://support.1password.com/collections/).
- R3: [Item categories](https://support.1password.com/item-categories/).
- R4: [Browser guide](https://support.1password.com/getting-started-browser/).
- R5: [Item history and restoration](https://support.1password.com/item-history/).
- R6: [Keyboard shortcuts](https://support.1password.com/keyboard-shortcuts/).
- R7: [Quick Access](https://support.1password.com/quick-access/).
- R8: [Watchtower](https://support.1password.com/watchtower/).
- R9: [Watchtower privacy](https://support.1password.com/watchtower-privacy/).
- R10: [Browser passkeys](https://support.1password.com/save-use-passkeys/).
- R11: [1PUX format](https://support.1password.com/1pux-format/).
- R12: [CLI documentation](https://developer.1password.com/docs/cli/).
- R13: [SSH agent](https://www.1password.dev/ssh/agent).
- R14: [Security design](https://1password.com/files/1Password-White-Paper.pdf), [Secret Key](https://support.1password.com/secret-key-security/).
- R15: [Sharing items](https://support.1password.com/share-items/).
- R16: [Travel Mode](https://support.1password.com/travel-mode/).

## Parity completion rule

For each row, attach the implementation revision, executable acceptance result, affected clients/platforms, security review where relevant, and remaining limitations. A visible control, category name, imported key, passing self-roundtrip, or screenshot alone never establishes full parity. Add newly discovered features to this register; do not hide them by narrowing a completed phase retrospectively.

## Current implementation evidence

F01 enforces unified server-side idle/hard TTL, non-extending passive endpoints, WebSocket session revocation, symlink-hardened `lockfast_unix` VFS database/WAL/SHM opens, and opt-in `agentAllowed` DEK eviction (`tests/test_vault.c`, `tests/test_agent.c`, `tests/test_web_workflows.py`). F05–F09, F11–F13, F17, F21, F25, F38, and F41–F43 share one canonical C domain model (`src/model.c`) and transactional service (`src/service.c`): 23 categories, 11 custom field types incl. `sshKey`/`phone`/`address`/`reference`, UUID field IDs, unknown-field preservation, UTF-8 byte-limit rejection without truncation, `service_migrate_v4` (`vault_schema_meta` + `entry_links`) with master-password verification and pre-migration BK4 backup, and deterministic CLI/bridge exit codes `0..5` checked by `tests/test_cli_conformance.py`, `tests/test_web_workflows.py`, `tests/test_vault.c`, and `tests/test_tui.c`. Generated schema contracts (`web/shared/schema.json`, `web/shared/types.ts`, `web/public/src/schema_data.js`) are verified by `make web-ui-check web-check`, differential crypto via `tests/test_crypto_differential.py`, 12 fuzz targets via `make fuzz-smoke FUZZ_TIME=5`, and delivery hygiene via CycloneDX 1.5 SBOM + redacted diagnostics. Multi-vault collections, P5 desktop UX polish, P6 file attachments/revisions, browser/OS integrations, sync, sharing, and enterprise remain pending P4–P12. See `PROGRESS.md` and `PROGRESS_REPORT.md`.

P4 evidence is recorded in PROGRESS.md. P5 visual/accessibility acceptance and P6–P12 platform/account capabilities remain pending. Registry metadata visibility and per-vault bulk-commit semantics are documented in ARCHITECTURE.md.
