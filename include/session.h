#ifndef SESSION_H
#define SESSION_H

#include "crypto.h"
#include "db.h"
#include "transfer.h"
#include "vault.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* UI-free vault session owning DB handle, read-only locked DEK, and idle clock */
typedef struct {
    sqlite3 *db;
    uint8_t *dek;
    bool     unlocked;
    int      timeout_sec;
    int      hard_timeout_sec;
    int64_t  last_activity_ms;
    int64_t  unlocked_at_ms;
    bool     passive_suppress_touch;
} LockfastSession;

void session_init(LockfastSession *s, int timeout_sec);
void session_set_timeout(LockfastSession *s, int timeout_sec, int hard_timeout_sec);
void session_set_passive_read(LockfastSession *s, bool passive);
bool session_open(LockfastSession *s, const char *vault_path, bool *out_initialized);
bool session_create(LockfastSession *s, const char *master_password);
bool session_unlock(LockfastSession *s, const char *master_password);
bool session_get_vault_salt(const LockfastSession *s, uint8_t out_salt[VAULT_SALT_LEN]);
bool session_unlock_with_dek(LockfastSession *s, const uint8_t dek[VAULT_KEY_LEN]);
bool session_unlock_via_agent(LockfastSession *s, const char *vault_path, const char *sock_path);
bool session_cache_in_agent(const LockfastSession *s, const char *vault_path, const char *sock_path);
bool session_lock_in_agent(const LockfastSession *s, const char *vault_path, const char *sock_path);

/* Idempotent: wipes/frees DEK and closes DB (truncating WAL) */
void session_lock(LockfastSession *s);

bool session_is_unlocked(const LockfastSession *s);
void session_touch(LockfastSession *s);

/* Returns -1 when timeout is disabled, 0 when expired, or remaining ms for poll() */
int  session_remaining_ms(const LockfastSession *s);
bool session_is_expired(const LockfastSession *s);

/* Authenticated vault operations (auto-lock and fail if idle timeout elapsed) */
bool session_change_master_password(LockfastSession *s,
                                    const char *old_password,
                                    const char *new_password);
bool session_save_item(LockfastSession *s, const VaultEntry *entry, const char *meta,
                       const char *secret, int64_t *out_id);

bool session_add_entry(LockfastSession *s, const VaultEntry *entry, int64_t *out_id);
bool session_list_entries(LockfastSession *s,
                          const char *search_query,
                          VaultSummary **out_list,
                          size_t *out_count);
bool session_get_entry(LockfastSession *s, int64_t id, VaultEntry *out_entry);
bool session_get_entry_summary(LockfastSession *s, int64_t id, VaultSummary *out_summary);
bool session_update_entry(LockfastSession *s, const VaultEntry *entry, bool *out_updated);
bool session_delete_entry(LockfastSession *s, int64_t id, bool *out_deleted);

bool session_export_lockfast(LockfastSession *s,
                          const char *out_path,
                          const char *backup_password,
                          size_t *out_exported_count,
                          char *err_buf,
                          size_t err_cap);
bool session_import_lockfast(LockfastSession *s,
                          const char *in_path,
                          const char *backup_password,
                          TransferStats *out_stats,
                          char *err_buf,
                          size_t err_cap);
bool session_import_csv(LockfastSession *s,
                        const char *in_path,
                        TransferStats *out_stats,
                        char *err_buf,
                        size_t err_cap);
bool session_import_bitwarden_json(LockfastSession *s,
                                   const char *in_path,
                                   TransferStats *out_stats,
                                   char *err_buf,
                                   size_t err_cap);
bool session_export_bitwarden_json(LockfastSession *s,
                                   const char *out_path,
                                   size_t *out_exported_count,
                                   char *err_buf,
                                   size_t err_cap);
bool session_export_bitwarden_org_json(LockfastSession *s,
                                       const char *out_path,
                                       size_t *out_exported_count,
                                       char *err_buf,
                                       size_t err_cap);
bool session_import_bitwarden_json_encrypted(LockfastSession *s,
                                             const char *in_path,
                                             const char *backup_password,
                                             TransferStats *out_stats,
                                             char *err_buf,
                                             size_t err_cap);
bool session_export_bitwarden_json_encrypted(LockfastSession *s,
                                             const char *out_path,
                                             const char *backup_password,
                                             size_t *out_exported_count,
                                             char *err_buf,
                                             size_t err_cap);
bool session_export_bitwarden_org_json_encrypted(LockfastSession *s,
                                                 const char *out_path,
                                                 const char *backup_password,
                                                 size_t *out_exported_count,
                                                 char *err_buf,
                                                 size_t err_cap);
bool session_import_proton_json(LockfastSession *s,
                                const char *in_path,
                                TransferStats *out_stats,
                                char *err_buf,
                                size_t err_cap);
bool session_import_proton_zip(LockfastSession *s,
                               const char *in_path,
                               TransferStats *out_stats,
                               char *err_buf,
                               size_t err_cap);
bool session_export_proton_json(LockfastSession *s,
                                const char *out_path,
                                size_t *out_exported_count,
                                char *err_buf,
                                size_t err_cap);
bool session_export_proton_zip(LockfastSession *s,
                               const char *out_path,
                               size_t *out_exported_count,
                               char *err_buf,
                               size_t err_cap);
bool session_import_proton_pgp(LockfastSession *s,
                               const char *in_path,
                               const char *pgp_password,
                               TransferStats *out_stats,
                               char *err_buf,
                               size_t err_cap);
bool session_import_proton_pgp_zip(LockfastSession *s,
                                   const char *in_path,
                                   const char *pgp_password,
                                   TransferStats *out_stats,
                                   char *err_buf,
                                   size_t err_cap);
bool session_export_proton_pgp(LockfastSession *s,
                               const char *out_path,
                               const char *pgp_password,
                               size_t *out_exported_count,
                               char *err_buf,
                               size_t err_cap);
bool session_export_proton_pgp_zip(LockfastSession *s,
                                   const char *out_path,
                                   const char *pgp_password,
                                   size_t *out_exported_count,
                                   char *err_buf,
                                   size_t err_cap);

bool session_add_keyslot(LockfastSession *s,
                         const uint8_t recovery_key[VAULT_KEY_LEN],
                         uint32_t slot_type,
                         uint32_t threshold,
                         uint32_t total_shares,
                         const char *label,
                         int64_t *out_slot_id);
bool session_list_keyslots(LockfastSession *s, KeyslotInfo **out_slots, size_t *out_count);
bool session_revoke_keyslot(LockfastSession *s, int64_t slot_id);
bool session_rotate_dek(LockfastSession *s,
                        const char *master_password,
                        const char *vault_path,
                        const char *sock_path);

bool session_ext_set_entry(LockfastSession *s,
                           int64_t entry_id,
                           const char *ext_meta_json,
                           const char *ext_sec_json);
bool session_ext_get_entry(LockfastSession *s,
                           int64_t entry_id,
                           char **out_ext_meta,
                           char **out_ext_sec,
                           bool *out_present);
bool session_ext_list_meta(LockfastSession *s,
                           DbExtMetaItem **out_items,
                           size_t *out_count);
bool session_ext_get_prefs(LockfastSession *s,
                           char **out_prefs_json,
                           bool *out_present);
bool session_ext_set_prefs(LockfastSession *s,
                           const char *prefs_json);

bool session_import_1pux(LockfastSession *s,
                         const char *in_path,
                         TransferStats *out_stats,
                         char *err_buf,
                         size_t err_cap);
bool session_export_1pux(LockfastSession *s,
                         const char *out_path,
                         size_t *out_exported_count,
                         char *err_buf,
                         size_t err_cap);
bool session_import_1p_csv(LockfastSession *s,
                           const char *in_path,
                           TransferStats *out_stats,
                           char *err_buf,
                           size_t err_cap);
bool session_export_1p_csv(LockfastSession *s,
                           const char *out_path,
                           size_t *out_exported_count,
                           char *err_buf,
                           size_t err_cap);

#endif /* SESSION_H */
