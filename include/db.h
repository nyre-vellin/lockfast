#ifndef DB_H
#define DB_H

#include "crypto.h"
#include "vault.h"
#include <sqlite3.h>
#include <stdbool.h>
#include <stddef.h>

bool db_default_vault_path(char *out_path, size_t cap);
bool db_open(const char *path, sqlite3 **out_db);
void db_close(sqlite3 *db);

bool db_is_initialized(sqlite3 *db, bool *out_initialized);
bool db_get_vault_salt(sqlite3 *db, uint8_t out_salt[VAULT_SALT_LEN]);
bool db_init_vault(sqlite3 *db,
                   const char *master_password,
                   uint8_t out_dek[VAULT_KEY_LEN]);
bool db_unlock_vault(sqlite3 *db,
                     const char *master_password,
                     uint8_t out_dek[VAULT_KEY_LEN]);
bool db_change_master_password(sqlite3 *db,
                               const char *old_password,
                               const char *new_password,
                               const uint8_t current_dek[VAULT_KEY_LEN]);

bool db_insert_entry_with_identity(sqlite3 *db, const uint8_t key[VAULT_KEY_LEN],
                                   const VaultEntry *entry, const uint8_t entry_uuid[16],
                                   const char *created_at, int64_t *out_id);

bool db_add_entry(sqlite3 *db,
                  const uint8_t key[VAULT_KEY_LEN],
                  const VaultEntry *entry,
                  int64_t *out_id);

/* Allocates *out_list on the heap when *out_count > 0 (NULL otherwise); caller must wipe and free(*out_list) */
bool db_list_entries(sqlite3 *db,
                     const uint8_t key[VAULT_KEY_LEN],
                     const char *search_query,
                     VaultSummary **out_list,
                     size_t *out_count);

bool db_get_entry(sqlite3 *db,
                  const uint8_t key[VAULT_KEY_LEN],
                  int64_t id,
                  VaultEntry *out_entry);

bool db_get_entry_summary(sqlite3 *db,
                          const uint8_t key[VAULT_KEY_LEN],
                          int64_t id,
                          VaultSummary *out_summary);

bool db_update_entry(sqlite3 *db,
                     const uint8_t key[VAULT_KEY_LEN],
                     const VaultEntry *entry,
                     bool *out_updated);

bool db_delete_entry(sqlite3 *db, int64_t id, bool *out_deleted);

#define KEYSLOT_TYPE_RECOVERY 1U
#define KEYSLOT_TYPE_SHAMIR   2U
#define DB_MAX_KEYSLOTS       16U
#define DB_KEYSLOT_LABEL_MAX  64U

typedef struct {
    int64_t  slot_id;
    char     label[DB_KEYSLOT_LABEL_MAX];
    uint32_t slot_type;
    uint32_t threshold;
    uint32_t total_shares;
    int64_t  created_at;
} KeyslotInfo;

bool db_add_keyslot(sqlite3 *db,
                    const uint8_t dek[VAULT_KEY_LEN],
                    const uint8_t recovery_key[VAULT_KEY_LEN],
                    uint32_t slot_type,
                    uint32_t threshold,
                    uint32_t total_shares,
                    const char *label,
                    int64_t *out_slot_id);

/* Allocates *out_slots via calloc when *out_count > 0; caller frees(*out_slots) */
bool db_list_keyslots(sqlite3 *db, KeyslotInfo **out_slots, size_t *out_count);

bool db_revoke_keyslot(sqlite3 *db, int64_t slot_id);

bool db_unlock_with_keyslot(sqlite3 *db,
                            const uint8_t recovery_key[VAULT_KEY_LEN],
                            uint8_t out_dek[VAULT_KEY_LEN],
                            KeyslotInfo *out_matched_slot);

bool db_reset_master_password_with_dek(sqlite3 *db,
                                       const uint8_t dek[VAULT_KEY_LEN],
                                       const char *new_password);

bool db_rotate_dek(sqlite3 *db,
                   const uint8_t old_dek[VAULT_KEY_LEN],
                   const char *master_password,
                   uint8_t out_new_dek[VAULT_KEY_LEN]);

#define DB_REVISION_CAP 97U
bool db_entry_revision(sqlite3 *db, int64_t id, char out[DB_REVISION_CAP]);

#define DB_EXT_META_MAX (64U * 1024U)
#define DB_EXT_SEC_MAX  (1024U * 1024U)
#define DB_PREFS_MAX    (64U * 1024U)

typedef struct {
    int64_t entry_id;
    char   *ext_meta_json; /* sodium_malloc string; free via db_ext_meta_list_free() */
} DbExtMetaItem;

bool db_ext_set_entry(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      int64_t entry_id,
                      const char *ext_meta_json,
                      const char *ext_sec_json);

/* Allocates non-NULL *out_ext_meta / *out_ext_sec via sodium_malloc;
 * caller must free with lockfast_secret_free(). */
bool db_ext_get_entry(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      int64_t entry_id,
                      char **out_ext_meta,
                      char **out_ext_sec,
                      bool *out_present);

bool db_ext_list_meta(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      DbExtMetaItem **out_items,
                      size_t *out_count);
void db_ext_meta_list_free(DbExtMetaItem *items, size_t count);

bool db_ext_delete_entry(sqlite3 *db, int64_t entry_id);

/* Allocates non-NULL *out_prefs_json via sodium_malloc; free with lockfast_secret_free(). */
bool db_ext_get_prefs(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      char **out_prefs_json,
                      bool *out_present);
bool db_ext_set_prefs(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      const char *prefs_json);

bool db_ext_rotate_dek(sqlite3 *db,
                       const uint8_t old_dek[VAULT_KEY_LEN],
                       const uint8_t new_dek[VAULT_KEY_LEN]);

#define DB_EXT_SCHEMA_V3 3
#define DB_EXT_SCHEMA_V4 4
#define DB_VAULT_META_MAX (64U * 1024U)

bool db_ext_get_schema_version(sqlite3 *db,
                               int *out_version,
                               uint8_t out_uuid[16],
                               bool *out_has_uuid);

/* Allocates *out_json via sodium_malloc(); caller frees with lockfast_secret_free(). */
bool db_ext_get_vault_meta(sqlite3 *db,
                           const uint8_t key[VAULT_KEY_LEN],
                           char **out_json,
                           bool *out_present);

bool db_ext_set_vault_meta(sqlite3 *db,
                           const uint8_t key[VAULT_KEY_LEN],
                           const char *meta_json);

bool db_ext_set_vault_meta_with_uuid(sqlite3 *db,
                                     const uint8_t key[VAULT_KEY_LEN],
                                     const uint8_t opt_uuid[16],
                                     int target_schema_ver,
                                     const char *meta_json);

bool db_ext_migrate_to_v4(sqlite3 *db,
                          const uint8_t dek[VAULT_KEY_LEN],
                          size_t *out_backfilled,
                          char *err_buf,
                          size_t err_cap);

#endif /* DB_H */
