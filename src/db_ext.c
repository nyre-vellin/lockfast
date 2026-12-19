#define _POSIX_C_SOURCE 200809L

#include "db.h"
#include "crypto.h"
#include "json_mini.h"
#include "model.h"
#include "runtime.h"
#include "vault.h"
#include <limits.h>
#include <sodium.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EXT_UUID_LEN           16U
#define EXT_AAD_META_DOM       "LOCKFAST_V3_EXT_META"
#define EXT_AAD_META_DOMLEN    20U
#define EXT_AAD_SEC_DOM        "LOCKFAST_V3_EXT_SEC"
#define EXT_AAD_SEC_DOMLEN     19U
#define EXT_AAD_PREFS_DOM      "LOCKFAST_V3_PREFS"
#define EXT_AAD_PREFS_LEN      17U
#define EXT_AAD_VMETA_DOM      "LOCKFAST_V4_VAULT_META"
#define EXT_AAD_VMETA_DOMLEN   22U

static bool ext_exec_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        sqlite3_free(err);
        return false;
    }
    return true;
}

static bool ext_table_exists(sqlite3 *db, const char *name, bool *exists) {
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                                -1, &stmt, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC);
    if (rc == SQLITE_OK) rc = sqlite3_step(stmt);
    *exists = rc == SQLITE_ROW;
    sqlite3_finalize(stmt);
    return rc == SQLITE_ROW || rc == SQLITE_DONE;
}

/* Each successful write replaces its authenticated blob with a fresh random nonce.
 * Compare the two nonces under the same SQLite transaction as the edit. */
bool db_entry_revision(sqlite3 *db, int64_t id, char out[DB_REVISION_CAP]) {
    bool extended;
    if (!ext_table_exists(db, "entry_ext", &extended)) return false;
    const char *sql = extended
        ? "SELECT hex(substr(meta_blob,1,24)) || hex(substr(ext_meta_blob,1,24)) "
          "FROM entries LEFT JOIN entry_ext ON entry_id=id WHERE id=?"
        : "SELECT hex(substr(meta_blob,1,24)) FROM entries WHERE id=?";
    sqlite3_stmt *stmt = NULL;
    bool ok = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK &&
              sqlite3_bind_int64(stmt, 1, id) == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW;
    if (ok) {
        const unsigned char *text = sqlite3_column_text(stmt, 0);
        int n = sqlite3_column_bytes(stmt, 0);
        ok = text && (n == 48 || n == 96);
        if (ok) memcpy(out, text, (size_t)n + 1U);
    }
    sqlite3_finalize(stmt);
    return ok;
}

static bool ext_ensure_entry_table(sqlite3 *db) {
    static const char sql[] =
        "CREATE TABLE IF NOT EXISTS entry_ext ("
        "    entry_id INTEGER PRIMARY KEY,"
        "    ext_meta_blob BLOB NOT NULL,"
        "    ext_sec_blob BLOB NOT NULL"
        ");";
    return ext_exec_sql(db, sql);
}

static bool ext_ensure_prefs_table(sqlite3 *db) {
    static const char sql[] =
        "CREATE TABLE IF NOT EXISTS vault_prefs ("
        "    id INTEGER PRIMARY KEY CHECK (id = 1),"
        "    prefs_blob BLOB NOT NULL"
        ");";
    return ext_exec_sql(db, sql);
}

static bool ext_fetch_entry_uuid(sqlite3 *db, int64_t entry_id, uint8_t out_uuid[EXT_UUID_LEN]) {
    if (!db || entry_id <= 0 || !out_uuid) {
        return false;
    }
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT entry_uuid FROM entries WHERE id = ?;", -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }
    bool ok = false;
    if (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)entry_id) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW) {
        const void *u = sqlite3_column_blob(stmt, 0);
        int u_len = sqlite3_column_bytes(stmt, 0);
        if (u && u_len == (int)EXT_UUID_LEN) {
            memcpy(out_uuid, u, EXT_UUID_LEN);
            ok = true;
        }
    }
    sqlite3_finalize(stmt);
    return ok;
}

static void build_ext_aad(const char *dom,
                          size_t dom_len,
                          const uint8_t uuid[EXT_UUID_LEN],
                          uint8_t out[EXT_AAD_META_DOMLEN + EXT_UUID_LEN],
                          size_t *out_len) {
    memcpy(out, dom, dom_len);
    memcpy(out + dom_len, uuid, EXT_UUID_LEN);
    *out_len = dom_len + EXT_UUID_LEN;
}

static void build_prefs_aad(uint8_t out[EXT_AAD_PREFS_LEN + 4U], size_t *out_len) {
    memcpy(out, EXT_AAD_PREFS_DOM, EXT_AAD_PREFS_LEN);
    out[EXT_AAD_PREFS_LEN] = 1U;
    out[EXT_AAD_PREFS_LEN + 1U] = 0U;
    out[EXT_AAD_PREFS_LEN + 2U] = 0U;
    out[EXT_AAD_PREFS_LEN + 3U] = 0U;
    *out_len = EXT_AAD_PREFS_LEN + 4U;
}

static bool decrypt_ext_str(const uint8_t key[VAULT_KEY_LEN],
                            const uint8_t *blob,
                            size_t blob_len,
                            const uint8_t *aad,
                            size_t aad_len,
                            size_t max_pt_len,
                            char **out_str) {
    *out_str = NULL;
    if (!blob || blob_len < VAULT_NONCE_LEN + VAULT_MAC_LEN ||
        blob_len - VAULT_NONCE_LEN - VAULT_MAC_LEN > max_pt_len) {
        return false;
    }

    uint8_t *pt = NULL;
    size_t pt_len = 0U;
    if (!crypto_decrypt(key, blob, blob_len, aad, aad_len, &pt, &pt_len)) {
        return false;
    }
    if (pt_len > max_pt_len || memchr(pt, '\0', pt_len) != NULL) {
        crypto_wipe(pt, pt_len);
        lockfast_secret_free(pt);
        return false;
    }
    *out_str = (char *)pt;
    return true;
}

bool db_ext_set_entry(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      int64_t entry_id,
                      const char *ext_meta_json,
                      const char *ext_sec_json) {
    if (!db || !key || entry_id <= 0) {
        return false;
    }
    const char *meta_src = ext_meta_json ? ext_meta_json : "{}";
    const char *sec_src = ext_sec_json ? ext_sec_json : "{}";
    size_t meta_len = strlen(meta_src);
    size_t sec_len = strlen(sec_src);
    if (meta_len > DB_EXT_META_MAX || sec_len > DB_EXT_SEC_MAX) {
        return false;
    }

    if (!ext_ensure_entry_table(db)) {
        return false;
    }

    uint8_t uuid[EXT_UUID_LEN];
    if (!ext_fetch_entry_uuid(db, entry_id, uuid)) {
        return false;
    }

    uint8_t aad_meta[EXT_AAD_META_DOMLEN + EXT_UUID_LEN];
    size_t aad_meta_len = 0U;
    build_ext_aad(EXT_AAD_META_DOM, EXT_AAD_META_DOMLEN, uuid, aad_meta, &aad_meta_len);

    uint8_t aad_sec[EXT_AAD_META_DOMLEN + EXT_UUID_LEN];
    size_t aad_sec_len = 0U;
    build_ext_aad(EXT_AAD_SEC_DOM, EXT_AAD_SEC_DOMLEN, uuid, aad_sec, &aad_sec_len);

    uint8_t *meta_blob = NULL;
    size_t meta_blob_len = 0U;
    uint8_t *sec_blob = NULL;
    size_t sec_blob_len = 0U;

    if (!crypto_encrypt(key,
                        (const uint8_t *)meta_src,
                        meta_len,
                        aad_meta,
                        aad_meta_len,
                        &meta_blob,
                        &meta_blob_len) ||
        !crypto_encrypt(key,
                        (const uint8_t *)sec_src,
                        sec_len,
                        aad_sec,
                        aad_sec_len,
                        &sec_blob,
                        &sec_blob_len)) {
        free(meta_blob);
        free(sec_blob);
        crypto_wipe(uuid, sizeof(uuid));
        return false;
    }

    const char *sql =
        "INSERT INTO entry_ext (entry_id, ext_meta_blob, ext_sec_blob) "
        "VALUES (?, ?, ?) "
        "ON CONFLICT(entry_id) DO UPDATE SET "
        "ext_meta_blob = excluded.ext_meta_blob, "
        "ext_sec_blob = excluded.ext_sec_blob;";
    sqlite3_stmt *stmt = NULL;
    bool ok = false;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)entry_id) == SQLITE_OK &&
            sqlite3_bind_blob(stmt, 2, meta_blob, (int)meta_blob_len, SQLITE_STATIC) == SQLITE_OK &&
            sqlite3_bind_blob(stmt, 3, sec_blob, (int)sec_blob_len, SQLITE_STATIC) == SQLITE_OK &&
            sqlite3_step(stmt) == SQLITE_DONE) {
            ok = true;
        }
        sqlite3_finalize(stmt);
    }

    free(meta_blob);
    free(sec_blob);
    crypto_wipe(uuid, sizeof(uuid));
    return ok;
}

bool db_ext_get_entry(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      int64_t entry_id,
                      char **out_ext_meta,
                      char **out_ext_sec,
                      bool *out_present) {
    if (out_ext_meta) {
        *out_ext_meta = NULL;
    }
    if (out_ext_sec) {
        *out_ext_sec = NULL;
    }
    if (out_present) {
        *out_present = false;
    }
    if (!db || !key || entry_id <= 0) {
        return false;
    }
    bool exists;
    if (!ext_table_exists(db, "entry_ext", &exists)) return false;
    if (!exists) return true;

    const char *sql =
        "SELECT ent.entry_uuid, e.ext_meta_blob, e.ext_sec_blob "
        "FROM entry_ext e "
        "JOIN entries ent ON ent.id = e.entry_id "
        "WHERE e.entry_id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }

    bool ok = true;
    char *meta_str = NULL;
    char *sec_str = NULL;
    bool present = false;

    if (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)entry_id) != SQLITE_OK) {
        ok = false;
    } else {
        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            present = true;
            const void *u = sqlite3_column_blob(stmt, 0);
            int u_len = sqlite3_column_bytes(stmt, 0);
            const uint8_t *m_blob = (const uint8_t *)sqlite3_column_blob(stmt, 1);
            int m_len = sqlite3_column_bytes(stmt, 1);
            const uint8_t *s_blob = (const uint8_t *)sqlite3_column_blob(stmt, 2);
            int s_len = sqlite3_column_bytes(stmt, 2);

            if (!u || u_len != (int)EXT_UUID_LEN || m_len < 0 || s_len < 0) {
                ok = false;
            } else {
                uint8_t uuid[EXT_UUID_LEN];
                memcpy(uuid, u, EXT_UUID_LEN);

                if (out_ext_meta) {
                    uint8_t aad[EXT_AAD_META_DOMLEN + EXT_UUID_LEN];
                    size_t aad_len = 0U;
                    build_ext_aad(EXT_AAD_META_DOM, EXT_AAD_META_DOMLEN, uuid, aad, &aad_len);
                    if (!decrypt_ext_str(key,
                                         m_blob,
                                         (size_t)m_len,
                                         aad,
                                         aad_len,
                                         DB_EXT_META_MAX,
                                         &meta_str)) {
                        ok = false;
                    }
                }
                if (ok && out_ext_sec) {
                    uint8_t aad[EXT_AAD_META_DOMLEN + EXT_UUID_LEN];
                    size_t aad_len = 0U;
                    build_ext_aad(EXT_AAD_SEC_DOM, EXT_AAD_SEC_DOMLEN, uuid, aad, &aad_len);
                    if (!decrypt_ext_str(key,
                                         s_blob,
                                         (size_t)s_len,
                                         aad,
                                         aad_len,
                                         DB_EXT_SEC_MAX,
                                         &sec_str)) {
                        ok = false;
                    }
                }
                crypto_wipe(uuid, sizeof(uuid));
            }
        } else if (rc != SQLITE_DONE) {
            ok = false;
        }
    }

    sqlite3_finalize(stmt);

    if (!ok) {
        if (meta_str) {
            crypto_wipe(meta_str, strlen(meta_str));
            lockfast_secret_free(meta_str);
        }
        if (sec_str) {
            crypto_wipe(sec_str, strlen(sec_str));
            lockfast_secret_free(sec_str);
        }
        return false;
    }

    if (out_present) {
        *out_present = present;
    }
    if (out_ext_meta) {
        *out_ext_meta = meta_str;
    } else {
        lockfast_secret_free(meta_str);
    }
    if (out_ext_sec) {
        *out_ext_sec = sec_str;
    } else {
        lockfast_secret_free(sec_str);
    }
    return true;
}

bool db_ext_list_meta(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      DbExtMetaItem **out_items,
                      size_t *out_count) {
    if (out_items) {
        *out_items = NULL;
    }
    if (out_count) {
        *out_count = 0U;
    }
    if (!db || !key || !out_items || !out_count) {
        return false;
    }
    bool exists;
    if (!ext_table_exists(db, "entry_ext", &exists)) return false;
    if (!exists) return true;

    const char *sql =
        "SELECT e.entry_id, ent.entry_uuid, e.ext_meta_blob "
        "FROM entry_ext e "
        "JOIN entries ent ON ent.id = e.entry_id "
        "ORDER BY e.entry_id ASC;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }

    DbExtMetaItem *items = NULL;
    size_t count = 0U;
    size_t cap = 0U;
    bool ok = true;
    int rc = SQLITE_ROW;

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        sqlite3_int64 eid = sqlite3_column_int64(stmt, 0);
        const void *u = sqlite3_column_blob(stmt, 1);
        int u_len = sqlite3_column_bytes(stmt, 1);
        const uint8_t *m_blob = (const uint8_t *)sqlite3_column_blob(stmt, 2);
        int m_len = sqlite3_column_bytes(stmt, 2);
        if (eid <= 0 || !u || u_len != (int)EXT_UUID_LEN || m_len < 0) {
            ok = false;
            break;
        }

        if (count == cap) {
            size_t new_cap = (cap == 0U) ? 16U : (cap * 2U);
            if (new_cap > SIZE_MAX / sizeof(DbExtMetaItem)) {
                ok = false;
                break;
            }
            DbExtMetaItem *next = calloc(new_cap, sizeof(DbExtMetaItem));
            if (!next) {
                ok = false;
                break;
            }
            if (items && count > 0U) {
                memcpy(next, items, count * sizeof(DbExtMetaItem));
            }
            free(items);
            items = next;
            cap = new_cap;
        }

        uint8_t uuid[EXT_UUID_LEN];
        memcpy(uuid, u, EXT_UUID_LEN);
        uint8_t aad[EXT_AAD_META_DOMLEN + EXT_UUID_LEN];
        size_t aad_len = 0U;
        build_ext_aad(EXT_AAD_META_DOM, EXT_AAD_META_DOMLEN, uuid, aad, &aad_len);
        crypto_wipe(uuid, sizeof(uuid));

        char *meta_str = NULL;
        if (!decrypt_ext_str(key,
                             m_blob,
                             (size_t)m_len,
                             aad,
                             aad_len,
                             DB_EXT_META_MAX,
                             &meta_str)) {
            ok = false;
            break;
        }
        items[count].entry_id = (int64_t)eid;
        items[count].ext_meta_json = meta_str;
        count++;
    }

    if (ok && rc != SQLITE_DONE) {
        ok = false;
    }
    sqlite3_finalize(stmt);

    if (!ok) {
        db_ext_meta_list_free(items, count);
        return false;
    }
    *out_items = items;
    *out_count = count;
    return true;
}

void db_ext_meta_list_free(DbExtMetaItem *items, size_t count) {
    if (!items) {
        return;
    }
    for (size_t i = 0U; i < count; i++) {
        if (items[i].ext_meta_json) {
            crypto_wipe(items[i].ext_meta_json, strlen(items[i].ext_meta_json));
            lockfast_secret_free(items[i].ext_meta_json);
            items[i].ext_meta_json = NULL;
        }
    }
    free(items);
}

bool db_ext_delete_entry(sqlite3 *db, int64_t entry_id) {
    if (!db || entry_id <= 0) {
        return false;
    }
    bool exists;
    if (!ext_table_exists(db, "entry_ext", &exists)) return false;
    if (!exists) return true;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "DELETE FROM entry_ext WHERE entry_id = ?;", -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }
    bool ok = (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)entry_id) == SQLITE_OK &&
               sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

bool db_ext_get_prefs(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      char **out_prefs_json,
                      bool *out_present) {
    if (out_prefs_json) {
        *out_prefs_json = NULL;
    }
    if (out_present) {
        *out_present = false;
    }
    if (!db || !key || !out_prefs_json) {
        return false;
    }
    bool exists;
    if (!ext_table_exists(db, "vault_prefs", &exists)) return false;
    if (!exists) return true;

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT prefs_blob FROM vault_prefs WHERE id = 1;", -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }

    bool ok = true;
    bool present = false;
    char *prefs_str = NULL;
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        present = true;
        const uint8_t *blob = (const uint8_t *)sqlite3_column_blob(stmt, 0);
        int blob_len = sqlite3_column_bytes(stmt, 0);
        if (blob_len < 0) {
            ok = false;
        } else {
            uint8_t aad[EXT_AAD_PREFS_LEN + 4U];
            size_t aad_len = 0U;
            build_prefs_aad(aad, &aad_len);
            if (!decrypt_ext_str(key,
                                 blob,
                                 (size_t)blob_len,
                                 aad,
                                 aad_len,
                                 DB_PREFS_MAX,
                                 &prefs_str)) {
                ok = false;
            }
        }
    } else if (rc != SQLITE_DONE) {
        ok = false;
    }
    sqlite3_finalize(stmt);

    if (!ok) {
        return false;
    }
    if (out_present) {
        *out_present = present;
    }
    *out_prefs_json = prefs_str;
    return true;
}

bool db_ext_set_prefs(sqlite3 *db,
                      const uint8_t key[VAULT_KEY_LEN],
                      const char *prefs_json) {
    if (!db || !key) {
        return false;
    }
    const char *src = prefs_json ? prefs_json : "{}";
    size_t len = strlen(src);
    if (len > DB_PREFS_MAX) {
        return false;
    }
    if (!ext_ensure_prefs_table(db)) {
        return false;
    }

    uint8_t aad[EXT_AAD_PREFS_LEN + 4U];
    size_t aad_len = 0U;
    build_prefs_aad(aad, &aad_len);

    uint8_t *blob = NULL;
    size_t blob_len = 0U;
    if (!crypto_encrypt(key, (const uint8_t *)src, len, aad, aad_len, &blob, &blob_len)) {
        return false;
    }

    const char *sql =
        "INSERT INTO vault_prefs (id, prefs_blob) VALUES (1, ?) "
        "ON CONFLICT(id) DO UPDATE SET prefs_blob = excluded.prefs_blob;";
    sqlite3_stmt *stmt = NULL;
    bool ok = false;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_bind_blob(stmt, 1, blob, (int)blob_len, SQLITE_STATIC) == SQLITE_OK &&
            sqlite3_step(stmt) == SQLITE_DONE) {
            ok = true;
        }
        sqlite3_finalize(stmt);
    }

    free(blob);
    return ok;
}

typedef struct {
    int64_t  entry_id;
    uint8_t *meta_blob;
    size_t   meta_len;
    uint8_t *sec_blob;
    size_t   sec_len;
} ExtRotatedRow;

bool db_ext_rotate_dek(sqlite3 *db,
                       const uint8_t old_dek[VAULT_KEY_LEN],
                       const uint8_t new_dek[VAULT_KEY_LEN]) {
    if (!db || !old_dek || !new_dek) {
        return false;
    }

    bool has_ext, has_prefs, has_vmeta;
    if (!ext_table_exists(db, "entry_ext", &has_ext) ||
        !ext_table_exists(db, "vault_prefs", &has_prefs) ||
        !ext_table_exists(db, "vault_schema_meta", &has_vmeta)) return false;
    if (!has_ext && !has_prefs && !has_vmeta) {
        return true;
    }

    if (!ext_exec_sql(db, "SAVEPOINT lockfast_ext_rot;")) {
        return false;
    }

    bool ok = true;

    if (has_ext) {
        ExtRotatedRow *rows = NULL;
        size_t row_count = 0U;
        size_t row_cap = 0U;

        const char *sel_sql =
            "SELECT e.entry_id, ent.entry_uuid, e.ext_meta_blob, e.ext_sec_blob "
            "FROM entry_ext e "
            "JOIN entries ent ON ent.id = e.entry_id "
            "ORDER BY e.entry_id ASC;";
        sqlite3_stmt *sel = NULL;
        if (sqlite3_prepare_v2(db, sel_sql, -1, &sel, NULL) != SQLITE_OK) {
            ok = false;
        } else {
            int rc = SQLITE_ROW;
            while ((rc = sqlite3_step(sel)) == SQLITE_ROW) {
                sqlite3_int64 eid = sqlite3_column_int64(sel, 0);
                const void *u = sqlite3_column_blob(sel, 1);
                int u_len = sqlite3_column_bytes(sel, 1);
                const uint8_t *m_blob = (const uint8_t *)sqlite3_column_blob(sel, 2);
                int m_len = sqlite3_column_bytes(sel, 2);
                const uint8_t *s_blob = (const uint8_t *)sqlite3_column_blob(sel, 3);
                int s_len = sqlite3_column_bytes(sel, 3);
                if (eid <= 0 || !u || u_len != (int)EXT_UUID_LEN || m_len < 0 || s_len < 0) {
                    ok = false;
                    break;
                }

                uint8_t uuid[EXT_UUID_LEN];
                memcpy(uuid, u, EXT_UUID_LEN);

                uint8_t aad_meta[EXT_AAD_META_DOMLEN + EXT_UUID_LEN];
                size_t aad_meta_len = 0U;
                build_ext_aad(EXT_AAD_META_DOM, EXT_AAD_META_DOMLEN, uuid, aad_meta, &aad_meta_len);

                uint8_t aad_sec[EXT_AAD_META_DOMLEN + EXT_UUID_LEN];
                size_t aad_sec_len = 0U;
                build_ext_aad(EXT_AAD_SEC_DOM, EXT_AAD_SEC_DOMLEN, uuid, aad_sec, &aad_sec_len);
                crypto_wipe(uuid, sizeof(uuid));

                char *m_pt = NULL;
                char *s_pt = NULL;
                if (!decrypt_ext_str(old_dek,
                                     m_blob,
                                     (size_t)m_len,
                                     aad_meta,
                                     aad_meta_len,
                                     DB_EXT_META_MAX,
                                     &m_pt) ||
                    !decrypt_ext_str(old_dek,
                                     s_blob,
                                     (size_t)s_len,
                                     aad_sec,
                                     aad_sec_len,
                                     DB_EXT_SEC_MAX,
                                     &s_pt)) {
                    if (m_pt) {
                        crypto_wipe(m_pt, strlen(m_pt));
                        lockfast_secret_free(m_pt);
                    }
                    if (s_pt) {
                        crypto_wipe(s_pt, strlen(s_pt));
                        lockfast_secret_free(s_pt);
                    }
                    ok = false;
                    break;
                }

                if (row_count == row_cap) {
                    size_t new_cap = (row_cap == 0U) ? 16U : (row_cap * 2U);
                    if (new_cap > SIZE_MAX / sizeof(ExtRotatedRow)) {
                        crypto_wipe(m_pt, strlen(m_pt));
                        crypto_wipe(s_pt, strlen(s_pt));
                        lockfast_secret_free(m_pt);
                        lockfast_secret_free(s_pt);
                        ok = false;
                        break;
                    }
                    ExtRotatedRow *next = calloc(new_cap, sizeof(ExtRotatedRow));
                    if (!next) {
                        crypto_wipe(m_pt, strlen(m_pt));
                        crypto_wipe(s_pt, strlen(s_pt));
                        lockfast_secret_free(m_pt);
                        lockfast_secret_free(s_pt);
                        ok = false;
                        break;
                    }
                    if (rows && row_count > 0U) {
                        memcpy(next, rows, row_count * sizeof(ExtRotatedRow));
                    }
                    free(rows);
                    rows = next;
                    row_cap = new_cap;
                }

                ExtRotatedRow *dst = &rows[row_count];
                dst->entry_id = (int64_t)eid;
                bool enc_ok =
                    crypto_encrypt(new_dek,
                                   (const uint8_t *)m_pt,
                                   strlen(m_pt),
                                   aad_meta,
                                   aad_meta_len,
                                   &dst->meta_blob,
                                   &dst->meta_len) &&
                    crypto_encrypt(new_dek,
                                   (const uint8_t *)s_pt,
                                   strlen(s_pt),
                                   aad_sec,
                                   aad_sec_len,
                                   &dst->sec_blob,
                                   &dst->sec_len);
                crypto_wipe(m_pt, strlen(m_pt));
                crypto_wipe(s_pt, strlen(s_pt));
                lockfast_secret_free(m_pt);
                lockfast_secret_free(s_pt);

                if (!enc_ok) {
                    free(dst->meta_blob);
                    free(dst->sec_blob);
                    dst->meta_blob = NULL;
                    dst->sec_blob = NULL;
                    ok = false;
                    break;
                }
                row_count++;
            }
            if (ok && rc != SQLITE_DONE) {
                ok = false;
            }
            sqlite3_finalize(sel);
        }

        if (ok && row_count > 0U) {
            sqlite3_stmt *upd = NULL;
            if (sqlite3_prepare_v2(db,
                                   "UPDATE entry_ext SET ext_meta_blob = ?, ext_sec_blob = ? WHERE entry_id = ?;",
                                   -1,
                                   &upd,
                                   NULL) != SQLITE_OK) {
                ok = false;
            } else {
                for (size_t i = 0U; i < row_count; i++) {
                    (void)sqlite3_reset(upd);
                    (void)sqlite3_clear_bindings(upd);
                    if (sqlite3_bind_blob(upd, 1, rows[i].meta_blob, (int)rows[i].meta_len, SQLITE_STATIC) != SQLITE_OK ||
                        sqlite3_bind_blob(upd, 2, rows[i].sec_blob, (int)rows[i].sec_len, SQLITE_STATIC) != SQLITE_OK ||
                        sqlite3_bind_int64(upd, 3, (sqlite3_int64)rows[i].entry_id) != SQLITE_OK ||
                        sqlite3_step(upd) != SQLITE_DONE ||
                        sqlite3_changes(db) != 1) {
                        ok = false;
                        break;
                    }
                }
                sqlite3_finalize(upd);
            }
        }

        if (rows) {
            for (size_t i = 0U; i < row_count; i++) {
                free(rows[i].meta_blob);
                free(rows[i].sec_blob);
            }
            free(rows);
        }
    }

    if (ok && has_prefs) {
        char *prefs_pt = NULL;
        bool present = false;
        if (!db_ext_get_prefs(db, old_dek, &prefs_pt, &present)) {
            ok = false;
        } else if (present && prefs_pt) {
            ok = db_ext_set_prefs(db, new_dek, prefs_pt);
            crypto_wipe(prefs_pt, strlen(prefs_pt));
            lockfast_secret_free(prefs_pt);
        }
    }

    if (ok && has_vmeta) {
        char *vmeta_pt = NULL;
        bool vpresent = false;
        if (!db_ext_get_vault_meta(db, old_dek, &vmeta_pt, &vpresent)) {
            ok = false;
        } else if (vpresent && vmeta_pt) {
            ok = db_ext_set_vault_meta(db, new_dek, vmeta_pt);
            crypto_wipe(vmeta_pt, strlen(vmeta_pt));
            lockfast_secret_free(vmeta_pt);
        }
    }

    if (ok) {
        if (!ext_exec_sql(db, "RELEASE SAVEPOINT lockfast_ext_rot;")) {
            (void)ext_exec_sql(db, "ROLLBACK TO SAVEPOINT lockfast_ext_rot; RELEASE SAVEPOINT lockfast_ext_rot;");
            ok = false;
        }
    } else {
        (void)ext_exec_sql(db, "ROLLBACK TO SAVEPOINT lockfast_ext_rot; RELEASE SAVEPOINT lockfast_ext_rot;");
    }

    return ok;
}

static bool ext_ensure_schema_meta_table(sqlite3 *db) {
    static const char sql[] =
        "CREATE TABLE IF NOT EXISTS vault_schema_meta ("
        "    id INTEGER PRIMARY KEY CHECK (id = 1),"
        "    ext_schema_version INTEGER NOT NULL,"
        "    vault_uuid BLOB NOT NULL,"
        "    migrated_at INTEGER NOT NULL,"
        "    meta_ext_blob BLOB NOT NULL"
        ");";
    return ext_exec_sql(db, sql);
}

static void build_vmeta_aad(const uint8_t vault_uuid[EXT_UUID_LEN],
                            uint8_t out_aad[EXT_AAD_VMETA_DOMLEN + EXT_UUID_LEN],
                            size_t *out_len) {
    memcpy(out_aad, EXT_AAD_VMETA_DOM, EXT_AAD_VMETA_DOMLEN);
    memcpy(out_aad + EXT_AAD_VMETA_DOMLEN, vault_uuid, EXT_UUID_LEN);
    *out_len = EXT_AAD_VMETA_DOMLEN + EXT_UUID_LEN;
}

bool db_ext_get_schema_version(sqlite3 *db,
                               int *out_version,
                               uint8_t out_uuid[16],
                               bool *out_has_uuid) {
    if (out_version) *out_version = DB_EXT_SCHEMA_V3;
    if (out_uuid) memset(out_uuid, 0, EXT_UUID_LEN);
    if (out_has_uuid) *out_has_uuid = false;
    if (!db) return false;

    bool exists = false;
    if (!ext_table_exists(db, "vault_schema_meta", &exists)) return false;
    if (!exists) return true;

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
                           "SELECT ext_schema_version, vault_uuid FROM vault_schema_meta WHERE id = 1;",
                           -1,
                           &stmt,
                           NULL) != SQLITE_OK) {
        return false;
    }
    int rc = sqlite3_step(stmt);
    bool ok = false;
    if (rc == SQLITE_DONE) {
        ok = true;
    } else if (rc == SQLITE_ROW) {
        int ver = sqlite3_column_int(stmt, 0);
        const void *u = sqlite3_column_blob(stmt, 1);
        int u_len = sqlite3_column_bytes(stmt, 1);
        if (ver >= DB_EXT_SCHEMA_V3 && u && u_len == (int)EXT_UUID_LEN) {
            if (out_version) *out_version = ver;
            if (out_uuid) memcpy(out_uuid, u, EXT_UUID_LEN);
            if (out_has_uuid) *out_has_uuid = true;
            ok = true;
        }
    }
    sqlite3_finalize(stmt);
    return ok;
}

bool db_ext_get_vault_meta(sqlite3 *db,
                           const uint8_t key[VAULT_KEY_LEN],
                           char **out_json,
                           bool *out_present) {
    if (out_json) *out_json = NULL;
    if (out_present) *out_present = false;
    if (!db || !key || !out_json) return false;

    bool exists = false;
    if (!ext_table_exists(db, "vault_schema_meta", &exists)) return false;
    if (!exists) return true;

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
                           "SELECT vault_uuid, meta_ext_blob FROM vault_schema_meta WHERE id = 1;",
                           -1,
                           &stmt,
                           NULL) != SQLITE_OK) {
        return false;
    }

    bool ok = false;
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) {
        ok = true;
    } else if (rc == SQLITE_ROW) {
        const void *u = sqlite3_column_blob(stmt, 0);
        int u_len = sqlite3_column_bytes(stmt, 0);
        const uint8_t *blob = (const uint8_t *)sqlite3_column_blob(stmt, 1);
        int blob_len = sqlite3_column_bytes(stmt, 1);
        if (u && u_len == (int)EXT_UUID_LEN && blob && blob_len >= 0) {
            uint8_t uuid[EXT_UUID_LEN];
            memcpy(uuid, u, EXT_UUID_LEN);
            uint8_t aad[EXT_AAD_VMETA_DOMLEN + EXT_UUID_LEN];
            size_t aad_len = 0U;
            build_vmeta_aad(uuid, aad, &aad_len);
            crypto_wipe(uuid, sizeof(uuid));
            ok = decrypt_ext_str(key, blob, (size_t)blob_len, aad, aad_len, DB_VAULT_META_MAX, out_json);
            if (ok && out_present) *out_present = true;
        }
    }
    sqlite3_finalize(stmt);
    return ok;
}

bool db_ext_set_vault_meta_with_uuid(sqlite3 *db,
                                     const uint8_t key[VAULT_KEY_LEN],
                                     const uint8_t opt_uuid[16],
                                     int target_schema_ver,
                                     const char *meta_json) {
    if (!db || !key) return false;
    const char *src = (meta_json && meta_json[0] != '\0') ? meta_json : "{}";
    size_t src_len = strlen(src);
    if (src_len > DB_VAULT_META_MAX || !bjson_is_valid(src) || src[0] != '{') {
        return false;
    }
    if (!ext_ensure_schema_meta_table(db)) return false;

    uint8_t uuid[EXT_UUID_LEN];
    bool has_uuid = false;
    int ver = DB_EXT_SCHEMA_V4;
    if (!db_ext_get_schema_version(db, &ver, uuid, &has_uuid)) {
        crypto_wipe(uuid, sizeof(uuid));
        return false;
    }
    if (!has_uuid) {
        if (opt_uuid) {
            memcpy(uuid, opt_uuid, EXT_UUID_LEN);
        } else {
            randombytes_buf(uuid, sizeof(uuid));
        }
        ver = (target_schema_ver >= DB_EXT_SCHEMA_V3 && target_schema_ver <= DB_EXT_SCHEMA_V4)
                  ? target_schema_ver
                  : DB_EXT_SCHEMA_V4;
    }

    uint8_t aad[EXT_AAD_VMETA_DOMLEN + EXT_UUID_LEN];
    size_t aad_len = 0U;
    build_vmeta_aad(uuid, aad, &aad_len);

    uint8_t *blob = NULL;
    size_t blob_len = 0U;
    if (!crypto_encrypt(key, (const uint8_t *)src, src_len, aad, aad_len, &blob, &blob_len)) {
        crypto_wipe(uuid, sizeof(uuid));
        return false;
    }

    int64_t now_s = (int64_t)time(NULL);
    const char *sql =
        "INSERT INTO vault_schema_meta (id, ext_schema_version, vault_uuid, migrated_at, meta_ext_blob) "
        "VALUES (1, ?, ?, ?, ?) "
        "ON CONFLICT(id) DO UPDATE SET meta_ext_blob = excluded.meta_ext_blob;";
    sqlite3_stmt *stmt = NULL;
    bool ok = false;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_bind_int(stmt, 1, ver) == SQLITE_OK &&
            sqlite3_bind_blob(stmt, 2, uuid, (int)EXT_UUID_LEN, SQLITE_STATIC) == SQLITE_OK &&
            sqlite3_bind_int64(stmt, 3, (sqlite3_int64)now_s) == SQLITE_OK &&
            sqlite3_bind_blob(stmt, 4, blob, (int)blob_len, SQLITE_STATIC) == SQLITE_OK &&
            sqlite3_step(stmt) == SQLITE_DONE) {
            ok = true;
        }
        sqlite3_finalize(stmt);
    }

    free(blob);
    crypto_wipe(uuid, sizeof(uuid));
    return ok;
}

bool db_ext_set_vault_meta(sqlite3 *db,
                           const uint8_t key[VAULT_KEY_LEN],
                           const char *meta_json) {
    return db_ext_set_vault_meta_with_uuid(db, key, NULL, DB_EXT_SCHEMA_V4, meta_json);
}

static bool mig_set_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "%s", msg ? msg : "Migration failed");
    return false;
}

bool db_ext_migrate_to_v4(sqlite3 *db,
                          const uint8_t dek[VAULT_KEY_LEN],
                          size_t *out_backfilled,
                          char *err_buf,
                          size_t err_cap) {
    if (out_backfilled) *out_backfilled = 0U;
    if (!db || !dek) return mig_set_err(err_buf, err_cap, "Invalid migration arguments");

    /* Verify SQLite integrity before inspecting records */
    sqlite3_stmt *ic = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA integrity_check(1);", -1, &ic, NULL) != SQLITE_OK) {
        return mig_set_err(err_buf, err_cap, "Failed starting SQLite integrity check");
    }
    bool ic_ok = false;
    if (sqlite3_step(ic) == SQLITE_ROW) {
        const unsigned char *txt = sqlite3_column_text(ic, 0);
        if (txt && strcmp((const char *)txt, "ok") == 0) ic_ok = true;
    }
    sqlite3_finalize(ic);
    if (!ic_ok) {
        return mig_set_err(err_buf, err_cap, "Database integrity check failed before migration");
    }

    int cur_ver = DB_EXT_SCHEMA_V3;
    uint8_t cur_uuid[EXT_UUID_LEN];
    bool has_uuid = false;
    if (!db_ext_get_schema_version(db, &cur_ver, cur_uuid, &has_uuid)) {
        crypto_wipe(cur_uuid, sizeof(cur_uuid));
        return mig_set_err(err_buf, err_cap, "Corrupt vault_schema_meta table");
    }
    if (cur_ver > DB_EXT_SCHEMA_V4) {
        crypto_wipe(cur_uuid, sizeof(cur_uuid));
        return mig_set_err(err_buf, err_cap, "Vault uses a newer unsupported storage version");
    }

    bool nested = (sqlite3_get_autocommit(db) == 0);
    if (!ext_exec_sql(db, nested ? "SAVEPOINT lockfast_mig_v4;" : "BEGIN IMMEDIATE;")) {
        crypto_wipe(cur_uuid, sizeof(cur_uuid));
        return mig_set_err(err_buf, err_cap, "Failed starting migration transaction");
    }

    bool ok = true;
    size_t backfilled = 0U;

    bool has_ext = false, has_prefs = false;
    if (!ext_table_exists(db, "entry_ext", &has_ext) ||
        !ext_table_exists(db, "vault_prefs", &has_prefs)) {
        ok = mig_set_err(err_buf, err_cap, "Failed inspecting vault tables");
    }

    /* Verify all base entries decrypt cleanly before creating/mutating v4 structures */
    VaultEntry *probe_entry = sodium_malloc(sizeof(*probe_entry));
    if (ok && !probe_entry) {
        ok = mig_set_err(err_buf, err_cap, "Out of locked memory");
    }
    int64_t *all_ids = NULL;
    size_t id_count = 0U;
    size_t id_cap = 0U;

    if (ok) {
        sqlite3_stmt *sel = NULL;
        if (sqlite3_prepare_v2(db, "SELECT id FROM entries ORDER BY id ASC;", -1, &sel, NULL) != SQLITE_OK) {
            ok = mig_set_err(err_buf, err_cap, "Failed enumerating entries");
        } else {
            int rc = SQLITE_ROW;
            while ((rc = sqlite3_step(sel)) == SQLITE_ROW) {
                int64_t eid = (int64_t)sqlite3_column_int64(sel, 0);
                memset(probe_entry, 0, sizeof(*probe_entry));
                if (!db_get_entry(db, dek, eid, probe_entry)) {
                    ok = mig_set_err(err_buf, err_cap, "Corrupt base item failed decryption during migration");
                    break;
                }
                if (id_count == id_cap) {
                    size_t next_cap = (id_cap == 0U) ? 32U : (id_cap * 2U);
                    int64_t *next = realloc(all_ids, next_cap * sizeof(int64_t));
                    if (!next) {
                        ok = mig_set_err(err_buf, err_cap, "Out of memory during migration");
                        break;
                    }
                    all_ids = next;
                    id_cap = next_cap;
                }
                all_ids[id_count++] = eid;
            }
            if (ok && rc != SQLITE_DONE) {
                ok = mig_set_err(err_buf, err_cap, "Failed iterating vault entries");
            }
            sqlite3_finalize(sel);
        }
    }

    /* Verify all existing entry_ext rows decrypt and contain valid JSON objects */
    if (ok && has_ext) {
        sqlite3_stmt *esel = NULL;
        if (sqlite3_prepare_v2(db, "SELECT entry_id FROM entry_ext ORDER BY entry_id ASC;", -1, &esel, NULL) != SQLITE_OK) {
            ok = mig_set_err(err_buf, err_cap, "Failed enumerating extension rows");
        } else {
            int rc = SQLITE_ROW;
            while ((rc = sqlite3_step(esel)) == SQLITE_ROW) {
                int64_t eid = (int64_t)sqlite3_column_int64(esel, 0);
                char *em = NULL, *es = NULL;
                bool present = false;
                if (!db_ext_get_entry(db, dek, eid, &em, &es, &present) || !present ||
                    !em || em[0] != '{' || !bjson_is_valid(em) ||
                    !es || es[0] != '{' || !bjson_is_valid(es)) {
                    if (em) { crypto_wipe(em, strlen(em)); lockfast_secret_free(em); }
                    if (es) { crypto_wipe(es, strlen(es)); lockfast_secret_free(es); }
                    ok = mig_set_err(err_buf, err_cap, "Corrupt extension record aborted migration");
                    break;
                }
                crypto_wipe(em, strlen(em));
                crypto_wipe(es, strlen(es));
                lockfast_secret_free(em);
                lockfast_secret_free(es);
            }
            if (ok && rc != SQLITE_DONE) {
                ok = mig_set_err(err_buf, err_cap, "Failed iterating extension records");
            }
            sqlite3_finalize(esel);
        }
    }

    /* Verify existing vault_prefs if present */
    char *existing_prefs = NULL;
    bool prefs_present = false;
    if (ok && has_prefs) {
        if (!db_ext_get_prefs(db, dek, &existing_prefs, &prefs_present)) {
            ok = mig_set_err(err_buf, err_cap, "Corrupt vault_prefs record aborted migration");
        } else if (prefs_present && (!existing_prefs || existing_prefs[0] != '{' || !bjson_is_valid(existing_prefs))) {
            ok = mig_set_err(err_buf, err_cap, "Invalid vault_prefs JSON aborted migration");
        }
        if (existing_prefs) {
            crypto_wipe(existing_prefs, strlen(existing_prefs));
            lockfast_secret_free(existing_prefs);
            existing_prefs = NULL;
        }
    }

    /* Ensure v4 tables exist and backfill missing extensions */
    if (ok && (!ext_ensure_entry_table(db) ||
               !ext_ensure_prefs_table(db) ||
               !ext_ensure_schema_meta_table(db) ||
               !ext_exec_sql(db,
                             "CREATE TABLE IF NOT EXISTS entry_links ("
                             "    src_uuid BLOB NOT NULL,"
                             "    dst_uuid BLOB NOT NULL,"
                             "    rel_blob BLOB NOT NULL,"
                             "    PRIMARY KEY (src_uuid, dst_uuid)"
                             ");"))) {
        ok = mig_set_err(err_buf, err_cap, "Failed creating v4 storage tables");
    }

    if (ok && (!has_prefs || !prefs_present)) {
        if (!db_ext_set_prefs(db, dek, "{}")) {
            ok = mig_set_err(err_buf, err_cap, "Failed initializing vault_prefs");
        }
    }

    for (size_t i = 0U; ok && i < id_count; i++) {
        char *em = NULL, *es = NULL;
        bool present = false;
        if (!db_ext_get_entry(db, dek, all_ids[i], &em, &es, &present)) {
            ok = mig_set_err(err_buf, err_cap, "Failed reading entry extension state");
            break;
        }
        if (em) { crypto_wipe(em, strlen(em)); lockfast_secret_free(em); }
        if (es) { crypto_wipe(es, strlen(es)); lockfast_secret_free(es); }
        if (present) continue;

        memset(probe_entry, 0, sizeof(*probe_entry));
        if (!db_get_entry(db, dek, all_ids[i], probe_entry)) {
            ok = mig_set_err(err_buf, err_cap, "Failed re-reading base entry during backfill");
            break;
        }
        ModelItemMeta mm;
        model_parse_item_meta(NULL, NULL, probe_entry, &mm);
        char patch[96];
        snprintf(patch, sizeof(patch), "{\"itemType\":\"%s\"}", mm.id);
        char *norm_meta = NULL;
        if (!model_normalize_ext_meta("{}", patch, (int64_t)time(NULL) * INT64_C(1000), false,
                                      &norm_meta, err_buf, err_cap) ||
            !db_ext_set_entry(db, dek, all_ids[i], norm_meta, "{}")) {
            ok = mig_set_err(err_buf, err_cap, "Failed backfilling v4 item extension");
        } else {
            backfilled++;
        }
        if (norm_meta) {
            crypto_wipe(norm_meta, strlen(norm_meta));
            free(norm_meta);
        }
    }

    free(all_ids);
    if (probe_entry) {
        crypto_wipe(probe_entry, sizeof(*probe_entry));
        lockfast_secret_free(probe_entry);
    }

    if (ok) {
        if (!has_uuid) randombytes_buf(cur_uuid, sizeof(cur_uuid));
        char *existing_vmeta = NULL;
        bool vm_present = false;
        if (!db_ext_get_vault_meta(db, dek, &existing_vmeta, &vm_present)) {
            ok = mig_set_err(err_buf, err_cap, "Failed verifying existing vault metadata");
        } else {
            const char *vmeta_src = (vm_present && existing_vmeta) ? existing_vmeta : "{}";
            uint8_t aad[EXT_AAD_VMETA_DOMLEN + EXT_UUID_LEN];
            size_t aad_len = 0U;
            build_vmeta_aad(cur_uuid, aad, &aad_len);
            uint8_t *blob = NULL;
            size_t blob_len = 0U;
            if (!crypto_encrypt(dek, (const uint8_t *)vmeta_src, strlen(vmeta_src),
                                aad, aad_len, &blob, &blob_len)) {
                ok = mig_set_err(err_buf, err_cap, "Failed encrypting v4 schema metadata");
            } else {
                const char *msql =
                    "INSERT INTO vault_schema_meta (id, ext_schema_version, vault_uuid, migrated_at, meta_ext_blob) "
                    "VALUES (1, ?, ?, ?, ?) "
                    "ON CONFLICT(id) DO UPDATE SET "
                    "ext_schema_version = excluded.ext_schema_version, "
                    "migrated_at = excluded.migrated_at, "
                    "meta_ext_blob = excluded.meta_ext_blob;";
                sqlite3_stmt *ms = NULL;
                if (sqlite3_prepare_v2(db, msql, -1, &ms, NULL) == SQLITE_OK) {
                    if (sqlite3_bind_int(ms, 1, DB_EXT_SCHEMA_V4) != SQLITE_OK ||
                        sqlite3_bind_blob(ms, 2, cur_uuid, (int)EXT_UUID_LEN, SQLITE_STATIC) != SQLITE_OK ||
                        sqlite3_bind_int64(ms, 3, (sqlite3_int64)time(NULL)) != SQLITE_OK ||
                        sqlite3_bind_blob(ms, 4, blob, (int)blob_len, SQLITE_STATIC) != SQLITE_OK ||
                        sqlite3_step(ms) != SQLITE_DONE) {
                        ok = mig_set_err(err_buf, err_cap, "Failed recording v4 schema metadata");
                    }
                    sqlite3_finalize(ms);
                } else {
                    ok = mig_set_err(err_buf, err_cap, "Failed preparing v4 metadata statement");
                }
                free(blob);
            }
        }
        if (existing_vmeta) {
            crypto_wipe(existing_vmeta, strlen(existing_vmeta));
            lockfast_secret_free(existing_vmeta);
        }
    }
    crypto_wipe(cur_uuid, sizeof(cur_uuid));

    if (ok) {
        if (!ext_exec_sql(db, nested ? "RELEASE SAVEPOINT lockfast_mig_v4;" : "COMMIT;")) {
            (void)ext_exec_sql(db,
                               nested
                                   ? "ROLLBACK TO SAVEPOINT lockfast_mig_v4; RELEASE SAVEPOINT lockfast_mig_v4;"
                                   : "ROLLBACK;");
            return mig_set_err(err_buf, err_cap, "Migration commit aborted");
        }
        if (out_backfilled) *out_backfilled = backfilled;
        return true;
    }

    (void)ext_exec_sql(db,
                       nested
                           ? "ROLLBACK TO SAVEPOINT lockfast_mig_v4; RELEASE SAVEPOINT lockfast_mig_v4;"
                           : "ROLLBACK;");
    return false;
}
