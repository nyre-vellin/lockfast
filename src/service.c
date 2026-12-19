#define _POSIX_C_SOURCE 200809L

#include "service.h"
#include "crypto.h"
#include "db.h"
#include "json_mini.h"
#include "runtime.h"
#include "totp.h"
#include "transfer.h"
#include <errno.h>
#include <fcntl.h>
#include <sodium.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void svc_set_err(ServiceStatus *out_st,
                        ServiceStatus code,
                        char *err_buf,
                        size_t err_cap,
                        const char *msg) {
    if (out_st) *out_st = code;
    if (err_buf && err_cap > 0U) {
        snprintf(err_buf, err_cap, "%s", msg ? msg : "Operation failed");
    }
}

const char *service_status_code_str(ServiceStatus st) {
    switch (st) {
    case SVC_OK: return "ok";
    case SVC_INVALID: return "invalid_input";
    case SVC_LOCKED: return "vault_locked";
    case SVC_NOT_FOUND: return "not_found";
    case SVC_CONFLICT: return "revision_conflict";
    case SVC_ERR:
    default: return "internal_error";
    }
}

static const char *bsearch_ext_meta(const DbExtMetaItem *arr, size_t count, int64_t id) {
    if (!arr || count == 0U) return NULL;
    size_t lo = 0U, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (arr[mid].entry_id < id) lo = mid + 1U;
        else if (arr[mid].entry_id > id) hi = mid;
        else return arr[mid].ext_meta_json;
    }
    return NULL;
}


static bool query_entry_uuid_and_created(sqlite3 *db,
                                         int64_t id,
                                         char out_uuid[37],
                                         char out_created[32]) {
    out_uuid[0] = '\0';
    out_created[0] = '\0';
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
                           "SELECT entry_uuid, COALESCE(created_at, '') FROM entries WHERE id = ?;",
                           -1,
                           &stmt,
                           NULL) != SQLITE_OK) {
        return false;
    }
    bool ok = false;
    if (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)id) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW) {
        const void *u = sqlite3_column_blob(stmt, 0);
        int u_len = sqlite3_column_bytes(stmt, 0);
        if (u && u_len == 16) {
            model_uuid_format((const uint8_t *)u, out_uuid);
        }
        const unsigned char *ca = sqlite3_column_text(stmt, 1);
        if (ca) {
            snprintf(out_created, 32U, "%s", (const char *)ca);
        }
        ok = true;
    }
    sqlite3_finalize(stmt);
    return ok;
}

bool service_resolve_item_id(LockfastSession *s,
                             const char *target,
                             int64_t *out_id,
                             ServiceStatus *out_status,
                             char *err_buf,
                             size_t err_cap) {
    if (out_id) *out_id = 0;
    if (!session_is_unlocked(s)) {
        svc_set_err(out_status, SVC_LOCKED, err_buf, err_cap, "Vault is locked (unlock first)");
        return false;
    }
    if (!target || target[0] == '\0' || !out_id) {
        svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Item ID, UUID, or title required");
        return false;
    }

    int64_t parsed_id = 0;
    if (vault_parse_entry_id(target, &parsed_id)) {
        char rev[DB_REVISION_CAP];
        if (!db_entry_revision(s->db, parsed_id, rev)) {
            svc_set_err(out_status, SVC_NOT_FOUND, err_buf, err_cap, "Item not found");
            return false;
        }
        *out_id = parsed_id;
        if (out_status) *out_status = SVC_OK;
        return true;
    }

    uint8_t uuid_bytes[16];
    if (model_uuid_parse(target, uuid_bytes)) {
        sqlite3_stmt *stmt = NULL;
        int64_t found_id = 0;
        if (sqlite3_prepare_v2(s->db, "SELECT id FROM entries WHERE entry_uuid = ?;", -1, &stmt, NULL) == SQLITE_OK) {
            if (sqlite3_bind_blob(stmt, 1, uuid_bytes, 16, SQLITE_STATIC) == SQLITE_OK &&
                sqlite3_step(stmt) == SQLITE_ROW) {
                found_id = (int64_t)sqlite3_column_int64(stmt, 0);
            }
            sqlite3_finalize(stmt);
        }
        crypto_wipe(uuid_bytes, sizeof(uuid_bytes));
        if (found_id > 0) {
            *out_id = found_id;
            if (out_status) *out_status = SVC_OK;
            return true;
        }
        svc_set_err(out_status, SVC_NOT_FOUND, err_buf, err_cap, "Item UUID not found");
        return false;
    }

    VaultSummary *list = NULL;
    size_t count = 0U;
    if (!session_list_entries(s, NULL, &list, &count)) {
        svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Failed listing items");
        return false;
    }
    int64_t match_id = 0;
    size_t matches = 0U;
    for (size_t i = 0U; i < count; i++) {
        if (strcmp(list[i].title, target) == 0) {
            match_id = list[i].id;
            matches++;
        }
    }
    if (list) {
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
    }
    if (matches == 0U) {
        svc_set_err(out_status, SVC_NOT_FOUND, err_buf, err_cap, "Item not found");
        return false;
    }
    if (matches > 1U) {
        svc_set_err(out_status, SVC_INVALID, err_buf, err_cap,
                    "Multiple items share that title; specify numeric ID or UUID");
        return false;
    }
    *out_id = match_id;
    if (out_status) *out_status = SVC_OK;
    return true;
}

bool service_list_items(LockfastSession *s,
                        const char *query,
                        ServiceItemSummary **out_items,
                        size_t *out_count,
                        ServiceStatus *out_status,
                        char *err_buf,
                        size_t err_cap) {
    if (out_items) *out_items = NULL;
    if (out_count) *out_count = 0U;
    if (!session_is_unlocked(s)) {
        svc_set_err(out_status, SVC_LOCKED, err_buf, err_cap, "Vault is locked (unlock first)");
        return false;
    }

    VaultSummary *list = NULL;
    size_t count = 0U;
    if (!session_list_entries(s, NULL, &list, &count)) {
        svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Failed reading entries");
        return false;
    }

    DbExtMetaItem *metas = NULL;
    size_t meta_count = 0U;
    if (!session_ext_list_meta(s, &metas, &meta_count)) {
        if (list) {
            crypto_wipe(list, count * sizeof(VaultSummary));
            free(list);
        }
        svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Failed decrypting item metadata");
        return false;
    }

    ModelQuery mq;
    model_query_parse(query, &mq);

    ServiceItemSummary *res = count > 0U ? calloc(count, sizeof(ServiceItemSummary)) : NULL;
    if (count > 0U && !res) {
        db_ext_meta_list_free(metas, meta_count);
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
        svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Out of memory");
        return false;
    }

    VaultEntry *scratch = sodium_malloc(sizeof(*scratch));
    if (!scratch) {
        free(res);
        db_ext_meta_list_free(metas, meta_count);
        if (list) {
            crypto_wipe(list, count * sizeof(VaultSummary));
            free(list);
        }
        svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Out of locked memory");
        return false;
    }

    size_t out_n = 0U;
    bool ok = true;
    for (size_t i = 0U; i < count; i++) {
        const char *mjson = bsearch_ext_meta(metas, meta_count, list[i].id);
        memset(scratch, 0, sizeof(*scratch));
        if (!db_get_entry(s->db, s->dek, list[i].id, scratch)) {
            ok = false;
            svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Failed decrypting item");
            break;
        }
        bool has_totp = (scratch->totp[0] != '\0');
        bool has_pk = scratch->passkey.present;
        char pk_sum[256] = {0};
        if (has_pk) {
            vault_passkey_format_summary(&scratch->passkey, pk_sum, sizeof(pk_sum));
        }
        crypto_wipe(scratch, sizeof(*scratch));

        if (!model_query_matches(&mq, &list[i], mjson, has_totp, has_pk)) {
            continue;
        }

        ServiceItemSummary *dst = &res[out_n];
        dst->base = list[i];
        (void)query_entry_uuid_and_created(s->db, list[i].id, dst->uuid_hex, dst->created_at);
        (void)db_entry_revision(s->db, list[i].id, dst->revision);
        model_parse_item_meta(mjson, &list[i], NULL, &dst->meta);
        if (has_pk && (!mjson || strstr(mjson, "\"itemType\"") == NULL)) {
            snprintf(dst->meta.id, sizeof(dst->meta.id), "passkey");
        }
        dst->has_totp = has_totp;
        dst->has_passkey = has_pk;
        snprintf(dst->passkey_summary, sizeof(dst->passkey_summary), "%s", pk_sum);

        const char *src_m = (mjson && mjson[0] != '\0') ? mjson : "{}";
        size_t ml = strlen(src_m);
        dst->ext_meta_json = sodium_malloc(ml + 1U);
        if (!dst->ext_meta_json) {
            ok = false;
            svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Out of locked memory");
            break;
        }
        memcpy(dst->ext_meta_json, src_m, ml + 1U);
        out_n++;
    }

    lockfast_secret_free(scratch);
    db_ext_meta_list_free(metas, meta_count);
    if (list) {
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
    }

    if (!ok) {
        service_list_free(res, out_n);
        return false;
    }

    if (out_items) *out_items = res;
    else service_list_free(res, out_n);
    if (out_count) *out_count = out_n;
    if (out_status) *out_status = SVC_OK;
    return true;
}

void service_list_free(ServiceItemSummary *items, size_t count) {
    if (!items) return;
    for (size_t i = 0U; i < count; i++) {
        if (items[i].ext_meta_json) {
            crypto_wipe(items[i].ext_meta_json, strlen(items[i].ext_meta_json));
            lockfast_secret_free(items[i].ext_meta_json);
        }
    }
    crypto_wipe(items, count * sizeof(ServiceItemSummary));
    free(items);
}

bool service_get_item(LockfastSession *s,
                      int64_t id,
                      ServiceItemDetail *out_detail,
                      ServiceStatus *out_status,
                      char *err_buf,
                      size_t err_cap) {
    if (!out_detail || id <= 0) {
        svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Invalid item ID");
        return false;
    }
    memset(out_detail, 0, sizeof(*out_detail));
    if (!session_is_unlocked(s)) {
        svc_set_err(out_status, SVC_LOCKED, err_buf, err_cap, "Vault is locked (unlock first)");
        return false;
    }
    if (!session_get_entry(s, id, &out_detail->entry)) {
        svc_set_err(out_status, SVC_NOT_FOUND, err_buf, err_cap, "Item not found");
        return false;
    }
    (void)query_entry_uuid_and_created(s->db, id, out_detail->uuid_hex, out_detail->created_at);
    (void)db_entry_revision(s->db, id, out_detail->revision);

    bool present = false;
    if (!session_ext_get_entry(s, id, &out_detail->ext_meta_json, &out_detail->ext_sec_json, &present)) {
        service_detail_free(out_detail);
        svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Failed decrypting item extension data");
        return false;
    }
    if (!out_detail->ext_meta_json) {
        out_detail->ext_meta_json = sodium_malloc(3U);
        if (out_detail->ext_meta_json) memcpy(out_detail->ext_meta_json, "{}", 3U);
    }
    if (!out_detail->ext_sec_json) {
        out_detail->ext_sec_json = sodium_malloc(3U);
        if (out_detail->ext_sec_json) memcpy(out_detail->ext_sec_json, "{}", 3U);
    }
    if (!out_detail->ext_meta_json || !out_detail->ext_sec_json) {
        service_detail_free(out_detail);
        svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Out of locked memory");
        return false;
    }
    model_parse_item_meta(out_detail->ext_meta_json, NULL, &out_detail->entry, &out_detail->meta);
    if (out_status) *out_status = SVC_OK;
    return true;
}

void service_detail_free(ServiceItemDetail *detail) {
    if (!detail) return;
    if (detail->ext_meta_json) {
        crypto_wipe(detail->ext_meta_json, strlen(detail->ext_meta_json));
        lockfast_secret_free(detail->ext_meta_json);
    }
    if (detail->ext_sec_json) {
        crypto_wipe(detail->ext_sec_json, strlen(detail->ext_sec_json));
        lockfast_secret_free(detail->ext_sec_json);
    }
    crypto_wipe(detail, sizeof(*detail));
}

bool service_save_item(LockfastSession *s,
                       int64_t id,
                       const char *expected_rev,
                       const ServiceItemInput *in,
                       int64_t *out_id,
                       char *out_rev,
                       size_t rev_cap,
                       ServiceStatus *out_status,
                       char *err_buf,
                       size_t err_cap) {
    if (out_id) *out_id = 0;
    if (out_rev && rev_cap > 0U) out_rev[0] = '\0';
    if (!session_is_unlocked(s)) {
        svc_set_err(out_status, SVC_LOCKED, err_buf, err_cap, "Vault is locked (unlock first)");
        return false;
    }
    if (!in || id < 0) {
        svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Invalid item save payload");
        return false;
    }

    bool is_update = (id > 0);
    if (!is_update && !in->has_title) {
        svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Title is required");
        return false;
    }

    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    char *old_pw = sodium_malloc(MAX_PASS_LEN);
    if (!entry || !old_pw) {
        lockfast_secret_free(entry);
        lockfast_secret_free(old_pw);
        svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Out of locked memory");
        return false;
    }
    memset(entry, 0, sizeof(*entry));
    memset(old_pw, 0, MAX_PASS_LEN);

    bool nested = (sqlite3_get_autocommit(s->db) == 0);
    if (sqlite3_exec(s->db, nested ? "SAVEPOINT svc_save;" : "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        lockfast_secret_free(entry);
        lockfast_secret_free(old_pw);
        svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Database lock failed");
        return false;
    }

    char *orig_meta = NULL;
    char *orig_sec = NULL;
    char *norm_notes = NULL;
    char *merged_meta = NULL;
    char *merged_sec = NULL;
    bool ok = true;

    if (is_update) {
        char cur_rev[DB_REVISION_CAP];
        if (!db_entry_revision(s->db, id, cur_rev) || !db_get_entry(s->db, s->dek, id, entry)) {
            svc_set_err(out_status, SVC_NOT_FOUND, err_buf, err_cap, "Item not found");
            ok = false;
        } else if (expected_rev && expected_rev[0] != '\0' && strcmp(cur_rev, expected_rev) != 0) {
            svc_set_err(out_status, SVC_CONFLICT, err_buf, err_cap,
                        "Item changed since it was opened; reload and review before saving");
            ok = false;
        } else {
            snprintf(old_pw, MAX_PASS_LEN, "%s", entry->password);
            bool present = false;
            if (!db_ext_get_entry(s->db, s->dek, id, &orig_meta, &orig_sec, &present)) {
                svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Failed reading item extensions");
                ok = false;
            }
        }
    }

    /* Validate and apply base fields atomically */
    if (ok && in->has_title) {
        if (!model_validate_single_line(in->title, "Title", MODEL_TITLE_MAX, true, err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        } else {
            snprintf(entry->title, sizeof(entry->title), "%s", in->title ? in->title : "");
        }
    }
    if (ok && in->has_username) {
        if (!model_validate_single_line(in->username, "Username", MODEL_USER_MAX, false, err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        } else {
            snprintf(entry->username, sizeof(entry->username), "%s", in->username ? in->username : "");
        }
    }
    if (ok && in->has_url) {
        if (!model_validate_single_line(in->url, "URL", MODEL_URL_MAX, false, err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        } else {
            snprintf(entry->url, sizeof(entry->url), "%s", in->url ? in->url : "");
        }
    }
    if (ok && in->has_folder) {
        if (!model_validate_single_line(in->folder, "Folder", MODEL_FOLDER_MAX, false, err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        } else {
            snprintf(entry->folder, sizeof(entry->folder), "%s", in->folder ? in->folder : "");
        }
    }
    if (ok && in->has_collection) {
        if (!model_validate_single_line(in->collection, "Collection", MODEL_COLLECTION_MAX, false, err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        } else {
            snprintf(entry->collection, sizeof(entry->collection), "%s", in->collection ? in->collection : "");
        }
    }
    if (ok && in->has_password) {
        if (!model_validate_single_line(in->password, "Password", MODEL_PASSWORD_MAX, false, err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        } else {
            snprintf(entry->password, sizeof(entry->password), "%s", in->password ? in->password : "");
        }
    }
    if (ok && in->has_totp) {
        const char *tsrc = in->totp ? in->totp : "";
        if (tsrc[0] == '\0') {
            entry->totp[0] = '\0';
        } else if (!model_validate_single_line(tsrc, "TOTP secret", MODEL_TOTP_MAX, false, err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        } else if (!totp_validate_spec(tsrc) ||
                   !totp_normalize_spec(tsrc, entry->totp, sizeof(entry->totp))) {
            svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Invalid Base32 TOTP secret or otpauth URI");
            ok = false;
        }
    }
    if (ok && in->has_notes) {
        if (!model_validate_multiline(in->notes, "Notes", MODEL_LONG_NOTES_MAX,
                                      &norm_notes, entry->notes, sizeof(entry->notes),
                                      err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        }
    }
    if (ok) {
        if (in->passkey_mode == SVC_PASSKEY_CLEAR) {
            memset(&entry->passkey, 0, sizeof(entry->passkey));
        } else if (in->passkey_mode == SVC_PASSKEY_SET) {
            entry->passkey = in->passkey;
            if (!vault_passkey_is_valid(&entry->passkey)) {
                svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Invalid passkey metadata");
                ok = false;
            }
        }
    }

    int64_t now_ms = (int64_t)time(NULL) * INT64_C(1000);
    if (ok) {
        if (!model_normalize_ext_meta(orig_meta, in->ext_meta_patch, now_ms, is_update,
                                      &merged_meta, err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        }
    }

    /* Inject validated multiline longNotes cleanly into sec patch when in->has_notes is set */
    char *sec_patch_alloc = NULL;
    const char *sec_patch = in->ext_sec_patch;
    if (ok && in->has_notes && norm_notes != NULL) {
        BjBuf sb = {0};
        if (!bj_buf_cstr(&sb, "{\"longNotes\":") ||
            !bj_buf_json_str(&sb, norm_notes) ||
            !bj_buf_ch(&sb, '}')) {
            bj_buf_free(&sb);
            svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Out of memory serializing notes");
            ok = false;
        } else if (in->ext_sec_patch && in->ext_sec_patch[0] != '\0') {
            sec_patch_alloc = bjson_merge_objects(in->ext_sec_patch, sb.data);
            bj_buf_free(&sb);
            if (!sec_patch_alloc) {
                svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Malformed section payload");
                ok = false;
            } else {
                sec_patch = sec_patch_alloc;
            }
        } else {
            sec_patch_alloc = sb.data;
            sec_patch = sec_patch_alloc;
        }
    }

    if (ok) {
        const char *old_pw_changed = (is_update && in->has_password && old_pw[0] != '\0' &&
                                      strcmp(old_pw, entry->password) != 0)
                                         ? old_pw
                                         : NULL;
        if (!model_normalize_ext_sec(orig_sec, sec_patch, old_pw_changed, now_ms, is_update,
                                     &merged_sec, err_buf, err_cap)) {
            if (out_status) *out_status = SVC_INVALID;
            ok = false;
        } else if (!in->has_notes && in->ext_sec_patch && in->ext_sec_patch[0] != '\0') {
            const char *ln_p = NULL;
            size_t ln_pl = 0U;
            if (bjson_member_ex(in->ext_sec_patch, strlen(in->ext_sec_patch), "longNotes", &ln_p, &ln_pl) > 0) {
                char *ln_val = bjson_get_str_alloc(merged_sec, "longNotes");
                if (!model_validate_multiline(ln_val ? ln_val : "", "Notes", MODEL_LONG_NOTES_MAX,
                                              NULL, entry->notes, sizeof(entry->notes),
                                              err_buf, err_cap)) {
                    if (out_status) *out_status = SVC_INVALID;
                    ok = false;
                }
                if (ln_val) { crypto_wipe(ln_val, strlen(ln_val)); free(ln_val); }
            }
        }
    }

    int64_t saved_id = 0;
    if (ok) {
        if (!session_save_item(s, entry, merged_meta, merged_sec, &saved_id)) {
            svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Failed saving item");
            ok = false;
        }
    }

    if (ok) {
        if (sqlite3_exec(s->db, nested ? "RELEASE svc_save;" : "COMMIT;", NULL, NULL, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(s->db,
                               nested ? "ROLLBACK TO svc_save; RELEASE svc_save;" : "ROLLBACK;",
                               NULL, NULL, NULL);
            svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Failed committing item write");
            ok = false;
        } else {
            if (out_id) *out_id = saved_id;
            if (out_rev && rev_cap >= DB_REVISION_CAP) {
                (void)db_entry_revision(s->db, saved_id, out_rev);
            }
            if (out_status) *out_status = SVC_OK;
        }
    } else {
        (void)sqlite3_exec(s->db,
                           nested ? "ROLLBACK TO svc_save; RELEASE svc_save;" : "ROLLBACK;",
                           NULL, NULL, NULL);
    }

    if (orig_meta) { crypto_wipe(orig_meta, strlen(orig_meta)); lockfast_secret_free(orig_meta); }
    if (orig_sec) { crypto_wipe(orig_sec, strlen(orig_sec)); lockfast_secret_free(orig_sec); }
    if (norm_notes) { crypto_wipe(norm_notes, strlen(norm_notes)); free(norm_notes); }
    if (sec_patch_alloc) { crypto_wipe(sec_patch_alloc, strlen(sec_patch_alloc)); free(sec_patch_alloc); }
    if (merged_meta) { crypto_wipe(merged_meta, strlen(merged_meta)); free(merged_meta); }
    if (merged_sec) { crypto_wipe(merged_sec, strlen(merged_sec)); free(merged_sec); }
    crypto_wipe(old_pw, MAX_PASS_LEN);
    crypto_wipe(entry, sizeof(*entry));
    lockfast_secret_free(old_pw);
    lockfast_secret_free(entry);
    return ok;
}

bool service_set_lifecycle(LockfastSession *s,
                           int64_t id,
                           const char *expected_rev,
                           const char *action,
                           char *out_rev,
                           size_t rev_cap,
                           ServiceStatus *out_status,
                           char *err_buf,
                           size_t err_cap) {
    if (out_rev && rev_cap > 0U) out_rev[0] = '\0';
    if (!session_is_unlocked(s)) {
        svc_set_err(out_status, SVC_LOCKED, err_buf, err_cap, "Vault is locked (unlock first)");
        return false;
    }
    if (id <= 0 || !action) {
        svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Invalid lifecycle action");
        return false;
    }

    if (strcmp(action, "delete") == 0) {
        bool nested = (sqlite3_get_autocommit(s->db) == 0);
        if (sqlite3_exec(s->db, nested ? "SAVEPOINT svc_del;" : "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
            svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Database lock failed");
            return false;
        }
        char cur_rev[DB_REVISION_CAP];
        if (!db_entry_revision(s->db, id, cur_rev)) {
            (void)sqlite3_exec(s->db, nested ? "ROLLBACK TO svc_del; RELEASE svc_del;" : "ROLLBACK;", NULL, NULL, NULL);
            svc_set_err(out_status, SVC_NOT_FOUND, err_buf, err_cap, "Item not found");
            return false;
        }
        if (expected_rev && expected_rev[0] != '\0' && strcmp(cur_rev, expected_rev) != 0) {
            (void)sqlite3_exec(s->db, nested ? "ROLLBACK TO svc_del; RELEASE svc_del;" : "ROLLBACK;", NULL, NULL, NULL);
            svc_set_err(out_status, SVC_CONFLICT, err_buf, err_cap, "Item changed concurrently; reload first");
            return false;
        }
        bool deleted = false;
        if (!session_delete_entry(s, id, &deleted) || !deleted ||
            sqlite3_exec(s->db, nested ? "RELEASE svc_del;" : "COMMIT;", NULL, NULL, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(s->db, nested ? "ROLLBACK TO svc_del; RELEASE svc_del;" : "ROLLBACK;", NULL, NULL, NULL);
            svc_set_err(out_status, SVC_ERR, err_buf, err_cap, "Failed permanently deleting item");
            return false;
        }
        if (out_status) *out_status = SVC_OK;
        return true;
    }

    char patch[128];
    int64_t now_ms = (int64_t)time(NULL) * INT64_C(1000);
    if (strcmp(action, "favorite") == 0) {
        snprintf(patch, sizeof(patch), "{\"favorite\":true}");
    } else if (strcmp(action, "unfavorite") == 0) {
        snprintf(patch, sizeof(patch), "{\"favorite\":false}");
    } else if (strcmp(action, "archive") == 0) {
        snprintf(patch, sizeof(patch), "{\"archived\":true}");
    } else if (strcmp(action, "unarchive") == 0) {
        snprintf(patch, sizeof(patch), "{\"archived\":false}");
    } else if (strcmp(action, "trash") == 0) {
        snprintf(patch, sizeof(patch), "{\"trashedAt\":%" PRId64 "}", now_ms);
    } else if (strcmp(action, "restore") == 0) {
        snprintf(patch, sizeof(patch), "{\"trashedAt\":0,\"archived\":false}");
    } else {
        svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Unsupported lifecycle action");
        return false;
    }

    ServiceItemInput in;
    memset(&in, 0, sizeof(in));
    in.ext_meta_patch = patch;
    return service_save_item(s, id, expected_rev, &in, NULL, out_rev, rev_cap, out_status, err_buf, err_cap);
}

static bool write_backup_file_exclusive(const char *path, const uint8_t *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    size_t off = 0U;
    bool ok = true;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        off += (size_t)n;
    }
    if (ok && fsync(fd) != 0) ok = false;
    if (close(fd) != 0) ok = false;
    if (!ok) (void)unlink(path);
    return ok;
}

bool service_migrate_v4(LockfastSession *s,
                        const char *master_pw,
                        const char *backup_out_path,
                        size_t *out_backfilled,
                        ServiceStatus *out_status,
                        char *err_buf,
                        size_t err_cap) {
    if (out_backfilled) *out_backfilled = 0U;
    if (!session_is_unlocked(s)) {
        svc_set_err(out_status, SVC_LOCKED, err_buf, err_cap, "Vault is locked (unlock first)");
        return false;
    }
    if (!master_pw || master_pw[0] == '\0') {
        svc_set_err(out_status, SVC_INVALID, err_buf, err_cap,
                    "Master password required to verify pre-migration encrypted backup");
        return false;
    }

    uint8_t check_dek[VAULT_KEY_LEN];
    if (!db_unlock_vault(s->db, master_pw, check_dek) ||
        sodium_memcmp(check_dek, s->dek, VAULT_KEY_LEN) != 0) {
        crypto_wipe(check_dek, sizeof(check_dek));
        svc_set_err(out_status, SVC_INVALID, err_buf, err_cap, "Wrong master password");
        return false;
    }
    crypto_wipe(check_dek, sizeof(check_dek));

    /* Step 1: Produce full BK4 snapshot and verify round-trip restore before touching vault */
    uint8_t *bk_buf = NULL;
    size_t bk_len = 0U;
    size_t exported = 0U;
    if (!transfer_export_lockfast_buf(s->db, s->dek, master_pw, &bk_buf, &bk_len, &exported,
                                      err_buf, err_cap)) {
        if (out_status) *out_status = SVC_ERR;
        return false;
    }

    sqlite3 *verify_db = NULL;
    uint8_t verify_dek[VAULT_KEY_LEN];
    TransferStats vstats = {0U, 0U};
    bool verify_ok = db_open(":memory:", &verify_db) &&
                     db_init_vault(verify_db, "mig-verify-tmp", verify_dek) &&
                     transfer_import_lockfast_buf(verify_db, verify_dek, bk_buf, bk_len,
                                                  master_pw, &vstats, err_buf, err_cap) &&
                     vstats.imported == exported;
    crypto_wipe(verify_dek, sizeof(verify_dek));
    if (verify_db) db_close(verify_db);

    if (!verify_ok) {
        crypto_wipe(bk_buf, bk_len);
        lockfast_secret_free(bk_buf);
        if (err_buf && err_cap > 0U && err_buf[0] == '\0') {
            snprintf(err_buf, err_cap, "Pre-migration backup verification failed");
        }
        if (out_status) *out_status = SVC_ERR;
        return false;
    }

    if (backup_out_path && backup_out_path[0] != '\0') {
        if (!write_backup_file_exclusive(backup_out_path, bk_buf, bk_len)) {
            crypto_wipe(bk_buf, bk_len);
            lockfast_secret_free(bk_buf);
            svc_set_err(out_status, SVC_ERR, err_buf, err_cap,
                        "Failed writing pre-migration backup file cleanly");
            return false;
        }
    }
    crypto_wipe(bk_buf, bk_len);
    lockfast_secret_free(bk_buf);

    /* Step 2: Execute transactional v3 -> v4 schema & metadata migration */
    bool mig_ok = db_ext_migrate_to_v4(s->db, s->dek, out_backfilled, err_buf, err_cap);
    session_touch(s);
    if (!mig_ok) {
        if (out_status) *out_status = SVC_ERR;
        return false;
    }
    if (out_status) *out_status = SVC_OK;
    return true;
}
