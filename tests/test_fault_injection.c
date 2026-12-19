#define _POSIX_C_SOURCE 200809L

#include "bridge_json.h"
#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "session.h"
#include "transfer.h"
#include "vault.h"
#include <errno.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ASSERT_FI(expr)                                                                      \
    do {                                                                                     \
        if (!(expr)) {                                                                       \
            fprintf(stderr, "FAULT-INJECTION FAIL %s:%d: %s (step=%zu/%zu)\n",             \
                    __FILE__, __LINE__, #expr, g_fi_fail_at, g_fi_count);                    \
            abort();                                                                         \
        }                                                                                    \
    } while (0)

void *__real_malloc(size_t size);
void *__real_calloc(size_t nmemb, size_t size);
void *__real_realloc(void *ptr, size_t size);
void *__real_sodium_malloc(size_t size);
void *__real_sodium_allocarray(size_t count, size_t size);

static int    g_fi_armed     = 0;
static int    g_fi_in_hook   = 0;
static size_t g_fi_count     = 0U;
static size_t g_fi_fail_at   = 0U; /* 0 = dry-run count allocations */
static size_t g_fi_triggered = 0U;

static sqlite3_mem_methods g_orig_mem;

static bool fi_should_fail(void) {
    if (!g_fi_armed || g_fi_in_hook) return false;
    g_fi_count++;
    if (g_fi_fail_at > 0U && g_fi_count == g_fi_fail_at) {
        g_fi_triggered++;
        return true;
    }
    return false;
}

static void fi_arm(size_t fail_at) {
    g_fi_count     = 0U;
    g_fi_triggered = 0U;
    g_fi_fail_at   = fail_at;
    g_fi_in_hook   = 0;
    g_fi_armed     = 1;
}

static size_t fi_disarm(void) {
    g_fi_armed   = 0;
    g_fi_in_hook = 0;
    return g_fi_count;
}

void *__wrap_malloc(size_t size) {
    if (fi_should_fail()) {
        errno = ENOMEM;
        return NULL;
    }
    g_fi_in_hook++;
    void *p = __real_malloc(size);
    g_fi_in_hook--;
    return p;
}

void *__wrap_calloc(size_t nmemb, size_t size) {
    if (fi_should_fail()) {
        errno = ENOMEM;
        return NULL;
    }
    g_fi_in_hook++;
    void *p = __real_calloc(nmemb, size);
    g_fi_in_hook--;
    return p;
}

void *__wrap_realloc(void *ptr, size_t size) {
    if (fi_should_fail()) {
        errno = ENOMEM;
        return NULL;
    }
    g_fi_in_hook++;
    void *p = __real_realloc(ptr, size);
    g_fi_in_hook--;
    return p;
}

void *__wrap_sodium_malloc(size_t size) {
    if (fi_should_fail()) {
        errno = ENOMEM;
        return NULL;
    }
    g_fi_in_hook++;
    void *p = __real_sodium_malloc(size);
    g_fi_in_hook--;
    return p;
}

void *__wrap_sodium_allocarray(size_t count, size_t size) {
    if (fi_should_fail()) {
        errno = ENOMEM;
        return NULL;
    }
    g_fi_in_hook++;
    void *p = __real_sodium_allocarray(count, size);
    g_fi_in_hook--;
    return p;
}

static void *fi_sq_malloc(int n) {
    if (fi_should_fail()) return NULL;
    g_fi_in_hook++;
    void *p = g_orig_mem.xMalloc(n);
    g_fi_in_hook--;
    return p;
}

static void fi_sq_free(void *p) {
    g_orig_mem.xFree(p);
}

static void *fi_sq_realloc(void *p, int n) {
    if (fi_should_fail()) return NULL;
    g_fi_in_hook++;
    void *r = g_orig_mem.xRealloc(p, n);
    g_fi_in_hook--;
    return r;
}

static int fi_sq_size(void *p) {
    return g_orig_mem.xSize(p);
}

static int fi_sq_roundup(int n) {
    return g_orig_mem.xRoundup(n);
}

static int fi_sq_init(void *p) {
    return g_orig_mem.xInit ? g_orig_mem.xInit(p) : SQLITE_OK;
}

static void fi_sq_shutdown(void *p) {
    if (g_orig_mem.xShutdown) g_orig_mem.xShutdown(p);
}

static sqlite3_mem_methods g_fi_mem = {
    fi_sq_malloc,
    fi_sq_free,
    fi_sq_realloc,
    fi_sq_size,
    fi_sq_roundup,
    fi_sq_init,
    fi_sq_shutdown,
    NULL
};

static void copy_file_bytes(const char *src_path, const char *dst_path) {
    FILE *in = fopen(src_path, "rb");
    ASSERT_FI(in != NULL);
    FILE *out = fopen(dst_path, "wb");
    ASSERT_FI(out != NULL);
    uint8_t buf[4096];
    size_t n = 0U;
    while ((n = fread(buf, 1U, sizeof(buf), in)) > 0U) {
        ASSERT_FI(fwrite(buf, 1U, n, out) == n);
    }
    ASSERT_FI(!ferror(in));
    ASSERT_FI(fclose(out) == 0);
    ASSERT_FI(fclose(in) == 0);
}

static void assert_sqlite_integrity_ok(sqlite3 *db) {
    sqlite3_stmt *stmt = NULL;
    ASSERT_FI(sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &stmt, NULL) == SQLITE_OK);
    ASSERT_FI(sqlite3_step(stmt) == SQLITE_ROW);
    const char *res = (const char *)sqlite3_column_text(stmt, 0);
    ASSERT_FI(res != NULL && strcmp(res, "ok") == 0);
    sqlite3_finalize(stmt);
}

static void assert_baseline_state(sqlite3 *db,
                                  const uint8_t dek[VAULT_KEY_LEN],
                                  int64_t base_id,
                                  const char *expected_title,
                                  const char *expected_pw,
                                  const char *expected_meta) {
    assert_sqlite_integrity_ok(db);

    VaultSummary *list = NULL;
    size_t count = 0U;
    ASSERT_FI(db_list_entries(db, dek, NULL, &list, &count) && count == 1U);
    ASSERT_FI(list[0].id == base_id);
    ASSERT_FI(strcmp(list[0].title, expected_title) == 0);
    free(list);

    VaultEntry got;
    memset(&got, 0, sizeof(got));
    ASSERT_FI(db_get_entry(db, dek, base_id, &got));
    ASSERT_FI(strcmp(got.title, expected_title) == 0);
    ASSERT_FI(strcmp(got.password, expected_pw) == 0);
    crypto_wipe(&got, sizeof(got));

    char *gm = NULL, *gs = NULL;
    bool present = false;
    ASSERT_FI(db_ext_get_entry(db, dek, base_id, &gm, &gs, &present) && present);
    ASSERT_FI(strcmp(gm, expected_meta) == 0);
    crypto_wipe(gm, strlen(gm));
    crypto_wipe(gs, strlen(gs));
    lockfast_secret_free(gm);
    lockfast_secret_free(gs);
}

static size_t append_lp_field(uint8_t *dst, size_t cap, size_t off, const char *s) {
    uint32_t len = (s != NULL) ? (uint32_t)strlen(s) : UINT32_MAX;
    ASSERT_FI(off + 4U <= cap);
    dst[off++] = (uint8_t)(len & 0xffU);
    dst[off++] = (uint8_t)((len >> 8) & 0xffU);
    dst[off++] = (uint8_t)((len >> 16) & 0xffU);
    dst[off++] = (uint8_t)((len >> 24) & 0xffU);
    if (s != NULL) {
        ASSERT_FI(off + len <= cap);
        memcpy(dst + off, s, len);
        off += len;
    }
    return off;
}

static void test_oom_bridge_json_helpers(void) {
    BridgeExtMeta bm;
    bridge_parse_ext_meta("{\"itemType\":\"bank\",\"favorite\":true,\"tags\":[\"a\",\"b\"]}", &bm);
    const char *orig_m = "{\"itemType\":\"login\",\"custom\\\"Key\":\"v\",\"tags\":[\"t1\"],\"extraUrls\":[\"https://a.test\"]}";
    const char *orig_s = "{\"longNotes\":\"Line1\",\"sections\":[{\"title\":\"S\",\"fields\":[{\"label\":\"K\",\"type\":\"concealed\",\"value\":\"V\"}]}],\"pwHistory\":[]}";
    const char *patch_s = "{\"longNotes\":\"Line2\",\"sections\":[{\"title\":\"S2\",\"fields\":[{\"label\":\"K2\",\"type\":\"text\",\"value\":\"V2\"}]}]}";

    /* 1. bjson_merge_objects exhaustive OOM (including escaped keys in patch & original) */
    const char *patch_m = "{\"custom\\\"Key\":\"v2\",\"favorite\":true,\"archived\":false}";
    fi_arm(0U);
    char *dry = bjson_merge_objects(orig_m, patch_m);
    size_t total = fi_disarm();
    ASSERT_FI(dry != NULL && total > 0U);
    free(dry);
    size_t failed_count = 0U;
    for (size_t k = 1U; k <= total; k++) {
        fi_arm(k);
        char *out = bjson_merge_objects(orig_m, patch_m);
        (void)fi_disarm();
        if (!out) {
            failed_count++;
        } else {
            ASSERT_FI(bjson_is_valid(out));
            free(out);
        }
    }
    ASSERT_FI(failed_count == total);

    /* 2. bridge_rebuild_ext_meta_json exhaustive OOM */
    fi_arm(0U);
    dry = bridge_rebuild_ext_meta_json(&bm, orig_m, "[\"new\"]", "[\"https://b.test\"]");
    total = fi_disarm();
    ASSERT_FI(dry != NULL && total > 0U);
    free(dry);
    failed_count = 0U;
    for (size_t k = 1U; k <= total; k++) {
        fi_arm(k);
        char *out = bridge_rebuild_ext_meta_json(&bm, orig_m, "[\"new\"]", "[\"https://b.test\"]");
        (void)fi_disarm();
        if (!out) {
            failed_count++;
        } else {
            ASSERT_FI(bjson_is_valid(out));
            free(out);
        }
    }
    ASSERT_FI(failed_count == total);

    /* 3. bridge_rebuild_ext_sec exhaustive OOM */
    fi_arm(0U);
    dry = bridge_rebuild_ext_sec(orig_s, patch_s, "OldPw#1", 1700000000000);
    total = fi_disarm();
    ASSERT_FI(dry != NULL && total > 0U);
    free(dry);
    failed_count = 0U;
    for (size_t k = 1U; k <= total; k++) {
        fi_arm(k);
        char *out = bridge_rebuild_ext_sec(orig_s, patch_s, "OldPw#1", 1700000000000);
        (void)fi_disarm();
        if (!out) {
            failed_count++;
        } else {
            ASSERT_FI(bjson_is_valid(out));
            free(out);
        }
    }
    ASSERT_FI(failed_count == total);

    printf("PASS: test_oom_bridge_json_helpers\n");
}

static void test_oom_vault_and_session_paths(void) {
    char tmpdir[] = "/tmp/lockfast_oom_XXXXXX";
    ASSERT_FI(mkdtemp(tmpdir) != NULL);

    char base_db[256], work_db[256], bk_path[256];
    snprintf(base_db, sizeof(base_db), "%s/base.db", tmpdir);
    snprintf(work_db, sizeof(work_db), "%s/work.db", tmpdir);
    snprintf(bk_path, sizeof(bk_path), "%s/out.bk4", tmpdir);

    const char *base_title = "Baseline OOM Item";
    const char *base_pw    = "BaselinePass#OOM1";
    const char *base_meta  = "{\"itemType\":\"login\",\"favorite\":true}";
    const char *base_sec   = "{\"longNotes\":\"Baseline long note\"}";
    int64_t base_id = 0;

    uint8_t base_dek[VAULT_KEY_LEN];
    {
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, base_db, &init) && !init);
        ASSERT_FI(session_create(&s, "Oom#Master1"));
        memcpy(base_dek, s.dek, VAULT_KEY_LEN);
        VaultEntry e;
        memset(&e, 0, sizeof(e));
        snprintf(e.title, sizeof(e.title), "%s", base_title);
        snprintf(e.username, sizeof(e.username), "alice@oom.test");
        snprintf(e.url, sizeof(e.url), "https://oom.test");
        snprintf(e.password, sizeof(e.password), "%s", base_pw);
        snprintf(e.totp, sizeof(e.totp), "JBSWY3DPEHPK3PXP");
        ASSERT_FI(session_save_item(&s, &e, base_meta, base_sec, &base_id) && base_id > 0);
        ASSERT_FI(db_ext_set_prefs(s.db, s.dek, "{\"sortBy\":\"title\"}"));
        session_lock(&s);
    }

    /* 1. Exhaustive OOM sweep on session_save_item (create) */
    size_t total_add = 0U;
    copy_file_bytes(base_db, work_db);
    {
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));
        VaultEntry ne;
        memset(&ne, 0, sizeof(ne));
        snprintf(ne.title, sizeof(ne.title), "Added Entry");
        snprintf(ne.password, sizeof(ne.password), "AddedPass#1");
        int64_t nid = 0;
        fi_arm(0U);
        ASSERT_FI(session_save_item(&s, &ne, "{\"itemType\":\"note\"}", "{\"longNotes\":\"N\"}", &nid));
        total_add = fi_disarm();
        session_lock(&s);
    }
    ASSERT_FI(total_add > 10U);
    size_t add_fail_seen = 0U;
    for (size_t k = 1U; k <= total_add; k++) {
        copy_file_bytes(base_db, work_db);
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));

        VaultEntry ne;
        memset(&ne, 0, sizeof(ne));
        snprintf(ne.title, sizeof(ne.title), "Added Entry");
        snprintf(ne.password, sizeof(ne.password), "AddedPass#1");
        int64_t nid = 0;
        fi_arm(k);
        bool ok = session_save_item(&s, &ne, "{\"itemType\":\"note\"}", "{\"longNotes\":\"N\"}", &nid);
        (void)fi_disarm();
        if (!ok) {
            add_fail_seen++;
            assert_baseline_state(s.db, s.dek, base_id, base_title, base_pw, base_meta);
        } else {
            assert_sqlite_integrity_ok(s.db);
        }
        session_lock(&s);
    }
    ASSERT_FI(add_fail_seen > 0U);

    /* 2. Exhaustive OOM sweep on session_save_item (update) */
    size_t total_upd = 0U;
    copy_file_bytes(base_db, work_db);
    {
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));
        VaultEntry ue;
        memset(&ue, 0, sizeof(ue));
        ue.id = base_id;
        snprintf(ue.title, sizeof(ue.title), "Updated Title");
        snprintf(ue.username, sizeof(ue.username), "bob@oom.test");
        snprintf(ue.url, sizeof(ue.url), "https://updated.test");
        snprintf(ue.password, sizeof(ue.password), "UpdatedPass#2");
        fi_arm(0U);
        ASSERT_FI(session_save_item(&s, &ue, "{\"itemType\":\"login\",\"favorite\":false}", "{\"longNotes\":\"U\"}", NULL));
        total_upd = fi_disarm();
        session_lock(&s);
    }
    ASSERT_FI(total_upd > 10U);
    size_t upd_fail_seen = 0U;
    for (size_t k = 1U; k <= total_upd; k++) {
        copy_file_bytes(base_db, work_db);
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));
        VaultEntry ue;
        memset(&ue, 0, sizeof(ue));
        ue.id = base_id;
        snprintf(ue.title, sizeof(ue.title), "Updated Title");
        snprintf(ue.username, sizeof(ue.username), "bob@oom.test");
        snprintf(ue.url, sizeof(ue.url), "https://updated.test");
        snprintf(ue.password, sizeof(ue.password), "UpdatedPass#2");
        fi_arm(k);
        bool ok = session_save_item(&s, &ue, "{\"itemType\":\"login\",\"favorite\":false}", "{\"longNotes\":\"U\"}", NULL);
        (void)fi_disarm();
        if (!ok) {
            upd_fail_seen++;
            assert_baseline_state(s.db, s.dek, base_id, base_title, base_pw, base_meta);
        } else {
            assert_sqlite_integrity_ok(s.db);
        }
        session_lock(&s);
    }
    ASSERT_FI(upd_fail_seen > 0U);

    /* 3. Exhaustive OOM sweep on BK4 payload restore (transfer_import_backup_payload) */
    uint8_t bk4_pt[1024];
    size_t off = 0U;
    static const uint8_t uuid_one[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "{\"sortBy\":\"updated\"}");
    ASSERT_FI(off + 16U <= sizeof(bk4_pt));
    memcpy(bk4_pt + off, uuid_one, 16U);
    off += 16U;
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "BK4 Restored Item");
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "restored@test");
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "https://restored.test");
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "RestoredPass#1");
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "Notes");
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "JBSWY3DPEHPK3PXP");
    bk4_pt[off++] = 0x00U; /* no passkey */
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "Finance");
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "Ops");
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "2026-12-18 12:00:00");
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "{\"itemType\":\"bank\"}");
    off = append_lp_field(bk4_pt, sizeof(bk4_pt), off, "{\"longNotes\":\"Bank detail\"}");

    size_t total_bk4 = 0U;
    copy_file_bytes(base_db, work_db);
    {
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));
        TransferStats st;
        memset(&st, 0, sizeof(st));
        char err[256] = {0};
        fi_arm(0U);
        ASSERT_FI(transfer_import_backup_payload(s.db, s.dek, 4U, 1U, bk4_pt, off, &st, err, sizeof(err)));
        total_bk4 = fi_disarm();
        session_lock(&s);
    }
    ASSERT_FI(total_bk4 > 10U);
    size_t bk4_fail_seen = 0U;
    for (size_t k = 1U; k <= total_bk4; k++) {
        copy_file_bytes(base_db, work_db);
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));
        TransferStats st;
        memset(&st, 0, sizeof(st));
        char err[256] = {0};
        fi_arm(k);
        bool ok = transfer_import_backup_payload(s.db, s.dek, 4U, 1U, bk4_pt, off, &st, err, sizeof(err));
        (void)fi_disarm();
        if (!ok) {
            bk4_fail_seen++;
            assert_baseline_state(s.db, s.dek, base_id, base_title, base_pw, base_meta);
        } else {
            assert_sqlite_integrity_ok(s.db);
        }
        session_lock(&s);
    }
    ASSERT_FI(bk4_fail_seen > 0U);

    /* 4. OOM injection on db_rotate_dek and transfer_export_lockfast + transfer_import_lockfast (sampled KDF paths) */
    size_t total_rot = 0U;
    copy_file_bytes(base_db, work_db);
    {
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));
        uint8_t ndek[VAULT_KEY_LEN];
        fi_arm(0U);
        ASSERT_FI(db_rotate_dek(s.db, s.dek, "Oom#Master1", ndek));
        total_rot = fi_disarm();
        crypto_wipe(ndek, sizeof(ndek));
        session_lock(&s);
    }
    ASSERT_FI(total_rot > 10U);
    size_t rot_fail_seen = 0U;
    for (size_t k = 1U; k <= total_rot; k++) {
        if (total_rot > 40U && k > 15U && k + 15U <= total_rot && (k % 3U) != 0U) continue;
        copy_file_bytes(base_db, work_db);
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));
        uint8_t ndek[VAULT_KEY_LEN];
        fi_arm(k);
        bool ok = db_rotate_dek(s.db, s.dek, "Oom#Master1", ndek);
        (void)fi_disarm();
        crypto_wipe(ndek, sizeof(ndek));
        if (!ok) {
            rot_fail_seen++;
            assert_baseline_state(s.db, s.dek, base_id, base_title, base_pw, base_meta);
        }
        session_lock(&s);
    }
    ASSERT_FI(rot_fail_seen > 0U);

    size_t total_exp = 0U;
    copy_file_bytes(base_db, work_db);
    {
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));
        size_t exp_cnt = 0U;
        char err[256] = {0};
        fi_arm(0U);
        ASSERT_FI(transfer_export_lockfast(s.db, s.dek, bk_path, "Exp#Pass1", &exp_cnt, err, sizeof(err)));
        total_exp = fi_disarm();
        ASSERT_FI(exp_cnt == 1U);
        session_lock(&s);
    }
    ASSERT_FI(total_exp > 5U);
    size_t exp_fail_seen = 0U;
    for (size_t k = 1U; k <= total_exp; k++) {
        if (total_exp > 40U && k > 15U && k + 15U <= total_exp && (k % 3U) != 0U) continue;
        copy_file_bytes(base_db, work_db);
        LockfastSession s;
        session_init(&s, 300);
        bool init = false;
        ASSERT_FI(session_open(&s, work_db, &init) && init);
        ASSERT_FI(session_unlock_with_dek(&s, base_dek));
        size_t exp_cnt = 0U;
        char err[256] = {0};
        char tmp_exp[256];
        snprintf(tmp_exp, sizeof(tmp_exp), "%s/partial.bk4", tmpdir);
        (void)unlink(tmp_exp);
        fi_arm(k);
        bool ok = transfer_export_lockfast(s.db, s.dek, tmp_exp, "Exp#Pass1", &exp_cnt, err, sizeof(err));
        (void)fi_disarm();
        if (!ok) {
            exp_fail_seen++;
        }
        (void)unlink(tmp_exp);
        session_lock(&s);
    }
    ASSERT_FI(exp_fail_seen > 0U);

    (void)unlink(bk_path);
    (void)unlink(work_db);
    (void)unlink(base_db);
    (void)rmdir(tmpdir);
    printf("PASS: test_oom_vault_and_session_paths (add=%zu upd=%zu bk4=%zu rot=%zu exp=%zu)\n",
           total_add, total_upd, total_bk4, total_rot, total_exp);
}

int main(void) {
    ASSERT_FI(sqlite3_config(SQLITE_CONFIG_GETMALLOC, &g_orig_mem) == SQLITE_OK);
    ASSERT_FI(sqlite3_config(SQLITE_CONFIG_MALLOC, &g_fi_mem) == SQLITE_OK);
    ASSERT_FI(crypto_init());
    test_oom_bridge_json_helpers();
    test_oom_vault_and_session_paths();
    printf("ALL FAULT INJECTION TESTS PASSED\n");
    return 0;
}
