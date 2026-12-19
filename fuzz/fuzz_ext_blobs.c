#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "vault.h"
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static sqlite3 *g_db = NULL;
static uint8_t  g_dek[VAULT_KEY_LEN];
static int64_t  g_eid = 0;

static void fuzz_cleanup(void) {
    if (g_db) {
        db_close(g_db);
        g_db = NULL;
    }
    crypto_wipe(g_dek, sizeof(g_dek));
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    if (!crypto_init()) {
        abort();
    }
    if (!db_open(":memory:", &g_db) || !db_init_vault(g_db, "fuzz-ext-master", g_dek)) {
        abort();
    }
    VaultEntry e;
    memset(&e, 0, sizeof(e));
    snprintf(e.title, sizeof(e.title), "ExtFuzzSeed");
    snprintf(e.username, sizeof(e.username), "user");
    snprintf(e.password, sizeof(e.password), "pass");
    if (!db_add_entry(g_db, g_dek, &e, &g_eid) ||
        !db_ext_set_entry(g_db, g_dek, g_eid, "{}", "{}") ||
        !db_ext_set_prefs(g_db, g_dek, "{}")) {
        abort();
    }
    (void)atexit(fuzz_cleanup);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0U || size > (256U * 1024U)) {
        return 0;
    }

    uint8_t mode = (uint8_t)(data[0] % 3U);
    const uint8_t *rest = data + 1U;
    size_t rest_len = size - 1U;
    size_t half = rest_len / 2U;

    if (mode == 0U) {
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(g_db,
                               "UPDATE entry_ext SET ext_meta_blob = ?1, ext_sec_blob = ?2 WHERE entry_id = ?3;",
                               -1,
                               &stmt,
                               NULL) == SQLITE_OK) {
            (void)sqlite3_bind_blob(stmt, 1, rest, (int)half, SQLITE_STATIC);
            (void)sqlite3_bind_blob(stmt, 2, rest + half, (int)(rest_len - half), SQLITE_STATIC);
            (void)sqlite3_bind_int64(stmt, 3, (sqlite3_int64)g_eid);
            (void)sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }

        char *gm = NULL;
        char *gs = NULL;
        bool present = false;
        if (db_ext_get_entry(g_db, g_dek, g_eid, &gm, &gs, &present)) {
            if (gm) {
                crypto_wipe(gm, strlen(gm));
                lockfast_secret_free(gm);
            }
            if (gs) {
                crypto_wipe(gs, strlen(gs));
                lockfast_secret_free(gs);
            }
        }
        DbExtMetaItem *items = NULL;
        size_t icount = 0U;
        if (db_ext_list_meta(g_db, g_dek, &items, &icount)) {
            db_ext_meta_list_free(items, icount);
        }
        char rev[DB_REVISION_CAP];
        (void)db_entry_revision(g_db, g_eid, rev);

        if (!db_ext_set_entry(g_db, g_dek, g_eid, "{}", "{}")) {
            abort();
        }
    } else if (mode == 1U) {
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(g_db,
                               "UPDATE vault_prefs SET prefs_blob = ?1 WHERE id = 1;",
                               -1,
                               &stmt,
                               NULL) == SQLITE_OK) {
            (void)sqlite3_bind_blob(stmt, 1, rest, (int)rest_len, SQLITE_STATIC);
            (void)sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }
        char *prefs = NULL;
        bool present = false;
        if (db_ext_get_prefs(g_db, g_dek, &prefs, &present) && prefs) {
            crypto_wipe(prefs, strlen(prefs));
            lockfast_secret_free(prefs);
        }
        if (!db_ext_set_prefs(g_db, g_dek, "{}")) {
            abort();
        }
    } else {
        char *mstr = calloc(half + 1U, 1U);
        char *sstr = calloc((rest_len - half) + 1U, 1U);
        if (mstr && sstr) {
            if (half > 0U) {
                memcpy(mstr, rest, half);
            }
            if (rest_len - half > 0U) {
                memcpy(sstr, rest + half, rest_len - half);
            }
            (void)db_ext_set_entry(g_db, g_dek, g_eid, mstr, sstr);
            (void)db_ext_set_prefs(g_db, g_dek, mstr);

            char *gm = NULL;
            char *gs = NULL;
            bool present = false;
            if (db_ext_get_entry(g_db, g_dek, g_eid, &gm, &gs, &present)) {
                if (gm) {
                    crypto_wipe(gm, strlen(gm));
                    lockfast_secret_free(gm);
                }
                if (gs) {
                    crypto_wipe(gs, strlen(gs));
                    lockfast_secret_free(gs);
                }
            }
            char *prefs = NULL;
            if (db_ext_get_prefs(g_db, g_dek, &prefs, &present) && prefs) {
                crypto_wipe(prefs, strlen(prefs));
                lockfast_secret_free(prefs);
            }
            if (!db_ext_set_entry(g_db, g_dek, g_eid, "{}", "{}") ||
                !db_ext_set_prefs(g_db, g_dek, "{}")) {
                abort();
            }
        }
        if (mstr) {
            crypto_wipe(mstr, half);
            free(mstr);
        }
        if (sstr) {
            crypto_wipe(sstr, rest_len - half);
            free(sstr);
        }
    }
    return 0;
}
