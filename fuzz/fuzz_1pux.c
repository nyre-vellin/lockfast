#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "transfer.h"
#include "vault.h"
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static sqlite3 *g_db = NULL;
static uint8_t  g_dek[VAULT_KEY_LEN];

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
    if (!db_open(":memory:", &g_db) || !db_init_vault(g_db, "fuzz-1pux-master", g_dek)) {
        abort();
    }
    VaultEntry e;
    memset(&e, 0, sizeof(e));
    snprintf(e.title, sizeof(e.title), "seed");
    int64_t sid = 0;
    if (!db_add_entry(g_db, g_dek, &e, &sid) ||
        !db_ext_set_entry(g_db, g_dek, sid, "{}", "{}") ||
        sqlite3_exec(g_db, "DELETE FROM entry_ext; DELETE FROM entries;", NULL, NULL, NULL) != SQLITE_OK) {
        abort();
    }
    (void)atexit(fuzz_cleanup);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0U || size > (2U * 1024U * 1024U)) {
        return 0;
    }

    uint8_t mode = (uint8_t)(data[0] % 3U);
    const uint8_t *rest = data + 1U;
    size_t rest_len = size - 1U;
    TransferStats stats;
    memset(&stats, 0, sizeof(stats));
    char err[256];
    err[0] = '\0';

    if (mode == 0U) {
        if (transfer_import_1pux_buf(g_db, g_dek, rest, rest_len, &stats, err, sizeof(err)) &&
            stats.imported > 0U) {
            uint8_t *out_zip = NULL;
            size_t out_len = 0U;
            size_t exported = 0U;
            if (transfer_export_1pux_buf(g_db, g_dek, &out_zip, &out_len, &exported, err, sizeof(err))) {
                crypto_wipe(out_zip, out_len);
                lockfast_secret_free(out_zip);
            }
        }
    } else if (mode == 1U) {
        (void)transfer_import_1p_csv_buf(g_db, g_dek, rest, rest_len, &stats, err, sizeof(err));
    } else {
        (void)transfer_probe_json_buf(rest, rest_len, err, sizeof(err));
    }

    if (sqlite3_exec(g_db, "DELETE FROM entry_ext; DELETE FROM entries;", NULL, NULL, NULL) != SQLITE_OK) {
        abort();
    }
    return 0;
}
