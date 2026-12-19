#include "../web/bridge_json.h"
#include "crypto.h"
#include "vault.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    if (!crypto_init()) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size > 65536U) {
        return 0;
    }

    char *full = calloc(size + 1U, 1U);
    if (!full) {
        return 0;
    }
    if (size > 0U) {
        memcpy(full, data, size);
    }

    size_t half = size / 2U;
    char *a = calloc(half + 1U, 1U);
    char *b = calloc((size - half) + 1U, 1U);
    if (a && b) {
        if (half > 0U) {
            memcpy(a, data, half);
        }
        if (size - half > 0U) {
            memcpy(b, data + half, size - half);
        }

        (void)bjson_is_valid(full);

        const char *mval = NULL;
        size_t mlen = 0U;
        (void)bjson_member_ex(full, size, "tags", &mval, &mlen);
        (void)bjson_member_ex(full, size, "extraUrls", &mval, &mlen);

        char *ln = bjson_get_str_alloc(full, "longNotes");
        if (ln) {
            crypto_wipe(ln, strlen(ln));
            free(ln);
        }

        BridgeExtMeta meta;
        bridge_parse_ext_meta(full, &meta);

        char *merged = bjson_merge_objects(a, b);
        if (merged) {
            crypto_wipe(merged, strlen(merged));
            free(merged);
        }

        char *rb_meta = bridge_rebuild_ext_meta_json(&meta, a, "[\"fuzzed\"]", b);
        if (rb_meta) {
            crypto_wipe(rb_meta, strlen(rb_meta));
            free(rb_meta);
        }

        char *rb_sec = bridge_rebuild_ext_sec(a, b, "OldPass#123", 1730000000000LL);
        if (rb_sec) {
            crypto_wipe(rb_sec, strlen(rb_sec));
            free(rb_sec);
        }

        const char *pwh = NULL;
        size_t pwh_len = 0U;
        if (bjson_member(full, size, "pwHistory", &pwh, &pwh_len)) {
            const char *hel = NULL;
            size_t hlen = 0U;
            for (size_t i = 0U; i < 8U && bjson_arr_get(pwh, pwh_len, i, &hel, &hlen); i++) {
                (void)bjson_member_ex(hel, hlen, "value", &mval, &mlen);
            }
        }

        VaultEntry e;
        memset(&e, 0, sizeof(e));
        size_t cpy_t = (half < MAX_TITLE_LEN - 1U) ? half : (MAX_TITLE_LEN - 1U);
        memcpy(e.title, a, cpy_t);
        size_t cpy_totp = ((size - half) < MAX_TOTP_LEN - 1U) ? (size - half) : (MAX_TOTP_LEN - 1U);
        memcpy(e.totp, b, cpy_totp);
        char *otp = bridge_build_otpauth_uri(&e);
        if (otp) {
            crypto_wipe(otp, strlen(otp));
            free(otp);
        }
        crypto_wipe(&e, sizeof(e));
    }

    if (a) {
        crypto_wipe(a, half);
        free(a);
    }
    if (b) {
        crypto_wipe(b, size - half);
        free(b);
    }
    crypto_wipe(full, size);
    free(full);
    return 0;
}
