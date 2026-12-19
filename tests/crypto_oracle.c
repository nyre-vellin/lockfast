#include "bw_crypto.h"
#include "crypto.h"
#include "pgp_sym.h"
#include "proton_crypto.h"
#include "runtime.h"
#include "vault.h"
#include "zip_mini.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool hex_decode(const char *hex, uint8_t **out_buf, size_t *out_len) {
    if (!hex || !out_buf || !out_len) return false;
    size_t slen = strlen(hex);
    if ((slen % 2U) != 0U) return false;
    size_t len = slen / 2U;
    uint8_t *buf = calloc(len + 1U, 1U);
    if (!buf) return false;
    for (size_t i = 0U; i < len; i++) {
        int hi = hex_nibble(hex[i * 2U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            crypto_wipe(buf, len);
            free(buf);
            return false;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_buf = buf;
    *out_len = len;
    return true;
}

static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        printf("%02x", buf[i]);
    }
}

static bool read_all_stdin(uint8_t **out_buf, size_t *out_len) {
    size_t cap = 4096U;
    size_t len = 0U;
    uint8_t *buf = malloc(cap);
    if (!buf) return false;
    for (;;) {
        if (len == cap) {
            if (cap > (8U * 1024U * 1024U)) {
                crypto_wipe(buf, len);
                free(buf);
                return false;
            }
            size_t next_cap = cap * 2U;
            uint8_t *next = realloc(buf, next_cap);
            if (!next) {
                crypto_wipe(buf, len);
                free(buf);
                return false;
            }
            buf = next;
            cap = next_cap;
        }
        size_t n = fread(buf + len, 1U, cap - len, stdin);
        if (n == 0U) {
            break;
        }
        len += n;
    }
    *out_buf = buf;
    *out_len = len;
    return true;
}

int main(int argc, char **argv) {
    if (!crypto_init() || argc < 2) {
        return 2;
    }
    const char *op = argv[1];

    if (strcmp(op, "bw-derive-pbkdf2") == 0) {
        if (argc < 5) return 2;
        uint8_t *pw = NULL, *salt = NULL;
        size_t pw_len = 0U, salt_len = 0U;
        if (!hex_decode(argv[2], &pw, &pw_len) ||
            !hex_decode(argv[3], &salt, &salt_len)) {
            free(pw);
            free(salt);
            return 2;
        }
        BwKdfParams params = {
            .kdf_type = BW_KDF_PBKDF2_SHA256,
            .iterations = (uint32_t)strtoul(argv[4], NULL, 10),
            .memory_mib = 0U,
            .parallelism = 0U
        };
        uint8_t enc_key[BW_KEY_LEN], mac_key[BW_KEY_LEN];
        bool ok = bw_derive_keys((const char *)pw, pw_len, (const char *)salt, salt_len,
                                 &params, enc_key, mac_key);
        crypto_wipe(pw, pw_len);
        crypto_wipe(salt, salt_len);
        free(pw);
        free(salt);
        if (!ok) return 1;
        print_hex(enc_key, BW_KEY_LEN);
        putchar(' ');
        print_hex(mac_key, BW_KEY_LEN);
        putchar('\n');
        crypto_wipe(enc_key, sizeof(enc_key));
        crypto_wipe(mac_key, sizeof(mac_key));
        return 0;
    }

    if (strcmp(op, "bw-enc") == 0) {
        if (argc < 5) return 2;
        uint8_t *ek = NULL, *mk = NULL, *pt = NULL;
        size_t ek_l = 0U, mk_l = 0U, pt_l = 0U;
        if (!hex_decode(argv[2], &ek, &ek_l) || ek_l != BW_KEY_LEN ||
            !hex_decode(argv[3], &mk, &mk_l) || mk_l != BW_KEY_LEN ||
            !hex_decode(argv[4], &pt, &pt_l)) {
            free(ek); free(mk); free(pt);
            return 2;
        }
        char *enc_str = NULL;
        size_t enc_len = 0U;
        bool ok = bw_encstring_encrypt(ek, mk, pt, pt_l, &enc_str, &enc_len);
        crypto_wipe(ek, ek_l); crypto_wipe(mk, mk_l); crypto_wipe(pt, pt_l);
        free(ek); free(mk); free(pt);
        if (!ok || !enc_str) return 1;
        fwrite(enc_str, 1U, enc_len, stdout);
        putchar('\n');
        free(enc_str);
        return 0;
    }

    if (strcmp(op, "bw-dec") == 0) {
        if (argc < 5) return 2;
        uint8_t *ek = NULL, *mk = NULL;
        size_t ek_l = 0U, mk_l = 0U;
        if (!hex_decode(argv[2], &ek, &ek_l) || ek_l != BW_KEY_LEN ||
            !hex_decode(argv[3], &mk, &mk_l) || mk_l != BW_KEY_LEN) {
            free(ek); free(mk);
            return 2;
        }
        uint8_t *pt = NULL;
        size_t pt_l = 0U;
        bool ok = bw_encstring_decrypt(ek, mk, argv[4], strlen(argv[4]), &pt, &pt_l);
        crypto_wipe(ek, ek_l); crypto_wipe(mk, mk_l);
        free(ek); free(mk);
        if (!ok) {
            lockfast_secret_free(pt);
            return 1;
        }
        print_hex(pt, pt_l);
        putchar('\n');
        if (pt) {
            crypto_wipe(pt, pt_l);
            lockfast_secret_free(pt);
        }
        return 0;
    }

    if (strcmp(op, "pgp-enc") == 0) {
        if (argc < 4) return 2;
        const char *pass = argv[2];
        uint8_t *pt = NULL;
        size_t pt_l = 0U;
        if (!hex_decode(argv[3], &pt, &pt_l)) {
            free(pt);
            return 2;
        }
        char *arm = NULL;
        size_t arm_l = 0U;
        char err[256] = {0};
        bool ok = pgp_sym_encrypt_armored(pt, pt_l, pass, strlen(pass),
                                          96U, 1730000000U, &arm, &arm_l, err, sizeof(err));
        crypto_wipe(pt, pt_l);
        free(pt);
        if (!ok || !arm) return 1;
        fwrite(arm, 1U, arm_l, stdout);
        free(arm);
        return 0;
    }

    if (strcmp(op, "pgp-dec") == 0) {
        if (argc < 3) return 2;
        uint8_t *msg = NULL;
        size_t msg_l = 0U;
        if (!read_all_stdin(&msg, &msg_l)) return 1;
        uint8_t *pt = NULL;
        size_t pt_l = 0U;
        char err[256] = {0};
        bool ok = pgp_sym_decrypt_locked(msg, msg_l, argv[2], strlen(argv[2]),
                                         &pt, &pt_l, err, sizeof(err));
        crypto_wipe(msg, msg_l);
        free(msg);
        if (!ok) {
            lockfast_secret_free(pt);
            return 1;
        }
        print_hex(pt, pt_l);
        putchar('\n');
        if (pt) {
            crypto_wipe(pt, pt_l);
            lockfast_secret_free(pt);
        }
        return 0;
    }

    if (strcmp(op, "zip-build") == 0) {
        if (argc < 3) return 2;
        uint8_t *in = NULL;
        size_t in_l = 0U;
        if (!read_all_stdin(&in, &in_l)) return 1;
        uint8_t *zbuf = NULL;
        size_t zlen = 0U;
        char err[256] = {0};
        bool ok = zip_build_single_store_locked(argv[2], in, in_l, &zbuf, &zlen, err, sizeof(err));
        crypto_wipe(in, in_l);
        free(in);
        if (!ok || !zbuf) return 1;
        fwrite(zbuf, 1U, zlen, stdout);
        crypto_wipe(zbuf, zlen);
        lockfast_secret_free(zbuf);
        return 0;
    }

    if (strcmp(op, "zip-extract") == 0) {
        if (argc < 3) return 2;
        uint8_t *zbuf = NULL;
        size_t zlen = 0U;
        if (!read_all_stdin(&zbuf, &zlen)) return 1;
        uint8_t *out = NULL;
        size_t out_l = 0U;
        char err[256] = {0};
        bool ok = zip_extract_file_locked(zbuf, zlen, argv[2], &out, &out_l, err, sizeof(err));
        crypto_wipe(zbuf, zlen);
        free(zbuf);
        if (!ok || !out) {
            lockfast_secret_free(out);
            return 1;
        }
        print_hex(out, out_l);
        putchar('\n');
        crypto_wipe(out, out_l);
        lockfast_secret_free(out);
        return 0;
    }

    if (strcmp(op, "proton-p256") == 0) {
        if (argc < 3) return 2;
        uint8_t *d = NULL;
        size_t dl = 0U;
        if (!hex_decode(argv[2], &d, &dl) || dl != 32U) {
            free(d);
            return 2;
        }
        uint8_t qx[32], qy[32];
        bool ok = proton_p256_public_from_private(d, qx, qy);
        crypto_wipe(d, dl);
        free(d);
        if (!ok) return 1;
        print_hex(qx, 32U);
        putchar(' ');
        print_hex(qy, 32U);
        putchar('\n');
        return 0;
    }

    if (strcmp(op, "proton-pkcs8") == 0) {
        if (argc < 3) return 2;
        ProtonRawKey k;
        memset(&k, 0, sizeof(k));
        if (!proton_pkcs8_decode(argv[2], &k)) {
            crypto_wipe(&k, sizeof(k));
            return 1;
        }
        char reenc[256];
        if (!proton_pkcs8_encode(&k, reenc, sizeof(reenc))) {
            crypto_wipe(&k, sizeof(k));
            return 1;
        }
        printf("%u ", (unsigned)k.alg);
        print_hex(k.d, 32U);
        putchar(' ');
        print_hex(k.x, 32U);
        putchar(' ');
        print_hex(k.y, 32U);
        printf(" %s\n", reenc);
        crypto_wipe(&k, sizeof(k));
        return 0;
    }

    return 2;
}
