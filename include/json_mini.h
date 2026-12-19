#ifndef LOCKFAST_JSON_MINI_H
#define LOCKFAST_JSON_MINI_H

#include "crypto.h"
#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} BjBuf;

static inline void bj_buf_free(BjBuf *b) {
    if (!b) return;
    if (b->data) {
        crypto_wipe(b->data, b->cap);
        free(b->data);
    }
    b->data = NULL;
    b->len = 0U;
    b->cap = 0U;
}

static inline bool bj_buf_reserve(BjBuf *b, size_t extra) {
    if (!b || extra > (512U * 1024U) || b->len > (512U * 1024U) - extra) {
        return false;
    }
    size_t need = b->len + extra + 1U;
    if (need <= b->cap) return true;
    size_t next_cap = (b->cap == 0U) ? 256U : b->cap;
    while (next_cap < need) next_cap *= 2U;
    char *next = calloc(next_cap, 1U);
    if (!next) return false;
    if (b->data && b->len > 0U) memcpy(next, b->data, b->len);
    if (b->data) {
        crypto_wipe(b->data, b->cap);
        free(b->data);
    }
    b->data = next;
    b->cap = next_cap;
    return true;
}

static inline bool bj_buf_mem(BjBuf *b, const char *s, size_t slen) {
    if (!bj_buf_reserve(b, slen)) return false;
    if (slen > 0U) {
        memcpy(b->data + b->len, s, slen);
        b->len += slen;
    }
    b->data[b->len] = '\0';
    return true;
}

static inline bool bj_buf_cstr(BjBuf *b, const char *s) {
    return bj_buf_mem(b, s ? s : "", s ? strlen(s) : 0U);
}

static inline bool bj_buf_ch(BjBuf *b, char c) {
    return bj_buf_mem(b, &c, 1U);
}

static inline bool bj_buf_fmt(BjBuf *b, const char *fmt, ...) {
    char tmp[128];
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        crypto_wipe(tmp, sizeof(tmp));
        return false;
    }
    if ((size_t)n < sizeof(tmp)) {
        va_end(ap2);
        bool ok = bj_buf_mem(b, tmp, (size_t)n);
        crypto_wipe(tmp, sizeof(tmp));
        return ok;
    }
    crypto_wipe(tmp, sizeof(tmp));
    char *dyn = malloc((size_t)n + 1U);
    if (!dyn) {
        va_end(ap2);
        return false;
    }
    int n2 = vsnprintf(dyn, (size_t)n + 1U, fmt, ap2);
    va_end(ap2);
    bool ok = (n2 == n) && bj_buf_mem(b, dyn, (size_t)n2);
    crypto_wipe(dyn, (size_t)n + 1U);
    free(dyn);
    return ok;
}

static inline bool bj_buf_json_str(BjBuf *b, const char *s) {
    if (!bj_buf_ch(b, '"')) return false;
    if (s) {
        for (size_t i = 0U; s[i] != '\0'; i++) {
            unsigned char c = (unsigned char)s[i];
            if (c == '"') { if (!bj_buf_cstr(b, "\\\"")) return false; }
            else if (c == '\\') { if (!bj_buf_cstr(b, "\\\\")) return false; }
            else if (c == '\b') { if (!bj_buf_cstr(b, "\\b")) return false; }
            else if (c == '\f') { if (!bj_buf_cstr(b, "\\f")) return false; }
            else if (c == '\n') { if (!bj_buf_cstr(b, "\\n")) return false; }
            else if (c == '\r') { if (!bj_buf_cstr(b, "\\r")) return false; }
            else if (c == '\t') { if (!bj_buf_cstr(b, "\\t")) return false; }
            else if (c < 0x20U || c == 0x7FU) {
                if (!bj_buf_fmt(b, "\\u%04x", (unsigned int)c)) return false;
            } else {
                if (!bj_buf_ch(b, (char)c)) return false;
            }
        }
    }
    return bj_buf_ch(b, '"');
}

static inline void bj_fprint_json_str(FILE *out, const char *s) {
    fputc('"', out);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if (c == '"') fputs("\\\"", out);
            else if (c == '\\') fputs("\\\\", out);
            else if (c == '\b') fputs("\\b", out);
            else if (c == '\f') fputs("\\f", out);
            else if (c == '\n') fputs("\\n", out);
            else if (c == '\r') fputs("\\r", out);
            else if (c == '\t') fputs("\\t", out);
            else if (c < 0x20U || c == 0x7FU) fprintf(out, "\\u%04x", (unsigned)c);
            else fputc((int)c, out);
        }
    }
    fputc('"', out);
}

static inline void bj_print_json_str(const char *s) {
    bj_fprint_json_str(stdout, s);
}

static inline size_t bjson_ws(const char *s, size_t len, size_t pos) {
    while (pos < len) {
        char c = s[pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
        else break;
    }
    return pos;
}

static inline size_t bjson_skip_str(const char *s, size_t len, size_t pos) {
    if (pos >= len || s[pos] != '"') return SIZE_MAX;
    pos++;
    while (pos < len) {
        unsigned char c = (unsigned char)s[pos++];
        if (c == '"') return pos;
        if (c < 0x20U) return SIZE_MAX;
        if (c == '\\') {
            if (pos >= len) return SIZE_MAX;
            char esc = s[pos++];
            if (esc == 'u') {
                if (len - pos < 4U) return SIZE_MAX;
                for (size_t i = 0U; i < 4U; i++) {
                    if (!isxdigit((unsigned char)s[pos++])) return SIZE_MAX;
                }
            }
        }
    }
    return SIZE_MAX;
}

static inline size_t bjson_skip_val(const char *s, size_t len, size_t pos, unsigned depth) {
    if (depth > 24U) return SIZE_MAX;
    pos = bjson_ws(s, len, pos);
    if (pos >= len) return SIZE_MAX;
    char c = s[pos];
    if (c == '"') return bjson_skip_str(s, len, pos);
    if (c == '{') {
        pos = bjson_ws(s, len, pos + 1U);
        if (pos < len && s[pos] == '}') return pos + 1U;
        for (;;) {
            pos = bjson_ws(s, len, pos);
            pos = bjson_skip_str(s, len, pos);
            if (pos == SIZE_MAX) return SIZE_MAX;
            pos = bjson_ws(s, len, pos);
            if (pos >= len || s[pos] != ':') return SIZE_MAX;
            pos = bjson_skip_val(s, len, pos + 1U, depth + 1U);
            if (pos == SIZE_MAX) return SIZE_MAX;
            pos = bjson_ws(s, len, pos);
            if (pos < len && s[pos] == ',') { pos++; continue; }
            if (pos < len && s[pos] == '}') return pos + 1U;
            return SIZE_MAX;
        }
    }
    if (c == '[') {
        pos = bjson_ws(s, len, pos + 1U);
        if (pos < len && s[pos] == ']') return pos + 1U;
        for (;;) {
            pos = bjson_skip_val(s, len, pos, depth + 1U);
            if (pos == SIZE_MAX) return SIZE_MAX;
            pos = bjson_ws(s, len, pos);
            if (pos < len && s[pos] == ',') { pos++; continue; }
            if (pos < len && s[pos] == ']') return pos + 1U;
            return SIZE_MAX;
        }
    }
    if (len - pos >= 4U && memcmp(s + pos, "true", 4U) == 0) return pos + 4U;
    if (len - pos >= 5U && memcmp(s + pos, "false", 5U) == 0) return pos + 5U;
    if (len - pos >= 4U && memcmp(s + pos, "null", 4U) == 0) return pos + 4U;
    if (c == '-' || (c >= '0' && c <= '9')) {
        if (s[pos] == '-') pos++;
        if (pos >= len || s[pos] < '0' || s[pos] > '9') return SIZE_MAX;
        while (pos < len && s[pos] >= '0' && s[pos] <= '9') pos++;
        if (pos < len && s[pos] == '.') {
            pos++;
            if (pos >= len || s[pos] < '0' || s[pos] > '9') return SIZE_MAX;
            while (pos < len && s[pos] >= '0' && s[pos] <= '9') pos++;
        }
        if (pos < len && (s[pos] == 'e' || s[pos] == 'E')) {
            pos++;
            if (pos < len && (s[pos] == '+' || s[pos] == '-')) pos++;
            if (pos >= len || s[pos] < '0' || s[pos] > '9') return SIZE_MAX;
            while (pos < len && s[pos] >= '0' && s[pos] <= '9') pos++;
        }
        return pos;
    }
    return SIZE_MAX;
}

static inline bool bjson_is_valid(const char *s) {
    if (!s || s[0] == '\0') return false;
    size_t slen = strlen(s);
    size_t end = bjson_skip_val(s, slen, 0U, 0U);
    if (end == SIZE_MAX) return false;
    return bjson_ws(s, slen, end) == slen;
}

static inline bool bj_hex4(const char *s, uint32_t *out) {
    uint32_t acc = 0U;
    for (size_t i = 0U; i < 4U; i++) {
        unsigned char c = (unsigned char)s[i];
        uint32_t d = 0U;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(10U + (c - 'a'));
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(10U + (c - 'A'));
        else return false;
        acc = (acc << 4U) | d;
    }
    *out = acc;
    return true;
}

static inline bool bj_append_utf8(BjBuf *b, uint32_t cp) {
    char t[4];
    size_t n = 0U;
    if (cp == 0U) return true;
    if (cp <= 0x7FU) { t[0] = (char)cp; n = 1U; }
    else if (cp <= 0x7FFU) {
        t[0] = (char)(0xC0U | (cp >> 6U));
        t[1] = (char)(0x80U | (cp & 0x3FU));
        n = 2U;
    } else if (cp <= 0xFFFFU) {
        t[0] = (char)(0xE0U | (cp >> 12U));
        t[1] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
        t[2] = (char)(0x80U | (cp & 0x3FU));
        n = 3U;
    } else if (cp <= 0x10FFFFU) {
        t[0] = (char)(0xF0U | (cp >> 18U));
        t[1] = (char)(0x80U | ((cp >> 12U) & 0x3FU));
        t[2] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
        t[3] = (char)(0x80U | (cp & 0x3FU));
        n = 4U;
    } else return false;
    return bj_buf_mem(b, t, n);
}

static inline char *bjson_unquote_alloc(const char *s, size_t slen) {
    if (!s || slen < 2U || s[0] != '"' || s[slen - 1U] != '"') return NULL;
    BjBuf b = {0};
    if (!bj_buf_reserve(&b, slen)) {
        bj_buf_free(&b);
        return NULL;
    }
    size_t pos = 1U;
    size_t end = slen - 1U;
    while (pos < end) {
        unsigned char c = (unsigned char)s[pos++];
        if (c != '\\') {
            if (!bj_buf_ch(&b, (char)c)) { bj_buf_free(&b); return NULL; }
            continue;
        }
        if (pos >= end) { bj_buf_free(&b); return NULL; }
        char esc = s[pos++];
        if (esc == 'u') {
            if (end - pos < 4U) { bj_buf_free(&b); return NULL; }
            uint32_t cp = 0U;
            if (!bj_hex4(s + pos, &cp)) { bj_buf_free(&b); return NULL; }
            pos += 4U;
            if (cp >= 0xD800U && cp <= 0xDBFFU && end - pos >= 6U &&
                s[pos] == '\\' && s[pos + 1U] == 'u') {
                uint32_t lo = 0U;
                if (bj_hex4(s + pos + 2U, &lo) && lo >= 0xDC00U && lo <= 0xDFFFU) {
                    cp = 0x10000U + (((cp - 0xD800U) << 10U) | (lo - 0xDC00U));
                    pos += 6U;
                }
            }
            if (!bj_append_utf8(&b, cp)) { bj_buf_free(&b); return NULL; }
            continue;
        }
        char rep = '\0';
        switch (esc) {
        case '"':  rep = '"'; break;
        case '\\': rep = '\\'; break;
        case '/':  rep = '/'; break;
        case 'b':  rep = '\b'; break;
        case 'f':  rep = '\f'; break;
        case 'n':  rep = '\n'; break;
        case 'r':  rep = '\r'; break;
        case 't':  rep = '\t'; break;
        default:   bj_buf_free(&b); return NULL;
        }
        if (!bj_buf_ch(&b, rep)) { bj_buf_free(&b); return NULL; }
    }
    char *res = b.data;
    b.data = NULL;
    b.len = 0U;
    b.cap = 0U;
    return res;
}

static inline int bjson_member_ex(const char *obj,
                                  size_t obj_len,
                                  const char *key,
                                  const char **out_val,
                                  size_t *out_val_len) {
    *out_val = NULL;
    *out_val_len = 0U;
    if (!obj || obj_len < 2U || !key) return -1;
    size_t key_len = strlen(key);
    size_t pos = bjson_ws(obj, obj_len, 0U);
    if (pos >= obj_len || obj[pos] != '{') return -1;
    pos = bjson_ws(obj, obj_len, pos + 1U);
    if (pos < obj_len && obj[pos] == '}') return 0;

    for (;;) {
        pos = bjson_ws(obj, obj_len, pos);
        size_t kstart = pos;
        size_t kend = bjson_skip_str(obj, obj_len, pos);
        if (kend == SIZE_MAX || kend - kstart < 2U) return -1;
        bool kmatch = false;
        const char *inner = obj + kstart + 1U;
        size_t inner_len = kend - kstart - 2U;
        if (memchr(inner, '\\', inner_len) == NULL) {
            kmatch = (inner_len == key_len && memcmp(inner, key, key_len) == 0);
        } else {
            char *kstr = bjson_unquote_alloc(obj + kstart, kend - kstart);
            if (!kstr) return -1;
            kmatch = (strcmp(kstr, key) == 0);
            crypto_wipe(kstr, strlen(kstr));
            free(kstr);
        }

        pos = bjson_ws(obj, obj_len, kend);
        if (pos >= obj_len || obj[pos] != ':') return -1;
        pos = bjson_ws(obj, obj_len, pos + 1U);
        size_t vstart = pos;
        size_t vend = bjson_skip_val(obj, obj_len, vstart, 1U);
        if (vend == SIZE_MAX) return -1;

        if (kmatch) {
            *out_val = obj + vstart;
            *out_val_len = vend - vstart;
            return 1;
        }
        pos = bjson_ws(obj, obj_len, vend);
        if (pos < obj_len && obj[pos] == ',') { pos++; continue; }
        if (pos < obj_len && obj[pos] == '}') return 0;
        return -1;
    }
}

static inline bool bjson_member(const char *obj,
                                size_t obj_len,
                                const char *key,
                                const char **out_val,
                                size_t *out_val_len) {
    return bjson_member_ex(obj, obj_len, key, out_val, out_val_len) == 1;
}

static inline char *bjson_merge_objects(const char *original, const char *patch) {
    const char *objects[2] = {original ? original : "{}", patch ? patch : "{}"};
    BjBuf out = {0};
    bool comma = false;
    if (!bj_buf_ch(&out, '{')) return NULL;
    for (size_t pass = 0; pass < 2U; pass++) {
        const char *obj = objects[pass];
        size_t len = strlen(obj);
        if (!bjson_is_valid(obj) || obj[0] != '{') goto failed;
        size_t pos = bjson_ws(obj, len, 1U);
        while (pos < len && obj[pos] != '}') {
            size_t start = pos;
            size_t end_key = bjson_skip_str(obj, len, pos);
            if (end_key == SIZE_MAX) goto failed;
            pos = bjson_ws(obj, len, end_key);
            if (pos >= len || obj[pos] != ':') goto failed;
            size_t end = bjson_skip_val(obj, len, bjson_ws(obj, len, pos + 1U), 1U);
            if (end == SIZE_MAX) goto failed;
            bool replaced = false;
            if (pass == 0U) {
                char *key = bjson_unquote_alloc(obj + start, end_key - start);
                if (!key) goto failed;
                const char *ignored;
                size_t ignored_len;
                int mst = bjson_member_ex(objects[1], strlen(objects[1]), key, &ignored, &ignored_len);
                crypto_wipe(key, strlen(key));
                free(key);
                if (mst < 0) goto failed;
                replaced = (mst > 0);
            }
            if (!replaced) {
                if ((comma && !bj_buf_ch(&out, ',')) || !bj_buf_mem(&out, obj + start, end - start))
                    goto failed;
                comma = true;
            }
            pos = bjson_ws(obj, len, end);
            if (pos < len && obj[pos] == ',') pos = bjson_ws(obj, len, pos + 1U);
        }
    }
    if (!bj_buf_ch(&out, '}')) goto failed;
    return out.data;
failed:
    bj_buf_free(&out);
    return NULL;
}

static inline bool bjson_get_str_buf(const char *obj, const char *key, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0U) return false;
    dst[0] = '\0';
    if (!obj) return false;
    const char *v = NULL;
    size_t vlen = 0U;
    if (!bjson_member(obj, strlen(obj), key, &v, &vlen) || vlen < 2U || v[0] != '"') return false;
    char *s = bjson_unquote_alloc(v, vlen);
    if (!s) return false;
    snprintf(dst, dst_cap, "%s", s);
    crypto_wipe(s, strlen(s));
    free(s);
    return true;
}

static inline char *bjson_get_str_alloc(const char *obj, const char *key) {
    if (!obj) return NULL;
    const char *v = NULL;
    size_t vlen = 0U;
    if (!bjson_member(obj, strlen(obj), key, &v, &vlen) || vlen < 2U || v[0] != '"') return NULL;
    return bjson_unquote_alloc(v, vlen);
}

static inline bool bjson_get_bool(const char *obj, const char *key, bool def) {
    if (!obj) return def;
    const char *v = NULL;
    size_t vlen = 0U;
    if (!bjson_member(obj, strlen(obj), key, &v, &vlen)) return def;
    if (vlen == 4U && memcmp(v, "true", 4U) == 0) return true;
    if (vlen == 5U && memcmp(v, "false", 5U) == 0) return false;
    return def;
}

static inline int64_t bjson_get_i64(const char *obj, const char *key, int64_t def) {
    if (!obj) return def;
    const char *v = NULL;
    size_t vlen = 0U;
    if (!bjson_member(obj, strlen(obj), key, &v, &vlen) || vlen == 0U || vlen >= 32U) return def;
    if (v[0] != '-' && (v[0] < '0' || v[0] > '9')) return def;
    char tmp[32];
    memcpy(tmp, v, vlen);
    tmp[vlen] = '\0';
    char *endp = NULL;
    long long parsed = strtoll(tmp, &endp, 10);
    return (endp && *endp == '\0') ? (int64_t)parsed : def;
}

static inline bool bjson_arr_get(const char *arr,
                                 size_t arr_len,
                                 size_t idx,
                                 const char **out_el,
                                 size_t *out_el_len) {
    *out_el = NULL;
    *out_el_len = 0U;
    if (!arr || arr_len < 2U) return false;
    size_t pos = bjson_ws(arr, arr_len, 0U);
    if (pos >= arr_len || arr[pos] != '[') return false;
    pos = bjson_ws(arr, arr_len, pos + 1U);
    if (pos < arr_len && arr[pos] == ']') return false;
    size_t cur = 0U;
    for (;;) {
        pos = bjson_ws(arr, arr_len, pos);
        size_t estart = pos;
        size_t eend = bjson_skip_val(arr, arr_len, estart, 1U);
        if (eend == SIZE_MAX) return false;
        if (cur == idx) {
            *out_el = arr + estart;
            *out_el_len = eend - estart;
            return true;
        }
        cur++;
        pos = bjson_ws(arr, arr_len, eend);
        if (pos < arr_len && arr[pos] == ',') { pos++; continue; }
        return false;
    }
}

#endif /* LOCKFAST_JSON_MINI_H */
