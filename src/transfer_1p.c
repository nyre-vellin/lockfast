#define _POSIX_C_SOURCE 200809L

#include "transfer.h"
#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "totp.h"
#include "vault.h"
#include "zip_mini.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sodium.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ONEP_MAX_FILE_LEN    (32U * 1024U * 1024U)
#define ONEP_JSON_MAX_DEPTH  32U
#define ONEP_JSON_MAX_NODES  250000U
#define ONEP_DEDUP_SLOTS     32U

static void onep_set_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
    if (!err_buf || err_cap == 0U) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

static bool onep_exec_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        sqlite3_free(err);
        return false;
    }
    return true;
}

static int onep_ascii_casecmp(const char *a, const char *b) {
    if (!a) {
        a = "";
    }
    if (!b) {
        b = "";
    }
    while (*a != '\0' && *b != '\0') {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) {
            return (ca > cb) - (ca < cb);
        }
        a++;
        b++;
    }
    return ((unsigned char)*a > (unsigned char)*b) - ((unsigned char)*a < (unsigned char)*b);
}

static void onep_sanitize_single_line(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0U) {
        return;
    }
    dst[0] = '\0';
    if (!src) {
        return;
    }
    size_t w = 0U;
    bool prev_space = false;
    for (size_t i = 0U; src[i] != '\0' && w + 1U < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r' || c == '\n' || c == '\t') {
            if (w > 0U && !prev_space) {
                dst[w++] = ' ';
                prev_space = true;
            }
            continue;
        }
        if (c < 0x20U || c == 0x7FU) {
            continue;
        }
        dst[w++] = (char)c;
        prev_space = (c == ' ');
    }
    while (w > 0U && dst[w - 1U] == ' ') {
        w--;
    }
    dst[w] = '\0';
}

/* Preserves \n while stripping NUL/CR/other unsafe ASCII controls */
static char *onep_dup_multiline_clean(const char *src) {
    if (!src) {
        return NULL;
    }
    size_t len = strlen(src);
    char *out = calloc(len + 1U, 1U);
    if (!out) {
        return NULL;
    }
    size_t w = 0U;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r') {
            if (i + 1U < len && src[i + 1U] == '\n') {
                continue;
            }
            out[w++] = '\n';
            continue;
        }
        if (c == '\n' || c == '\t' || (c >= 0x20U && c != 0x7FU)) {
            out[w++] = (char)c;
        }
    }
    out[w] = '\0';
    return out;
}

static void onep_copy_trunc(const char *src, char *dst, size_t dst_cap) {
    onep_sanitize_single_line(src, dst, dst_cap);
}

/* ---------------- Growable String Buffer ---------------- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} OnePBuf;

static void buf_free_wiped(OnePBuf *b) {
    if (!b) {
        return;
    }
    if (b->data) {
        crypto_wipe(b->data, b->cap);
        free(b->data);
    }
    b->data = NULL;
    b->len = 0U;
    b->cap = 0U;
}

static bool buf_reserve(OnePBuf *b, size_t extra) {
    if (!b || extra > ONEP_MAX_FILE_LEN || b->len > ONEP_MAX_FILE_LEN - extra) {
        return false;
    }
    size_t needed = b->len + extra + 1U;
    if (needed <= b->cap) {
        return true;
    }
    size_t new_cap = (b->cap == 0U) ? 256U : b->cap;
    while (new_cap < needed) {
        if (new_cap > ONEP_MAX_FILE_LEN / 2U) {
            new_cap = ONEP_MAX_FILE_LEN + 1U;
            break;
        }
        new_cap *= 2U;
    }
    if (new_cap < needed) {
        return false;
    }
    char *next = calloc(new_cap, 1U);
    if (!next) {
        return false;
    }
    if (b->data && b->len > 0U) {
        memcpy(next, b->data, b->len);
    }
    if (b->data) {
        crypto_wipe(b->data, b->cap);
        free(b->data);
    }
    b->data = next;
    b->cap = new_cap;
    return true;
}

static bool buf_append_mem(OnePBuf *b, const char *s, size_t slen) {
    if (!buf_reserve(b, slen)) {
        return false;
    }
    if (slen > 0U) {
        memcpy(b->data + b->len, s, slen);
        b->len += slen;
    }
    b->data[b->len] = '\0';
    return true;
}

static bool buf_append_cstr(OnePBuf *b, const char *s) {
    return buf_append_mem(b, s ? s : "", s ? strlen(s) : 0U);
}

static bool buf_append_ch(OnePBuf *b, char ch) {
    return buf_append_mem(b, &ch, 1U);
}

static bool buf_append_fmt(OnePBuf *b, const char *fmt, ...) {
    char tmp[128];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        crypto_wipe(tmp, sizeof(tmp));
        return false;
    }
    bool ok = buf_append_mem(b, tmp, (size_t)n);
    crypto_wipe(tmp, sizeof(tmp));
    return ok;
}

static bool buf_append_json_str(OnePBuf *b, const char *s) {
    if (!buf_append_ch(b, '"')) {
        return false;
    }
    if (s) {
        for (size_t i = 0U; s[i] != '\0'; i++) {
            unsigned char c = (unsigned char)s[i];
            if (c == '"') {
                if (!buf_append_cstr(b, "\\\"")) { return false; }
            } else if (c == '\\') {
                if (!buf_append_cstr(b, "\\\\")) { return false; }
            } else if (c == '\b') {
                if (!buf_append_cstr(b, "\\b")) { return false; }
            } else if (c == '\f') {
                if (!buf_append_cstr(b, "\\f")) { return false; }
            } else if (c == '\n') {
                if (!buf_append_cstr(b, "\\n")) { return false; }
            } else if (c == '\r') {
                if (!buf_append_cstr(b, "\\r")) { return false; }
            } else if (c == '\t') {
                if (!buf_append_cstr(b, "\\t")) { return false; }
            } else if (c < 0x20U || c == 0x7FU) {
                if (!buf_append_fmt(b, "\\u%04x", (unsigned int)c)) { return false; }
            } else {
                if (!buf_append_ch(b, (char)c)) { return false; }
            }
        }
    }
    return buf_append_ch(b, '"');
}

/* ---------------- Secure File I/O ---------------- */

static bool read_file_locked(const char *path,
                             uint8_t **out_buf,
                             size_t *out_len,
                             char *err_buf,
                             size_t err_cap) {
    *out_buf = NULL;
    *out_len = 0U;
    if (!path || path[0] == '\0') {
        onep_set_err(err_buf, err_cap, "Invalid input file path.");
        return false;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        onep_set_err(err_buf, err_cap, "Failed to open '%s': %s", path, strerror(errno));
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        onep_set_err(err_buf, err_cap, "Input path must be a regular file.");
        return false;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)ONEP_MAX_FILE_LEN) {
        close(fd);
        onep_set_err(err_buf, err_cap, "Input file exceeds 32 MiB limit.");
        return false;
    }
    size_t flen = (size_t)st.st_size;
    uint8_t *buf = sodium_malloc(flen + 1U);
    if (!buf) {
        close(fd);
        onep_set_err(err_buf, err_cap, "Out of locked memory reading file.");
        return false;
    }
    size_t got = 0U;
    while (got < flen) {
        ssize_t n = read(fd, buf + got, flen - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            crypto_wipe(buf, flen);
            lockfast_secret_free(buf);
            close(fd);
            onep_set_err(err_buf, err_cap, "Failed reading file: %s", strerror(errno));
            return false;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }
    close(fd);
    if (got != flen) {
        crypto_wipe(buf, flen);
        lockfast_secret_free(buf);
        onep_set_err(err_buf, err_cap, "Unexpected EOF reading file.");
        return false;
    }
    buf[flen] = '\0';
    *out_buf = buf;
    *out_len = flen;
    return true;
}

/* ---------------- Bounded RFC 8259 JSON DOM ---------------- */

typedef enum {
    JV_NULL = 0,
    JV_BOOL,
    JV_NUM,
    JV_STR,
    JV_ARR,
    JV_OBJ
} JvKind;

typedef struct JVal JVal;

typedef struct {
    char *key;
    JVal *val;
} JMember;

struct JVal {
    JvKind kind;
    union {
        bool    bval;
        int64_t ival;
        char   *sval;
        struct {
            JVal **items;
            size_t count;
            size_t cap;
        } arr;
        struct {
            JMember *items;
            size_t   count;
            size_t   cap;
        } obj;
    } u;
};

typedef struct {
    const char *src;
    size_t      len;
    size_t      pos;
    size_t      nodes;
    bool        has_err;
    char       *err_buf;
    size_t      err_cap;
} JParseCtx;

static void jv_free(JVal *v) {
    if (!v) {
        return;
    }
    switch (v->kind) {
    case JV_STR:
        if (v->u.sval) {
            crypto_wipe(v->u.sval, strlen(v->u.sval));
            free(v->u.sval);
        }
        break;
    case JV_ARR:
        for (size_t i = 0U; i < v->u.arr.count; i++) {
            jv_free(v->u.arr.items[i]);
        }
        free(v->u.arr.items);
        break;
    case JV_OBJ:
        for (size_t i = 0U; i < v->u.obj.count; i++) {
            if (v->u.obj.items[i].key) {
                crypto_wipe(v->u.obj.items[i].key, strlen(v->u.obj.items[i].key));
                free(v->u.obj.items[i].key);
            }
            jv_free(v->u.obj.items[i].val);
        }
        free(v->u.obj.items);
        break;
    case JV_NULL:
    case JV_BOOL:
    case JV_NUM:
    default:
        break;
    }
    crypto_wipe(v, sizeof(*v));
    free(v);
}

static JVal *jv_alloc(JParseCtx *c, JvKind kind) {
    if (c->nodes >= ONEP_JSON_MAX_NODES) {
        onep_set_err(c->err_buf, c->err_cap, "JSON structure exceeds node limit.");
        c->has_err = true;
        return NULL;
    }
    JVal *v = calloc(1U, sizeof(*v));
    if (!v) {
        onep_set_err(c->err_buf, c->err_cap, "Out of memory parsing JSON.");
        c->has_err = true;
        return NULL;
    }
    v->kind = kind;
    c->nodes++;
    return v;
}

static void jp_ws(JParseCtx *c) {
    while (c->pos < c->len) {
        char ch = c->src[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
            c->pos++;
        } else {
            break;
        }
    }
}

static bool jp_hex4(JParseCtx *c, uint32_t *out_val) {
    if (c->len - c->pos < 4U) {
        return false;
    }
    uint32_t acc = 0U;
    for (size_t i = 0U; i < 4U; i++) {
        unsigned char ch = (unsigned char)c->src[c->pos++];
        uint32_t d = 0U;
        if (ch >= '0' && ch <= '9') {
            d = (uint32_t)(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            d = (uint32_t)(10U + (ch - 'a'));
        } else if (ch >= 'A' && ch <= 'F') {
            d = (uint32_t)(10U + (ch - 'A'));
        } else {
            return false;
        }
        acc = (acc << 4U) | d;
    }
    *out_val = acc;
    return true;
}

static bool jp_append_utf8(OnePBuf *b, uint32_t cp) {
    char tmp[4];
    size_t n = 0U;
    if (cp == 0U) {
        return true; /* drop NUL safely inside C strings */
    }
    if (cp <= 0x7FU) {
        tmp[0] = (char)cp;
        n = 1U;
    } else if (cp <= 0x7FFU) {
        tmp[0] = (char)(0xC0U | (cp >> 6U));
        tmp[1] = (char)(0x80U | (cp & 0x3FU));
        n = 2U;
    } else if (cp <= 0xFFFFU) {
        tmp[0] = (char)(0xE0U | (cp >> 12U));
        tmp[1] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
        tmp[2] = (char)(0x80U | (cp & 0x3FU));
        n = 3U;
    } else if (cp <= 0x10FFFFU) {
        tmp[0] = (char)(0xF0U | (cp >> 18U));
        tmp[1] = (char)(0x80U | ((cp >> 12U) & 0x3FU));
        tmp[2] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
        tmp[3] = (char)(0x80U | (cp & 0x3FU));
        n = 4U;
    } else {
        return false;
    }
    return buf_append_mem(b, tmp, n);
}

static char *jp_parse_str(JParseCtx *c) {
    jp_ws(c);
    if (c->pos >= c->len || c->src[c->pos] != '"') {
        onep_set_err(c->err_buf, c->err_cap, "Expected JSON string.");
        c->has_err = true;
        return NULL;
    }
    c->pos++;
    OnePBuf b = {0};
    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->src[c->pos++];
        if (ch == '"') {
            if (!buf_reserve(&b, 0U)) {
                buf_free_wiped(&b);
                c->has_err = true;
                return NULL;
            }
            char *res = b.data;
            b.data = NULL;
            b.len = 0U;
            b.cap = 0U;
            return res;
        }
        if (ch < 0x20U) {
            onep_set_err(c->err_buf, c->err_cap, "Unescaped control char in JSON string.");
            c->has_err = true;
            buf_free_wiped(&b);
            return NULL;
        }
        if (ch != '\\') {
            if (!buf_append_ch(&b, (char)ch)) {
                c->has_err = true;
                buf_free_wiped(&b);
                return NULL;
            }
            continue;
        }
        if (c->pos >= c->len) {
            onep_set_err(c->err_buf, c->err_cap, "Unterminated JSON string escape.");
            c->has_err = true;
            buf_free_wiped(&b);
            return NULL;
        }
        char esc = c->src[c->pos++];
        char out_c = '\0';
        switch (esc) {
        case '"':  out_c = '"'; break;
        case '\\': out_c = '\\'; break;
        case '/':  out_c = '/'; break;
        case 'b':  out_c = '\b'; break;
        case 'f':  out_c = '\f'; break;
        case 'n':  out_c = '\n'; break;
        case 'r':  out_c = '\r'; break;
        case 't':  out_c = '\t'; break;
        case 'u': {
            uint32_t cp = 0U;
            if (!jp_hex4(c, &cp)) {
                onep_set_err(c->err_buf, c->err_cap, "Invalid \\uXXXX escape in JSON.");
                c->has_err = true;
                buf_free_wiped(&b);
                return NULL;
            }
            if (cp >= 0xD800U && cp <= 0xDBFFU &&
                c->len - c->pos >= 6U &&
                c->src[c->pos] == '\\' && c->src[c->pos + 1U] == 'u') {
                size_t save = c->pos;
                c->pos += 2U;
                uint32_t lo = 0U;
                if (jp_hex4(c, &lo) && lo >= 0xDC00U && lo <= 0xDFFFU) {
                    cp = 0x10000U + (((cp - 0xD800U) << 10U) | (lo - 0xDC00U));
                } else {
                    c->pos = save;
                    cp = 0xFFFDU;
                }
            }
            if (!jp_append_utf8(&b, cp)) {
                c->has_err = true;
                buf_free_wiped(&b);
                return NULL;
            }
            continue;
        }
        default:
            onep_set_err(c->err_buf, c->err_cap, "Invalid JSON escape character.");
            c->has_err = true;
            buf_free_wiped(&b);
            return NULL;
        }
        if (!buf_append_ch(&b, out_c)) {
            c->has_err = true;
            buf_free_wiped(&b);
            return NULL;
        }
    }
    onep_set_err(c->err_buf, c->err_cap, "Unterminated JSON string.");
    c->has_err = true;
    buf_free_wiped(&b);
    return NULL;
}

static JVal *jp_parse_val(JParseCtx *c, unsigned depth) {
    if (c->has_err) {
        return NULL;
    }
    if (depth > ONEP_JSON_MAX_DEPTH) {
        onep_set_err(c->err_buf, c->err_cap, "JSON nesting exceeds maximum depth.");
        c->has_err = true;
        return NULL;
    }
    jp_ws(c);
    if (c->pos >= c->len) {
        onep_set_err(c->err_buf, c->err_cap, "Unexpected end of JSON input.");
        c->has_err = true;
        return NULL;
    }
    char ch = c->src[c->pos];
    if (ch == '"') {
        char *s = jp_parse_str(c);
        if (!s) {
            return NULL;
        }
        JVal *v = jv_alloc(c, JV_STR);
        if (!v) {
            crypto_wipe(s, strlen(s));
            free(s);
            return NULL;
        }
        v->u.sval = s;
        return v;
    }
    if (ch == '{') {
        c->pos++;
        JVal *v = jv_alloc(c, JV_OBJ);
        if (!v) {
            return NULL;
        }
        jp_ws(c);
        if (c->pos < c->len && c->src[c->pos] == '}') {
            c->pos++;
            return v;
        }
        for (;;) {
            char *k = jp_parse_str(c);
            if (!k) {
                jv_free(v);
                return NULL;
            }
            jp_ws(c);
            if (c->pos >= c->len || c->src[c->pos] != ':') {
                onep_set_err(c->err_buf, c->err_cap, "Expected ':' in JSON object.");
                c->has_err = true;
                crypto_wipe(k, strlen(k));
                free(k);
                jv_free(v);
                return NULL;
            }
            c->pos++;
            JVal *child = jp_parse_val(c, depth + 1U);
            if (!child) {
                crypto_wipe(k, strlen(k));
                free(k);
                jv_free(v);
                return NULL;
            }
            if (v->u.obj.count == v->u.obj.cap) {
                size_t new_cap = (v->u.obj.cap == 0U) ? 8U : (v->u.obj.cap * 2U);
                JMember *next = realloc(v->u.obj.items, new_cap * sizeof(JMember));
                if (!next) {
                    crypto_wipe(k, strlen(k));
                    free(k);
                    jv_free(child);
                    jv_free(v);
                    c->has_err = true;
                    return NULL;
                }
                v->u.obj.items = next;
                v->u.obj.cap = new_cap;
            }
            v->u.obj.items[v->u.obj.count].key = k;
            v->u.obj.items[v->u.obj.count].val = child;
            v->u.obj.count++;
            jp_ws(c);
            if (c->pos < c->len && c->src[c->pos] == ',') {
                c->pos++;
                continue;
            }
            if (c->pos < c->len && c->src[c->pos] == '}') {
                c->pos++;
                return v;
            }
            onep_set_err(c->err_buf, c->err_cap, "Expected ',' or '}' in JSON object.");
            c->has_err = true;
            jv_free(v);
            return NULL;
        }
    }
    if (ch == '[') {
        c->pos++;
        JVal *v = jv_alloc(c, JV_ARR);
        if (!v) {
            return NULL;
        }
        jp_ws(c);
        if (c->pos < c->len && c->src[c->pos] == ']') {
            c->pos++;
            return v;
        }
        for (;;) {
            JVal *child = jp_parse_val(c, depth + 1U);
            if (!child) {
                jv_free(v);
                return NULL;
            }
            if (v->u.arr.count == v->u.arr.cap) {
                size_t new_cap = (v->u.arr.cap == 0U) ? 8U : (v->u.arr.cap * 2U);
                JVal **next = realloc(v->u.arr.items, new_cap * sizeof(JVal *));
                if (!next) {
                    jv_free(child);
                    jv_free(v);
                    c->has_err = true;
                    return NULL;
                }
                v->u.arr.items = next;
                v->u.arr.cap = new_cap;
            }
            v->u.arr.items[v->u.arr.count++] = child;
            jp_ws(c);
            if (c->pos < c->len && c->src[c->pos] == ',') {
                c->pos++;
                continue;
            }
            if (c->pos < c->len && c->src[c->pos] == ']') {
                c->pos++;
                return v;
            }
            onep_set_err(c->err_buf, c->err_cap, "Expected ',' or ']' in JSON array.");
            c->has_err = true;
            jv_free(v);
            return NULL;
        }
    }
    if (c->len - c->pos >= 4U && memcmp(c->src + c->pos, "true", 4U) == 0) {
        c->pos += 4U;
        JVal *v = jv_alloc(c, JV_BOOL);
        if (v) { v->u.bval = true; }
        return v;
    }
    if (c->len - c->pos >= 5U && memcmp(c->src + c->pos, "false", 5U) == 0) {
        c->pos += 5U;
        JVal *v = jv_alloc(c, JV_BOOL);
        if (v) { v->u.bval = false; }
        return v;
    }
    if (c->len - c->pos >= 4U && memcmp(c->src + c->pos, "null", 4U) == 0) {
        c->pos += 4U;
        return jv_alloc(c, JV_NULL);
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
        size_t start = c->pos;
        if (c->src[c->pos] == '-') { c->pos++; }
        if (c->pos >= c->len || c->src[c->pos] < '0' || c->src[c->pos] > '9') {
            onep_set_err(c->err_buf, c->err_cap, "Invalid JSON number.");
            c->has_err = true;
            return NULL;
        }
        while (c->pos < c->len && c->src[c->pos] >= '0' && c->src[c->pos] <= '9') {
            c->pos++;
        }
        size_t int_end = c->pos;
        if (c->pos < c->len && c->src[c->pos] == '.') {
            c->pos++;
            while (c->pos < c->len && c->src[c->pos] >= '0' && c->src[c->pos] <= '9') {
                c->pos++;
            }
        }
        if (c->pos < c->len && (c->src[c->pos] == 'e' || c->src[c->pos] == 'E')) {
            c->pos++;
            if (c->pos < c->len && (c->src[c->pos] == '+' || c->src[c->pos] == '-')) {
                c->pos++;
            }
            while (c->pos < c->len && c->src[c->pos] >= '0' && c->src[c->pos] <= '9') {
                c->pos++;
            }
        }
        char nbuf[64];
        size_t nlen = int_end - start;
        int64_t iv = 0;
        if (nlen > 0U && nlen < sizeof(nbuf)) {
            memcpy(nbuf, c->src + start, nlen);
            nbuf[nlen] = '\0';
            char *endp = NULL;
            long long parsed = strtoll(nbuf, &endp, 10);
            if (endp && *endp == '\0') {
                iv = (int64_t)parsed;
            }
        }
        JVal *v = jv_alloc(c, JV_NUM);
        if (v) { v->u.ival = iv; }
        return v;
    }

    onep_set_err(c->err_buf, c->err_cap, "Unexpected character in JSON.");
    c->has_err = true;
    return NULL;
}

static JVal *jv_parse_root(const char *src, size_t len, char *err_buf, size_t err_cap) {
    JParseCtx ctx = {0};
    ctx.src = src;
    ctx.len = len;
    ctx.err_buf = err_buf;
    ctx.err_cap = err_cap;
    JVal *root = jp_parse_val(&ctx, 0U);
    if (!root || ctx.has_err) {
        jv_free(root);
        return NULL;
    }
    jp_ws(&ctx);
    if (ctx.pos != ctx.len) {
        onep_set_err(err_buf, err_cap, "Trailing content after JSON document.");
        jv_free(root);
        return NULL;
    }
    return root;
}

static const JVal *jv_get(const JVal *obj, const char *key) {
    if (!obj || obj->kind != JV_OBJ || !key) {
        return NULL;
    }
    for (size_t i = 0U; i < obj->u.obj.count; i++) {
        if (strcmp(obj->u.obj.items[i].key, key) == 0) {
            return obj->u.obj.items[i].val;
        }
    }
    return NULL;
}

static const char *jv_str(const JVal *v) {
    return (v && v->kind == JV_STR && v->u.sval) ? v->u.sval : "";
}

static bool jv_bool(const JVal *v, bool def) {
    if (!v) {
        return def;
    }
    if (v->kind == JV_BOOL) {
        return v->u.bval;
    }
    if (v->kind == JV_NUM) {
        return v->u.ival != 0;
    }
    return def;
}

static int64_t jv_i64(const JVal *v, int64_t def) {
    return (v && v->kind == JV_NUM) ? v->u.ival : def;
}

/* ---------------- Deduplication & DB Transaction Import ---------------- */

typedef struct {
    char title[MAX_TITLE_LEN];
    char username[MAX_USER_LEN];
    char url[MAX_URL_LEN];
    char password[MAX_PASS_LEN];
    char totp[MAX_TOTP_LEN];
} OnePDedupKey;

static bool dedup_eq_entry(const OnePDedupKey *k, const VaultEntry *e) {
    return strcmp(k->title, e->title) == 0 &&
           strcmp(k->username, e->username) == 0 &&
           strcmp(k->url, e->url) == 0 &&
           strcmp(k->password, e->password) == 0 &&
           strcmp(k->totp, e->totp) == 0;
}

static bool dedup_has(const OnePDedupKey *seen, size_t count, const VaultEntry *e) {
    for (size_t i = 0U; i < count; i++) {
        if (dedup_eq_entry(&seen[i], e)) {
            return true;
        }
    }
    return false;
}

static bool dedup_push(OnePDedupKey **seen,
                       size_t *count,
                       size_t *cap,
                       const VaultEntry *e) {
    if (*count == *cap) {
        size_t new_cap = (*cap == 0U) ? ONEP_DEDUP_SLOTS : (*cap * 2U);
        if (new_cap > SIZE_MAX / sizeof(OnePDedupKey)) {
            return false;
        }
        OnePDedupKey *next = calloc(new_cap, sizeof(OnePDedupKey));
        if (!next) {
            return false;
        }
        if (*seen && *count > 0U) {
            memcpy(next, *seen, *count * sizeof(OnePDedupKey));
            crypto_wipe(*seen, *cap * sizeof(OnePDedupKey));
            free(*seen);
        }
        *seen = next;
        *cap = new_cap;
    }
    OnePDedupKey *dst = &(*seen)[*count];
    snprintf(dst->title, sizeof(dst->title), "%s", e->title);
    snprintf(dst->username, sizeof(dst->username), "%s", e->username);
    snprintf(dst->url, sizeof(dst->url), "%s", e->url);
    snprintf(dst->password, sizeof(dst->password), "%s", e->password);
    snprintf(dst->totp, sizeof(dst->totp), "%s", e->totp);
    (*count)++;
    return true;
}

typedef struct {
    VaultEntry entry;
    char      *ext_meta_json;
    char      *ext_sec_json;
} ImportedRichEntry;

static void imported_list_free(ImportedRichEntry *arr, size_t count) {
    if (!arr) {
        return;
    }
    for (size_t i = 0U; i < count; i++) {
        if (arr[i].ext_meta_json) {
            crypto_wipe(arr[i].ext_meta_json, strlen(arr[i].ext_meta_json));
            free(arr[i].ext_meta_json);
        }
        if (arr[i].ext_sec_json) {
            crypto_wipe(arr[i].ext_sec_json, strlen(arr[i].ext_sec_json));
            free(arr[i].ext_sec_json);
        }
    }
    crypto_wipe(arr, count * sizeof(ImportedRichEntry));
    free(arr);
}

static bool push_imported_entry(ImportedRichEntry **entries,
                                size_t *entry_count,
                                size_t *entry_cap,
                                ImportedRichEntry *conv) {
    if (!entries || !entry_count || !entry_cap || !conv) {
        return false;
    }
    if (*entry_count == *entry_cap) {
        size_t new_cap = (*entry_cap == 0U) ? 32U : (*entry_cap * 2U);
        if (new_cap < *entry_cap || new_cap > SIZE_MAX / sizeof(ImportedRichEntry)) {
            return false;
        }
        ImportedRichEntry *next = calloc(new_cap, sizeof(ImportedRichEntry));
        if (!next) {
            return false;
        }
        if (*entries && *entry_count > 0U) {
            memcpy(next, *entries, *entry_count * sizeof(ImportedRichEntry));
            crypto_wipe(*entries, (*entry_cap) * sizeof(ImportedRichEntry));
            free(*entries);
        }
        *entries = next;
        *entry_cap = new_cap;
    }
    (*entries)[(*entry_count)++] = *conv;
    crypto_wipe(conv, sizeof(*conv));
    return true;
}

static bool commit_imported_entries(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const ImportedRichEntry *items,
                                    size_t item_count,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap) {
    out_stats->imported = 0U;
    out_stats->skipped = 0U;

    VaultSummary *existing = NULL;
    size_t existing_count = 0U;
    if (!db_list_entries(db, dek, NULL, &existing, &existing_count)) {
        onep_set_err(err_buf, err_cap, "Failed to list existing entries before import.");
        return false;
    }

    OnePDedupKey *seen = NULL;
    size_t seen_count = 0U;
    size_t seen_cap = 0U;
    VaultEntry *tmp = sodium_malloc(sizeof(*tmp));
    if (!tmp) {
        if (existing) {
            crypto_wipe(existing, existing_count * sizeof(VaultSummary));
            free(existing);
        }
        onep_set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    bool prep_ok = true;
    for (size_t i = 0U; i < existing_count; i++) {
        memset(tmp, 0, sizeof(*tmp));
        if (!db_get_entry(db, dek, existing[i].id, tmp) ||
            !dedup_push(&seen, &seen_count, &seen_cap, tmp)) {
            prep_ok = false;
            onep_set_err(err_buf, err_cap, "Failed preparing duplicate index.");
            break;
        }
        crypto_wipe(tmp, sizeof(*tmp));
    }
    lockfast_secret_free(tmp);
    if (existing) {
        crypto_wipe(existing, existing_count * sizeof(VaultSummary));
        free(existing);
    }
    if (!prep_ok) {
        if (seen) {
            crypto_wipe(seen, seen_cap * sizeof(OnePDedupKey));
            free(seen);
        }
        return false;
    }

    bool nested = (sqlite3_get_autocommit(db) == 0);
    if (!onep_exec_sql(db, nested ? "SAVEPOINT lockfast_1p_imp;" : "BEGIN IMMEDIATE;")) {
        if (seen) {
            crypto_wipe(seen, seen_cap * sizeof(OnePDedupKey));
            free(seen);
        }
        onep_set_err(err_buf, err_cap, "Failed starting SQLite transaction.");
        return false;
    }

    bool ok = true;
    size_t imported = 0U;
    size_t skipped = 0U;
    for (size_t i = 0U; i < item_count; i++) {
        if (dedup_has(seen, seen_count, &items[i].entry)) {
            skipped++;
            continue;
        }
        int64_t new_id = 0;
        if (!db_add_entry(db, dek, &items[i].entry, &new_id)) {
            onep_set_err(err_buf, err_cap, "Failed inserting imported entry.");
            ok = false;
            break;
        }
        if ((items[i].ext_meta_json && strcmp(items[i].ext_meta_json, "{}") != 0) ||
            (items[i].ext_sec_json && strcmp(items[i].ext_sec_json, "{}") != 0)) {
            if (!db_ext_set_entry(db,
                                  dek,
                                  new_id,
                                  items[i].ext_meta_json,
                                  items[i].ext_sec_json)) {
                onep_set_err(err_buf, err_cap, "Failed storing extended item metadata.");
                ok = false;
                break;
            }
        }
        if (!dedup_push(&seen, &seen_count, &seen_cap, &items[i].entry)) {
            onep_set_err(err_buf, err_cap, "Out of memory updating duplicate index.");
            ok = false;
            break;
        }
        imported++;
    }

    if (seen) {
        crypto_wipe(seen, seen_cap * sizeof(OnePDedupKey));
        free(seen);
    }

    if (ok) {
        if (!onep_exec_sql(db, nested ? "RELEASE SAVEPOINT lockfast_1p_imp;" : "COMMIT;")) {
            (void)onep_exec_sql(db,
                                nested
                                    ? "ROLLBACK TO SAVEPOINT lockfast_1p_imp; RELEASE SAVEPOINT lockfast_1p_imp;"
                                    : "ROLLBACK;");
            onep_set_err(err_buf, err_cap, "Failed committing SQLite transaction.");
            return false;
        }
        out_stats->imported = imported;
        out_stats->skipped = skipped;
        return true;
    }

    (void)onep_exec_sql(db,
                        nested
                            ? "ROLLBACK TO SAVEPOINT lockfast_1p_imp; RELEASE SAVEPOINT lockfast_1p_imp;"
                            : "ROLLBACK;");
    return false;
}

/* ---------------- Category UUID <-> Lockfast itemType ---------------- */

static const char *cat_uuid_to_type(const char *uuid) {
    if (!uuid || uuid[0] == '\0') {
        return "login";
    }
    if (strcmp(uuid, "001") == 0 || strcmp(uuid, "005") == 0) { return "login"; }
    if (strcmp(uuid, "002") == 0) { return "card"; }
    if (strcmp(uuid, "003") == 0) { return "note"; }
    if (strcmp(uuid, "004") == 0) { return "identity"; }
    if (strcmp(uuid, "100") == 0 || strcmp(uuid, "101") == 0 || strcmp(uuid, "104") == 0) { return "license"; }
    if (strcmp(uuid, "102") == 0) { return "bank"; }
    if (strcmp(uuid, "109") == 0) { return "wifi"; }
    if (strcmp(uuid, "112") == 0 || strcmp(uuid, "110") == 0) { return "api"; }
    if (strcmp(uuid, "114") == 0) { return "ssh"; }
    if (strcmp(uuid, "115") == 0) { return "passkey"; }
    return "login";
}

static const char *type_to_cat_uuid(const char *itype) {
    if (!itype) { return "001"; }
    if (strcmp(itype, "card") == 0) { return "002"; }
    if (strcmp(itype, "note") == 0) { return "003"; }
    if (strcmp(itype, "identity") == 0) { return "004"; }
    if (strcmp(itype, "license") == 0) { return "100"; }
    if (strcmp(itype, "bank") == 0) { return "102"; }
    if (strcmp(itype, "wifi") == 0) { return "109"; }
    if (strcmp(itype, "api") == 0) { return "112"; }
    if (strcmp(itype, "ssh") == 0) { return "114"; }
    if (strcmp(itype, "passkey") == 0) { return "115"; }
    return "001";
}

static const char *normalize_item_type_name(const char *raw) {
    if (!raw || raw[0] == '\0') {
        return "login";
    }
    if (onep_ascii_casecmp(raw, "login") == 0 || onep_ascii_casecmp(raw, "password") == 0) { return "login"; }
    if (onep_ascii_casecmp(raw, "note") == 0 || onep_ascii_casecmp(raw, "secure note") == 0) { return "note"; }
    if (onep_ascii_casecmp(raw, "card") == 0 || onep_ascii_casecmp(raw, "credit card") == 0) { return "card"; }
    if (onep_ascii_casecmp(raw, "identity") == 0) { return "identity"; }
    if (onep_ascii_casecmp(raw, "ssh") == 0 || onep_ascii_casecmp(raw, "ssh key") == 0) { return "ssh"; }
    if (onep_ascii_casecmp(raw, "api") == 0 || onep_ascii_casecmp(raw, "api credential") == 0) { return "api"; }
    if (onep_ascii_casecmp(raw, "license") == 0 || onep_ascii_casecmp(raw, "software license") == 0) { return "license"; }
    if (onep_ascii_casecmp(raw, "wifi") == 0 || onep_ascii_casecmp(raw, "wireless router") == 0) { return "wifi"; }
    if (onep_ascii_casecmp(raw, "bank") == 0 || onep_ascii_casecmp(raw, "bank account") == 0) { return "bank"; }
    if (onep_ascii_casecmp(raw, "passkey") == 0) { return "passkey"; }
    return "login";
}

/* Extracts scalar value + kind from a .1pux section field */
static const char *extract_1p_field_value(const JVal *field_obj,
                                          char num_buf[64],
                                          const char **out_kind) {
    *out_kind = "text";
    const JVal *val = jv_get(field_obj, "value");
    if (!val) {
        return "";
    }
    if (val->kind == JV_STR) {
        return jv_str(val);
    }
    if (val->kind != JV_OBJ) {
        return "";
    }
    static const char *const k_str_keys[] = {
        "totp", "concealed", "string", "url", "phone", "creditCardNumber", "creditCardType", "menu", "sshKey"
    };
    for (size_t i = 0U; i < sizeof(k_str_keys) / sizeof(k_str_keys[0]); i++) {
        const JVal *sub = jv_get(val, k_str_keys[i]);
        if (sub && sub->kind == JV_STR && sub->u.sval && sub->u.sval[0] != '\0') {
            if (strcmp(k_str_keys[i], "totp") == 0) { *out_kind = "totp"; }
            else if (strcmp(k_str_keys[i], "concealed") == 0 ||
                     strcmp(k_str_keys[i], "creditCardNumber") == 0 ||
                     strcmp(k_str_keys[i], "sshKey") == 0) { *out_kind = "concealed"; }
            else if (strcmp(k_str_keys[i], "url") == 0) { *out_kind = "url"; }
            return sub->u.sval;
        }
    }
    const JVal *email_obj = jv_get(val, "email");
    if (email_obj && email_obj->kind == JV_OBJ) {
        const char *addr = jv_str(jv_get(email_obj, "email_address"));
        if (addr[0] != '\0') {
            *out_kind = "email";
            return addr;
        }
    }
    const JVal *my = jv_get(val, "monthYear");
    if (my && my->kind == JV_NUM && my->u.ival > 0) {
        int64_t mv = my->u.ival;
        (void)snprintf(num_buf, 64U, "%04lld-%02lld", (long long)(mv / 100), (long long)(mv % 100));
        *out_kind = "monthYear";
        return num_buf;
    }
    const JVal *dt = jv_get(val, "date");
    if (dt && dt->kind == JV_NUM && dt->u.ival > 0) {
        time_t t = (time_t)dt->u.ival;
        struct tm tmv;
        if (gmtime_r(&t, &tmv) != NULL) {
            (void)snprintf(num_buf,
                           64U,
                           "%04d-%02d-%02d",
                           tmv.tm_year + 1900,
                           tmv.tm_mon + 1,
                           tmv.tm_mday);
            *out_kind = "date";
            return num_buf;
        }
    }
    return "";
}

static bool convert_1pux_item(const JVal *item,
                              const char *vault_name,
                              ImportedRichEntry *out) {
    memset(out, 0, sizeof(*out));
    const JVal *ov = jv_get(item, "overview");
    const JVal *det = jv_get(item, "details");

    const char *raw_title = jv_str(jv_get(ov, "title"));
    if (raw_title[0] == '\0') {
        raw_title = "Untitled Item";
    }
    onep_copy_trunc(raw_title, out->entry.title, sizeof(out->entry.title));
    if (vault_name && vault_name[0] != '\0' &&
        onep_ascii_casecmp(vault_name, "Private") != 0 &&
        onep_ascii_casecmp(vault_name, "Personal") != 0) {
        onep_copy_trunc(vault_name, out->entry.folder, sizeof(out->entry.folder));
    }

    const char *cat = cat_uuid_to_type(jv_str(jv_get(item, "categoryUuid")));
    const char *state = jv_str(jv_get(item, "state"));
    bool fav = (jv_i64(jv_get(item, "favIndex"), 0) > 0);
    bool archived = (onep_ascii_casecmp(state, "archived") == 0);
    int64_t updated_s = jv_i64(jv_get(item, "updatedAt"), 0);
    int64_t trashed_ms = (onep_ascii_casecmp(state, "trashed") == 0)
                             ? ((updated_s > 0 && updated_s < INT64_C(4102444800)) ? (updated_s * 1000) : ((int64_t)time(NULL) * 1000))
                             : 0;

    /* URLs: primary -> entry.url, extras -> extMeta.extraUrls */
    OnePBuf extra_urls = {0};
    bool has_extra_urls = false;
    (void)buf_append_ch(&extra_urls, '[');
    const char *primary_url = jv_str(jv_get(ov, "url"));
    if (primary_url[0] != '\0') {
        onep_copy_trunc(primary_url, out->entry.url, sizeof(out->entry.url));
    }
    const JVal *urls_arr = jv_get(ov, "urls");
    if (urls_arr && urls_arr->kind == JV_ARR) {
        for (size_t i = 0U; i < urls_arr->u.arr.count; i++) {
            const JVal *uobj = urls_arr->u.arr.items[i];
            const char *ustr = (uobj->kind == JV_STR) ? jv_str(uobj) : jv_str(jv_get(uobj, "url"));
            if (ustr[0] == '\0') { continue; }
            if (out->entry.url[0] == '\0') {
                onep_copy_trunc(ustr, out->entry.url, sizeof(out->entry.url));
            } else if (strcmp(ustr, out->entry.url) != 0) {
                char clean_u[MAX_URL_LEN];
                onep_copy_trunc(ustr, clean_u, sizeof(clean_u));
                if (clean_u[0] != '\0') {
                    if (has_extra_urls && !buf_append_ch(&extra_urls, ',')) {
                        buf_free_wiped(&extra_urls);
                        return false;
                    }
                    if (!buf_append_json_str(&extra_urls, clean_u)) {
                        buf_free_wiped(&extra_urls);
                        return false;
                    }
                    has_extra_urls = true;
                }
            }
        }
    }
    (void)buf_append_ch(&extra_urls, ']');

    /* loginFields & password */
    const JVal *lf = jv_get(det, "loginFields");
    if (lf && lf->kind == JV_ARR) {
        for (size_t i = 0U; i < lf->u.arr.count; i++) {
            const JVal *f = lf->u.arr.items[i];
            const char *des = jv_str(jv_get(f, "designation"));
            const char *ftype = jv_str(jv_get(f, "fieldType"));
            const char *val = jv_str(jv_get(f, "value"));
            if (val[0] == '\0') { continue; }
            if ((strcmp(des, "username") == 0 || strcmp(ftype, "E") == 0) && out->entry.username[0] == '\0') {
                onep_copy_trunc(val, out->entry.username, sizeof(out->entry.username));
            } else if ((strcmp(des, "password") == 0 || strcmp(ftype, "P") == 0) && out->entry.password[0] == '\0') {
                onep_copy_trunc(val, out->entry.password, sizeof(out->entry.password));
            }
        }
    }
    const char *top_pw = jv_str(jv_get(det, "password"));
    if (out->entry.password[0] == '\0' && top_pw[0] != '\0') {
        onep_copy_trunc(top_pw, out->entry.password, sizeof(out->entry.password));
    }

    /* Multi-line notes */
    const char *raw_notes = jv_str(jv_get(det, "notesPlain"));
    char *long_notes = NULL;
    if (raw_notes[0] != '\0') {
        onep_copy_trunc(raw_notes, out->entry.notes, sizeof(out->entry.notes));
        if (strchr(raw_notes, '\n') != NULL || strlen(raw_notes) >= sizeof(out->entry.notes)) {
            long_notes = onep_dup_multiline_clean(raw_notes);
        }
    }

    /* Sections -> extSec.sections & primary TOTP */
    OnePBuf sec_buf = {0};
    bool ok = buf_append_cstr(&sec_buf, "{");
    bool need_sec_comma = false;
    if (long_notes) {
        ok = ok && buf_append_cstr(&sec_buf, "\"longNotes\":") && buf_append_json_str(&sec_buf, long_notes);
        need_sec_comma = true;
        crypto_wipe(long_notes, strlen(long_notes));
        free(long_notes);
        long_notes = NULL;
    }

    const JVal *sections = jv_get(det, "sections");
    if (ok && sections && sections->kind == JV_ARR && sections->u.arr.count > 0U) {
        if (need_sec_comma && !buf_append_ch(&sec_buf, ',')) { ok = false; }
        ok = ok && buf_append_cstr(&sec_buf, "\"sections\":[");
        bool first_sec = true;
        for (size_t i = 0U; ok && i < sections->u.arr.count; i++) {
            const JVal *sec = sections->u.arr.items[i];
            const JVal *fields = jv_get(sec, "fields");
            if (!fields || fields->kind != JV_ARR || fields->u.arr.count == 0U) {
                continue;
            }
            const char *stitle = jv_str(jv_get(sec, "title"));
            if (stitle[0] == '\0') { stitle = "Details"; }

            OnePBuf fbuf = {0};
            bool first_f = true;
            for (size_t j = 0U; ok && j < fields->u.arr.count; j++) {
                const JVal *fld = fields->u.arr.items[j];
                const char *flabel = jv_str(jv_get(fld, "title"));
                if (flabel[0] == '\0') { flabel = jv_str(jv_get(fld, "id")); }
                if (flabel[0] == '\0') { flabel = "Field"; }
                char num_buf[64];
                const char *fkind = "text";
                const char *fval = extract_1p_field_value(fld, num_buf, &fkind);
                if (fval[0] == '\0') {
                    continue;
                }
                if (strcmp(fkind, "totp") == 0 && out->entry.totp[0] == '\0') {
                    char norm[MAX_TOTP_LEN];
                    if (totp_validate_spec(fval) && totp_normalize_spec(fval, norm, sizeof(norm))) {
                        onep_copy_trunc(norm, out->entry.totp, sizeof(out->entry.totp));
                        crypto_wipe(norm, sizeof(norm));
                        continue;
                    }
                }
                if (!first_f && !buf_append_ch(&fbuf, ',')) { ok = false; break; }
                first_f = false;
                ok = buf_append_cstr(&fbuf, "{\"label\":") &&
                     buf_append_json_str(&fbuf, flabel) &&
                     buf_append_cstr(&fbuf, ",\"type\":") &&
                     buf_append_json_str(&fbuf, fkind) &&
                     buf_append_cstr(&fbuf, ",\"value\":") &&
                     buf_append_json_str(&fbuf, fval) &&
                     buf_append_ch(&fbuf, '}');
            }
            if (ok && !first_f) {
                if (!first_sec && !buf_append_ch(&sec_buf, ',')) { ok = false; }
                first_sec = false;
                ok = ok &&
                     buf_append_cstr(&sec_buf, "{\"title\":") &&
                     buf_append_json_str(&sec_buf, stitle) &&
                     buf_append_cstr(&sec_buf, ",\"fields\":[") &&
                     buf_append_mem(&sec_buf, fbuf.data, fbuf.len) &&
                     buf_append_cstr(&sec_buf, "]}");
            }
            buf_free_wiped(&fbuf);
        }
        ok = ok && buf_append_ch(&sec_buf, ']');
        need_sec_comma = true;
    }

    const JVal *hist = jv_get(det, "passwordHistory");
    if (ok && hist && hist->kind == JV_ARR && hist->u.arr.count > 0U) {
        if (need_sec_comma && !buf_append_ch(&sec_buf, ',')) { ok = false; }
        ok = ok && buf_append_cstr(&sec_buf, "\"pwHistory\":[");
        size_t hcnt = 0U;
        for (size_t i = 0U; ok && i < hist->u.arr.count && hcnt < 20U; i++) {
            const JVal *hobj = hist->u.arr.items[i];
            const char *hval = jv_str(jv_get(hobj, "value"));
            int64_t hts = jv_i64(jv_get(hobj, "time"), 0);
            if (hval[0] == '\0') { continue; }
            if (hcnt > 0U && !buf_append_ch(&sec_buf, ',')) { ok = false; break; }
            ok = buf_append_cstr(&sec_buf, "{\"value\":") &&
                 buf_append_json_str(&sec_buf, hval) &&
                 buf_append_fmt(&sec_buf, ",\"changedAt\":%lld}", (long long)(hts > 0 ? hts * 1000 : 0));
            hcnt++;
        }
        ok = ok && buf_append_ch(&sec_buf, ']');
    }
    ok = ok && buf_append_ch(&sec_buf, '}');

    /* extMeta */
    OnePBuf meta_buf = {0};
    ok = ok && buf_append_cstr(&meta_buf, "{\"itemType\":") && buf_append_json_str(&meta_buf, cat);
    if (fav) { ok = ok && buf_append_cstr(&meta_buf, ",\"favorite\":true"); }
    if (archived) { ok = ok && buf_append_cstr(&meta_buf, ",\"archived\":true"); }
    if (trashed_ms > 0) { ok = ok && buf_append_fmt(&meta_buf, ",\"trashedAt\":%lld", (long long)trashed_ms); }
    if (updated_s > 0) { ok = ok && buf_append_fmt(&meta_buf, ",\"updatedAt\":%lld", (long long)(updated_s * 1000)); }
    if (has_extra_urls) {
        ok = ok && buf_append_cstr(&meta_buf, ",\"extraUrls\":") &&
             buf_append_mem(&meta_buf, extra_urls.data, extra_urls.len);
    }
    const JVal *tags = jv_get(ov, "tags");
    if (ok && tags && tags->kind == JV_ARR && tags->u.arr.count > 0U) {
        ok = buf_append_cstr(&meta_buf, ",\"tags\":[");
        bool first_tag = true;
        for (size_t i = 0U; ok && i < tags->u.arr.count && i < 32U; i++) {
            const char *tstr = jv_str(tags->u.arr.items[i]);
            if (tstr[0] == '\0') { continue; }
            if (!first_tag && !buf_append_ch(&meta_buf, ',')) { ok = false; break; }
            first_tag = false;
            ok = buf_append_json_str(&meta_buf, tstr);
        }
        ok = ok && buf_append_ch(&meta_buf, ']');
    }
    ok = ok && buf_append_ch(&meta_buf, '}');

    buf_free_wiped(&extra_urls);
    if (!ok || !vault_entry_is_valid(&out->entry)) {
        buf_free_wiped(&meta_buf);
        buf_free_wiped(&sec_buf);
        return false;
    }

    out->ext_meta_json = meta_buf.data;
    out->ext_sec_json = sec_buf.data;
    return true;
}

bool transfer_import_1pux_buf(sqlite3 *db,
                              const uint8_t dek[VAULT_KEY_LEN],
                              const uint8_t *buf,
                              size_t len,
                              TransferStats *out_stats,
                              char *err_buf,
                              size_t err_cap) {
    if (!db || !dek || !out_stats || (len > 0U && !buf)) {
        onep_set_err(err_buf, err_cap, "Invalid 1Password .1pux import arguments.");
        return false;
    }
    uint8_t *json_buf = NULL;
    size_t json_len = 0U;
    if (!zip_extract_file_locked(buf, len, "export.data", &json_buf, &json_len, err_buf, err_cap)) {
        return false;
    }
    JVal *root = jv_parse_root((const char *)json_buf, json_len, err_buf, err_cap);
    crypto_wipe(json_buf, json_len);
    lockfast_secret_free(json_buf);
    if (!root) {
        return false;
    }

    ImportedRichEntry *entries = NULL;
    size_t entry_count = 0U;
    size_t entry_cap = 0U;
    bool ok = true;

    const JVal *accounts = jv_get(root, "accounts");
    if (accounts && accounts->kind == JV_ARR) {
        for (size_t a = 0U; ok && a < accounts->u.arr.count; a++) {
            const JVal *vaults = jv_get(accounts->u.arr.items[a], "vaults");
            if (!vaults || vaults->kind != JV_ARR) { continue; }
            for (size_t v = 0U; ok && v < vaults->u.arr.count; v++) {
                const JVal *vobj = vaults->u.arr.items[v];
                const char *vname = jv_str(jv_get(jv_get(vobj, "attrs"), "name"));
                const JVal *items = jv_get(vobj, "items");
                if (!items || items->kind != JV_ARR) { continue; }
                for (size_t i = 0U; ok && i < items->u.arr.count; i++) {
                    ImportedRichEntry conv;
                    memset(&conv, 0, sizeof(conv));
                    if (convert_1pux_item(items->u.arr.items[i], vname, &conv)) {
                        if (!push_imported_entry(&entries, &entry_count, &entry_cap, &conv)) {
                            if (conv.ext_meta_json) {
                                crypto_wipe(conv.ext_meta_json, strlen(conv.ext_meta_json));
                                free(conv.ext_meta_json);
                            }
                            if (conv.ext_sec_json) {
                                crypto_wipe(conv.ext_sec_json, strlen(conv.ext_sec_json));
                                free(conv.ext_sec_json);
                            }
                            crypto_wipe(&conv, sizeof(conv));
                            onep_set_err(err_buf, err_cap, "Out of memory collecting .1pux items.");
                            ok = false;
                            break;
                        }
                    } else {
                        crypto_wipe(&conv, sizeof(conv));
                    }
                }
            }
        }
    } else {
        onep_set_err(err_buf, err_cap, "Invalid .1pux export.data structure (missing accounts array).");
        ok = false;
    }

    jv_free(root);
    if (ok) {
        ok = commit_imported_entries(db, dek, entries, entry_count, out_stats, err_buf, err_cap);
    }
    imported_list_free(entries, entry_count);
    return ok;
}

bool transfer_import_1pux(sqlite3 *db,
                          const uint8_t dek[VAULT_KEY_LEN],
                          const char *in_path,
                          TransferStats *out_stats,
                          char *err_buf,
                          size_t err_cap) {
    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    if (!read_file_locked(in_path, &raw, &raw_len, err_buf, err_cap)) {
        return false;
    }
    bool ok = transfer_import_1pux_buf(db, dek, raw, raw_len, out_stats, err_buf, err_cap);
    crypto_wipe(raw, raw_len);
    lockfast_secret_free(raw);
    return ok;
}

/* ---------------- 1Password .1pux Export ---------------- */

static int64_t query_entry_created_sec(sqlite3 *db, int64_t entry_id) {
    int64_t res = 0;
    if (!db || entry_id <= 0) {
        return res;
    }
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT created_at FROM entries WHERE id = ?;", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)entry_id) == SQLITE_OK &&
            sqlite3_step(stmt) == SQLITE_ROW) {
            if (sqlite3_column_type(stmt, 0) == SQLITE_INTEGER) {
                res = (int64_t)sqlite3_column_int64(stmt, 0);
            }
        }
        sqlite3_finalize(stmt);
    }
    return (res > 0) ? res : (int64_t)time(NULL);
}

static void append_login_field_json(OnePBuf *b,
                                    const char *val,
                                    const char *des,
                                    const char *name,
                                    const char *ftype,
                                    bool *first) {
    if (!val || val[0] == '\0') {
        return;
    }
    if (!*first) {
        (void)buf_append_ch(b, ',');
    }
    *first = false;
    (void)buf_append_cstr(b, "{\"value\":");
    (void)buf_append_json_str(b, val);
    (void)buf_append_cstr(b, ",\"designation\":");
    (void)buf_append_json_str(b, des);
    (void)buf_append_cstr(b, ",\"name\":");
    (void)buf_append_json_str(b, name);
    (void)buf_append_cstr(b, ",\"fieldType\":");
    (void)buf_append_json_str(b, ftype);
    (void)buf_append_ch(b, '}');
}

static bool build_1pux_json_payload(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    OnePBuf *dst,
                                    size_t *out_count,
                                    char *err_buf,
                                    size_t err_cap) {
    memset(dst, 0, sizeof(*dst));
    if (out_count) {
        *out_count = 0U;
    }

    VaultSummary *list = NULL;
    size_t count = 0U;
    if (!db_list_entries(db, dek, NULL, &list, &count)) {
        onep_set_err(err_buf, err_cap, "Failed listing entries for .1pux export.");
        return false;
    }

    OnePBuf out = {0};
    bool ok = buf_append_cstr(
        &out,
        "{\"accounts\":[{\"attrs\":{\"accountName\":\"Lockfast Vault\",\"name\":\"Lockfast Vault\","
        "\"avatar\":\"\",\"email\":\"\",\"uuid\":\"lockfast-account\",\"domain\":\"\"},"
        "\"vaults\":[{\"attrs\":{\"uuid\":\"lockfast-primary\",\"name\":\"Personal\",\"type\":\"P\"},\"items\":[");

    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        ok = false;
        onep_set_err(err_buf, err_cap, "Out of locked memory.");
    }

    for (size_t i = 0U; ok && i < count; i++) {
        memset(entry, 0, sizeof(*entry));
        if (!db_get_entry(db, dek, list[i].id, entry)) {
            onep_set_err(err_buf, err_cap, "Failed decrypting entry for export.");
            ok = false;
            break;
        }
        char *meta_str = NULL;
        char *sec_str = NULL;
        bool has_ext = false;
        if (!db_ext_get_entry(db, dek, list[i].id, &meta_str, &sec_str, &has_ext)) {
            onep_set_err(err_buf, err_cap, "Failed reading entry extended fields.");
            ok = false;
            break;
        }

        JVal *mval = (has_ext && meta_str) ? jv_parse_root(meta_str, strlen(meta_str), NULL, 0U) : NULL;
        JVal *sval = (has_ext && sec_str) ? jv_parse_root(sec_str, strlen(sec_str), NULL, 0U) : NULL;

        const char *itype = jv_str(jv_get(mval, "itemType"));
        const char *cat_uuid = type_to_cat_uuid(itype);
        bool fav = jv_bool(jv_get(mval, "favorite"), false);
        bool archived = jv_bool(jv_get(mval, "archived"), false);
        int64_t trashed_ms = jv_i64(jv_get(mval, "trashedAt"), 0);
        int64_t updated_ms = jv_i64(jv_get(mval, "updatedAt"), 0);
        const char *state_str = (trashed_ms > 0) ? "trashed" : (archived ? "archived" : "active");
        const char *notes_out = jv_str(jv_get(sval, "longNotes"));
        if (notes_out[0] == '\0') {
            notes_out = entry->notes;
        }

        int64_t created_s = query_entry_created_sec(db, entry->id);
        if (i > 0U && !buf_append_ch(&out, ',')) { ok = false; }
        ok = ok &&
             buf_append_fmt(&out, "{\"uuid\":\"lf-%lld\",\"favIndex\":%d,",
                            (long long)entry->id, fav ? 1 : 0) &&
             buf_append_fmt(&out, "\"createdAt\":%lld,\"updatedAt\":%lld,",
                            (long long)created_s,
                            (long long)(updated_ms > 0 ? updated_ms / 1000 : created_s)) &&
             buf_append_cstr(&out, "\"state\":") && buf_append_json_str(&out, state_str) &&
             buf_append_cstr(&out, ",\"categoryUuid\":") && buf_append_json_str(&out, cat_uuid) &&
             buf_append_cstr(&out, ",\"overview\":{\"title\":") && buf_append_json_str(&out, entry->title) &&
             buf_append_cstr(&out, ",\"subtitle\":") && buf_append_json_str(&out, entry->username) &&
             buf_append_cstr(&out, ",\"url\":") && buf_append_json_str(&out, entry->url) &&
             buf_append_cstr(&out, ",\"urls\":[");

        bool first_u = true;
        if (ok && entry->url[0] != '\0') {
            ok = buf_append_cstr(&out, "{\"label\":\"website\",\"url\":") &&
                 buf_append_json_str(&out, entry->url) && buf_append_ch(&out, '}');
            first_u = false;
        }
        const JVal *exu = jv_get(mval, "extraUrls");
        if (ok && exu && exu->kind == JV_ARR) {
            for (size_t u = 0U; ok && u < exu->u.arr.count; u++) {
                const char *us = jv_str(exu->u.arr.items[u]);
                if (us[0] == '\0') { continue; }
                if (!first_u && !buf_append_ch(&out, ',')) { ok = false; break; }
                first_u = false;
                ok = buf_append_cstr(&out, "{\"label\":\"website\",\"url\":") &&
                     buf_append_json_str(&out, us) && buf_append_ch(&out, '}');
            }
        }
        ok = ok && buf_append_cstr(&out, "],\"tags\":[");
        const JVal *tags = jv_get(mval, "tags");
        bool first_t = true;
        if (ok && tags && tags->kind == JV_ARR) {
            for (size_t t = 0U; ok && t < tags->u.arr.count; t++) {
                const char *ts = jv_str(tags->u.arr.items[t]);
                if (ts[0] == '\0') { continue; }
                if (!first_t && !buf_append_ch(&out, ',')) { ok = false; break; }
                first_t = false;
                ok = buf_append_json_str(&out, ts);
            }
        }
        if (ok && entry->folder[0] != '\0') {
            if (!first_t && !buf_append_ch(&out, ',')) { ok = false; }
            first_t = false;
            ok = buf_append_json_str(&out, entry->folder);
        }
        ok = ok && buf_append_cstr(&out, "]},\"details\":{\"loginFields\":[");
        bool first_lf = true;
        append_login_field_json(&out, entry->username, "username", "username", "T", &first_lf);
        append_login_field_json(&out, entry->password, "password", "password", "P", &first_lf);
        ok = ok && buf_append_cstr(&out, "],\"notesPlain\":") &&
             buf_append_json_str(&out, notes_out) &&
             buf_append_cstr(&out, ",\"sections\":[");

        bool first_sec = true;
        const JVal *secs = jv_get(sval, "sections");
        if (ok && secs && secs->kind == JV_ARR) {
            for (size_t s = 0U; ok && s < secs->u.arr.count; s++) {
                const JVal *sec = secs->u.arr.items[s];
                const JVal *flds = jv_get(sec, "fields");
                if (!flds || flds->kind != JV_ARR) { continue; }
                if (!first_sec && !buf_append_ch(&out, ',')) { ok = false; break; }
                first_sec = false;
                ok = buf_append_cstr(&out, "{\"title\":") &&
                     buf_append_json_str(&out, jv_str(jv_get(sec, "title"))) &&
                     buf_append_cstr(&out, ",\"fields\":[");
                for (size_t f = 0U; ok && f < flds->u.arr.count; f++) {
                    const JVal *fld = flds->u.arr.items[f];
                    const char *ftype = jv_str(jv_get(fld, "type"));
                    const char *vkey = (strcmp(ftype, "concealed") == 0) ? "concealed"
                                     : (strcmp(ftype, "totp") == 0)      ? "totp"
                                                                         : "string";
                    if (f > 0U && !buf_append_ch(&out, ',')) { ok = false; break; }
                    ok = buf_append_cstr(&out, "{\"title\":") &&
                         buf_append_json_str(&out, jv_str(jv_get(fld, "label"))) &&
                         buf_append_cstr(&out, ",\"value\":{") &&
                         buf_append_json_str(&out, vkey) &&
                         buf_append_ch(&out, ':') &&
                         buf_append_json_str(&out, jv_str(jv_get(fld, "value"))) &&
                         buf_append_cstr(&out, "}}");
                }
                ok = ok && buf_append_cstr(&out, "]}");
            }
        }
        if (ok && entry->totp[0] != '\0') {
            if (!first_sec && !buf_append_ch(&out, ',')) { ok = false; }
            ok = ok &&
                 buf_append_cstr(&out, "{\"title\":\"Two-Factor Authentication\",\"fields\":[{\"title\":\"one-time password\",\"value\":{\"totp\":") &&
                 buf_append_json_str(&out, entry->totp) &&
                 buf_append_cstr(&out, "}}]}");
        }
        ok = ok && buf_append_cstr(&out, "],\"passwordHistory\":[");
        const JVal *pwh = jv_get(sval, "pwHistory");
        if (ok && pwh && pwh->kind == JV_ARR) {
            bool first_h = true;
            for (size_t h = 0U; ok && h < pwh->u.arr.count; h++) {
                const JVal *ho = pwh->u.arr.items[h];
                const char *hv = jv_str(jv_get(ho, "value"));
                int64_t hts = jv_i64(jv_get(ho, "changedAt"), 0);
                if (hv[0] == '\0') { continue; }
                if (!first_h && !buf_append_ch(&out, ',')) { ok = false; break; }
                first_h = false;
                ok = buf_append_cstr(&out, "{\"value\":") &&
                     buf_append_json_str(&out, hv) &&
                     buf_append_fmt(&out, ",\"time\":%lld}", (long long)(hts / 1000));
            }
        }
        ok = ok && buf_append_cstr(&out, "]}}");

        jv_free(mval);
        jv_free(sval);
        if (meta_str) {
            crypto_wipe(meta_str, strlen(meta_str));
            lockfast_secret_free(meta_str);
        }
        if (sec_str) {
            crypto_wipe(sec_str, strlen(sec_str));
            lockfast_secret_free(sec_str);
        }
    }

    ok = ok && buf_append_cstr(&out, "]}]}]}");

    lockfast_secret_free(entry);
    if (list) {
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
    }

    if (!ok) {
        onep_set_err(err_buf, err_cap, "Failed serializing .1pux export.");
        buf_free_wiped(&out);
        return false;
    }
    *dst = out;
    if (out_count) {
        *out_count = count;
    }
    return true;
}

bool transfer_export_1pux_buf(sqlite3 *db,
                              const uint8_t dek[VAULT_KEY_LEN],
                              uint8_t **out_buf,
                              size_t *out_len,
                              size_t *out_exported_count,
                              char *err_buf,
                              size_t err_cap) {
    if (!db || !dek || !out_buf || !out_len) {
        onep_set_err(err_buf, err_cap, "Invalid 1Password .1pux export arguments.");
        return false;
    }
    *out_buf = NULL;
    *out_len = 0U;
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    OnePBuf out = {0};
    size_t count = 0U;
    if (!build_1pux_json_payload(db, dek, &out, &count, err_buf, err_cap)) {
        return false;
    }

    bool ok = zip_build_single_store_locked("export.data",
                                            (const uint8_t *)out.data,
                                            out.len,
                                            out_buf,
                                            out_len,
                                            err_buf,
                                            err_cap);
    if (ok && out_exported_count) {
        *out_exported_count = count;
    }
    buf_free_wiped(&out);
    return ok;
}

bool transfer_export_1pux(sqlite3 *db,
                          const uint8_t dek[VAULT_KEY_LEN],
                          const char *out_path,
                          size_t *out_exported_count,
                          char *err_buf,
                          size_t err_cap) {
    if (!db || !dek || !out_path || out_path[0] == '\0') {
        onep_set_err(err_buf, err_cap, "Invalid 1Password .1pux export arguments.");
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    OnePBuf out = {0};
    size_t count = 0U;
    if (!build_1pux_json_payload(db, dek, &out, &count, err_buf, err_cap)) {
        return false;
    }

    bool ok = zip_write_single_store_file(out_path,
                                          "export.data",
                                          (const uint8_t *)out.data,
                                          out.len,
                                          err_buf,
                                          err_cap);
    if (ok && out_exported_count) {
        *out_exported_count = count;
    }
    buf_free_wiped(&out);
    return ok;
}

/* ---------------- 1Password RFC 4180 CSV Import & Export ---------------- */

typedef struct {
    char **cols;
    size_t count;
    size_t cap;
} CsvRow;

static void csv_row_free(CsvRow *r) {
    if (!r) {
        return;
    }
    for (size_t i = 0U; i < r->count; i++) {
        if (r->cols[i]) {
            crypto_wipe(r->cols[i], strlen(r->cols[i]));
            free(r->cols[i]);
        }
    }
    free(r->cols);
    r->cols = NULL;
    r->count = 0U;
    r->cap = 0U;
}

static bool csv_read_row(const char *src, size_t len, size_t *pos, CsvRow *out, bool *out_eof) {
    memset(out, 0, sizeof(*out));
    *out_eof = false;
    while (*pos < len && (src[*pos] == '\r' || src[*pos] == '\n')) {
        (*pos)++;
    }
    if (*pos >= len) {
        *out_eof = true;
        return true;
    }

    for (;;) {
        OnePBuf cell = {0};
        if (*pos < len && src[*pos] == '"') {
            (*pos)++;
            while (*pos < len) {
                char c = src[(*pos)++];
                if (c == '"') {
                    if (*pos < len && src[*pos] == '"') {
                        (*pos)++;
                        if (!buf_append_ch(&cell, '"')) {
                            buf_free_wiped(&cell);
                            csv_row_free(out);
                            return false;
                        }
                    } else {
                        break;
                    }
                } else {
                    if (!buf_append_ch(&cell, c)) {
                        buf_free_wiped(&cell);
                        csv_row_free(out);
                        return false;
                    }
                }
            }
            while (*pos < len && src[*pos] != ',' && src[*pos] != '\r' && src[*pos] != '\n') {
                (*pos)++;
            }
        } else {
            while (*pos < len && src[*pos] != ',' && src[*pos] != '\r' && src[*pos] != '\n') {
                if (!buf_append_ch(&cell, src[(*pos)++])) {
                    buf_free_wiped(&cell);
                    csv_row_free(out);
                    return false;
                }
            }
        }
        if (!buf_reserve(&cell, 0U)) {
            buf_free_wiped(&cell);
            csv_row_free(out);
            return false;
        }
        if (out->count == out->cap) {
            size_t new_cap = (out->cap == 0U) ? 16U : (out->cap * 2U);
            char **next = realloc(out->cols, new_cap * sizeof(char *));
            if (!next) {
                buf_free_wiped(&cell);
                csv_row_free(out);
                return false;
            }
            out->cols = next;
            out->cap = new_cap;
        }
        out->cols[out->count++] = cell.data;

        if (*pos < len && src[*pos] == ',') {
            (*pos)++;
            continue;
        }
        if (*pos < len && src[*pos] == '\r') { (*pos)++; }
        if (*pos < len && src[*pos] == '\n') { (*pos)++; }
        break;
    }
    return true;
}

typedef enum {
    COL_CUSTOM = 0,
    COL_TITLE,
    COL_URL,
    COL_USER,
    COL_PASS,
    COL_TOTP,
    COL_NOTES,
    COL_TYPE,
    COL_TAGS,
    COL_FAV,
    COL_ARCH,
    COL_FOLDER
} CsvColRole;

static CsvColRole classify_csv_header(const char *h) {
    if (!h) { return COL_CUSTOM; }
    if (onep_ascii_casecmp(h, "title") == 0 || onep_ascii_casecmp(h, "name") == 0) { return COL_TITLE; }
    if (onep_ascii_casecmp(h, "url") == 0 || onep_ascii_casecmp(h, "urls") == 0 ||
        onep_ascii_casecmp(h, "website") == 0) { return COL_URL; }
    if (onep_ascii_casecmp(h, "username") == 0 || onep_ascii_casecmp(h, "user") == 0 ||
        onep_ascii_casecmp(h, "login_username") == 0) { return COL_USER; }
    if (onep_ascii_casecmp(h, "password") == 0 || onep_ascii_casecmp(h, "pass") == 0 ||
        onep_ascii_casecmp(h, "login_password") == 0) { return COL_PASS; }
    if (onep_ascii_casecmp(h, "otpauth") == 0 || onep_ascii_casecmp(h, "totp") == 0 ||
        onep_ascii_casecmp(h, "one-time password") == 0 || onep_ascii_casecmp(h, "2fa") == 0) { return COL_TOTP; }
    if (onep_ascii_casecmp(h, "notes") == 0 || onep_ascii_casecmp(h, "note") == 0 ||
        onep_ascii_casecmp(h, "notesplain") == 0) { return COL_NOTES; }
    if (onep_ascii_casecmp(h, "type") == 0 || onep_ascii_casecmp(h, "category") == 0) { return COL_TYPE; }
    if (onep_ascii_casecmp(h, "tags") == 0 || onep_ascii_casecmp(h, "tag") == 0) { return COL_TAGS; }
    if (onep_ascii_casecmp(h, "favorite") == 0 || onep_ascii_casecmp(h, "fav") == 0) { return COL_FAV; }
    if (onep_ascii_casecmp(h, "archived") == 0 || onep_ascii_casecmp(h, "archive") == 0) { return COL_ARCH; }
    if (onep_ascii_casecmp(h, "folder") == 0 || onep_ascii_casecmp(h, "vault") == 0 ||
        onep_ascii_casecmp(h, "collection") == 0) { return COL_FOLDER; }
    return COL_CUSTOM;
}

static bool csv_val_truthy(const char *s) {
    return s && (strcmp(s, "1") == 0 || onep_ascii_casecmp(s, "true") == 0 ||
                 onep_ascii_casecmp(s, "yes") == 0);
}

bool transfer_import_1p_csv_buf(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                const uint8_t *buf,
                                size_t len,
                                TransferStats *out_stats,
                                char *err_buf,
                                size_t err_cap) {
    if (!db || !dek || (!buf && len > 0U) || !out_stats) {
        onep_set_err(err_buf, err_cap, "Invalid 1Password CSV import arguments.");
        return false;
    }
    if (len > ONEP_MAX_FILE_LEN) {
        onep_set_err(err_buf, err_cap, "Input CSV exceeds 32 MiB limit.");
        return false;
    }
    if (len > 0U && memchr(buf, 0, len) != NULL) {
        onep_set_err(err_buf, err_cap, "CSV input contains invalid NUL bytes.");
        return false;
    }

    const char *src = (const char *)buf;
    size_t slen = len;
    size_t pos = 0U;
    if (slen >= 3U && buf[0] == 0xEFU && buf[1] == 0xBBU && buf[2] == 0xBFU) {
        pos = 3U; /* strip UTF-8 BOM */
    }

    CsvRow hdr = {0};
    bool eof = false;
    if (!csv_read_row(src, slen, &pos, &hdr, &eof) || eof || hdr.count == 0U) {
        csv_row_free(&hdr);
        onep_set_err(err_buf, err_cap, "Empty or invalid 1Password CSV header.");
        return false;
    }

    CsvColRole *roles = calloc(hdr.count, sizeof(CsvColRole));
    if (!roles) {
        csv_row_free(&hdr);
        onep_set_err(err_buf, err_cap, "Out of memory mapping CSV headers.");
        return false;
    }
    for (size_t c = 0U; c < hdr.count; c++) {
        roles[c] = classify_csv_header(hdr.cols[c]);
    }

    ImportedRichEntry *entries = NULL;
    size_t entry_count = 0U;
    size_t entry_cap = 0U;
    bool ok = true;

    for (;;) {
        CsvRow row = {0};
        if (!csv_read_row(src, slen, &pos, &row, &eof)) {
            onep_set_err(err_buf, err_cap, "Malformed CSV row.");
            ok = false;
            break;
        }
        if (eof) {
            csv_row_free(&row);
            break;
        }
        if (row.count == 1U && row.cols[0][0] == '\0') {
            csv_row_free(&row);
            continue;
        }

        ImportedRichEntry conv;
        memset(&conv, 0, sizeof(conv));
        const char *itype = "login";
        bool fav = false;
        bool arch = false;
        OnePBuf tags_buf = {0};
        bool has_tags = false;
        OnePBuf extra_buf = {0};
        bool has_extra = false;
        char *long_notes = NULL;

        bool row_ok = true;
        for (size_t c = 0U; row_ok && c < row.count; c++) {
            const char *val = row.cols[c];
            if (!val || val[0] == '\0') { continue; }
            CsvColRole role = (c < hdr.count) ? roles[c] : COL_CUSTOM;
            switch (role) {
            case COL_TITLE:
                onep_copy_trunc(val, conv.entry.title, sizeof(conv.entry.title));
                break;
            case COL_URL:
                onep_copy_trunc(val, conv.entry.url, sizeof(conv.entry.url));
                break;
            case COL_USER:
                onep_copy_trunc(val, conv.entry.username, sizeof(conv.entry.username));
                break;
            case COL_PASS:
                onep_copy_trunc(val, conv.entry.password, sizeof(conv.entry.password));
                break;
            case COL_TOTP: {
                char norm[MAX_TOTP_LEN];
                if (totp_validate_spec(val) && totp_normalize_spec(val, norm, sizeof(norm))) {
                    onep_copy_trunc(norm, conv.entry.totp, sizeof(conv.entry.totp));
                    crypto_wipe(norm, sizeof(norm));
                }
                break;
            }
            case COL_NOTES:
                onep_copy_trunc(val, conv.entry.notes, sizeof(conv.entry.notes));
                if (strchr(val, '\n') != NULL || strlen(val) >= sizeof(conv.entry.notes)) {
                    if (long_notes) {
                        crypto_wipe(long_notes, strlen(long_notes));
                        free(long_notes);
                    }
                    long_notes = onep_dup_multiline_clean(val);
                    if (!long_notes) {
                        row_ok = false;
                    }
                }
                break;
            case COL_TYPE:
                itype = normalize_item_type_name(val);
                break;
            case COL_TAGS: {
                char *copy = onep_dup_multiline_clean(val);
                if (!copy) {
                    row_ok = false;
                    break;
                }
                if (tags_buf.len == 0U && !buf_append_ch(&tags_buf, '[')) {
                    row_ok = false;
                }
                char *tok_p = copy;
                bool first_t = (tags_buf.len <= 1U);
                while (row_ok && *tok_p != '\0') {
                    char *sep = strpbrk(tok_p, ",;");
                    if (sep) { *sep = '\0'; }
                    while (*tok_p == ' ' || *tok_p == '\t') { tok_p++; }
                    size_t tlen = strlen(tok_p);
                    while (tlen > 0U && (tok_p[tlen - 1U] == ' ' || tok_p[tlen - 1U] == '\t')) {
                        tok_p[--tlen] = '\0';
                    }
                    if (tlen > 0U) {
                        if (!first_t && !buf_append_ch(&tags_buf, ',')) { row_ok = false; break; }
                        first_t = false;
                        if (!buf_append_json_str(&tags_buf, tok_p)) { row_ok = false; break; }
                        has_tags = true;
                    }
                    if (!sep) { break; }
                    tok_p = sep + 1;
                }
                crypto_wipe(copy, strlen(copy));
                free(copy);
                break;
            }
            case COL_FAV:
                fav = csv_val_truthy(val);
                break;
            case COL_ARCH:
                arch = csv_val_truthy(val);
                break;
            case COL_FOLDER:
                onep_copy_trunc(val, conv.entry.folder, sizeof(conv.entry.folder));
                break;
            case COL_CUSTOM:
            default:
                if (c < hdr.count && hdr.cols[c][0] != '\0') {
                    if (!has_extra) {
                        row_ok = buf_append_cstr(&extra_buf, "{\"title\":\"Imported Fields\",\"fields\":[");
                    } else {
                        row_ok = buf_append_ch(&extra_buf, ',');
                    }
                    has_extra = true;
                    row_ok = row_ok &&
                        buf_append_cstr(&extra_buf, "{\"label\":") &&
                        buf_append_json_str(&extra_buf, hdr.cols[c]) &&
                        buf_append_cstr(&extra_buf, ",\"type\":\"text\",\"value\":") &&
                        buf_append_json_str(&extra_buf, val) &&
                        buf_append_ch(&extra_buf, '}');
                }
                break;
            }
        }
        csv_row_free(&row);
        if (has_tags && row_ok) {
            row_ok = buf_append_ch(&tags_buf, ']');
        }
        if (!row_ok) {
            if (long_notes) {
                crypto_wipe(long_notes, strlen(long_notes));
                free(long_notes);
            }
            buf_free_wiped(&tags_buf);
            buf_free_wiped(&extra_buf);
            crypto_wipe(&conv, sizeof(conv));
            ok = false;
            onep_set_err(err_buf, err_cap, "Out of memory processing CSV row.");
            break;
        }

        if (conv.entry.title[0] == '\0') {
            snprintf(conv.entry.title, sizeof(conv.entry.title), "%s", "Untitled Item");
        }
        if (strcmp(itype, "login") == 0 && conv.entry.url[0] == '\0' &&
            conv.entry.username[0] == '\0' && conv.entry.password[0] == '\0' &&
            conv.entry.notes[0] != '\0') {
            itype = "note";
        }

        OnePBuf meta_b = {0};
        bool ser_ok = buf_append_cstr(&meta_b, "{\"itemType\":") &&
            buf_append_json_str(&meta_b, itype);
        if (ser_ok && fav) { ser_ok = buf_append_cstr(&meta_b, ",\"favorite\":true"); }
        if (ser_ok && arch) { ser_ok = buf_append_cstr(&meta_b, ",\"archived\":true"); }
        if (ser_ok && has_tags && tags_buf.data) {
            ser_ok = buf_append_cstr(&meta_b, ",\"tags\":") &&
                buf_append_mem(&meta_b, tags_buf.data, tags_buf.len);
        }
        ser_ok = ser_ok && buf_append_ch(&meta_b, '}');
        buf_free_wiped(&tags_buf);

        OnePBuf sec_b = {0};
        ser_ok = ser_ok && buf_append_ch(&sec_b, '{');
        bool need_c = false;
        if (long_notes) {
            ser_ok = ser_ok &&
                buf_append_cstr(&sec_b, "\"longNotes\":") &&
                buf_append_json_str(&sec_b, long_notes);
            need_c = true;
            crypto_wipe(long_notes, strlen(long_notes));
            free(long_notes);
        }
        if (ser_ok && has_extra && extra_buf.data) {
            if (need_c) { ser_ok = buf_append_ch(&sec_b, ','); }
            ser_ok = ser_ok &&
                buf_append_cstr(&sec_b, "\"sections\":[") &&
                buf_append_mem(&sec_b, extra_buf.data, extra_buf.len) &&
                buf_append_cstr(&sec_b, "]}");
        }
        ser_ok = ser_ok && buf_append_ch(&sec_b, '}');
        buf_free_wiped(&extra_buf);

        if (!ser_ok) {
            buf_free_wiped(&meta_b);
            buf_free_wiped(&sec_b);
            crypto_wipe(&conv, sizeof(conv));
            ok = false;
            onep_set_err(err_buf, err_cap, "Out of memory building CSV entry payload.");
            break;
        }

        if (vault_entry_is_valid(&conv.entry)) {
            conv.ext_meta_json = meta_b.data;
            conv.ext_sec_json = sec_b.data;
            if (!push_imported_entry(&entries, &entry_count, &entry_cap, &conv)) {
                buf_free_wiped(&meta_b);
                buf_free_wiped(&sec_b);
                crypto_wipe(&conv, sizeof(conv));
                ok = false;
                onep_set_err(err_buf, err_cap, "Out of memory collecting CSV items.");
                break;
            }
        } else {
            buf_free_wiped(&meta_b);
            buf_free_wiped(&sec_b);
            crypto_wipe(&conv, sizeof(conv));
        }
    }

    free(roles);
    csv_row_free(&hdr);

    if (ok) {
        ok = commit_imported_entries(db, dek, entries, entry_count, out_stats, err_buf, err_cap);
    }
    imported_list_free(entries, entry_count);
    return ok;
}

bool transfer_import_1p_csv(sqlite3 *db,
                            const uint8_t dek[VAULT_KEY_LEN],
                            const char *in_path,
                            TransferStats *out_stats,
                            char *err_buf,
                            size_t err_cap) {
    if (!db || !dek || !in_path || !out_stats) {
        onep_set_err(err_buf, err_cap, "Invalid 1Password CSV import arguments.");
        return false;
    }
    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    if (!read_file_locked(in_path, &raw, &raw_len, err_buf, err_cap)) {
        return false;
    }
    bool ok = transfer_import_1p_csv_buf(db, dek, raw, raw_len, out_stats, err_buf, err_cap);
    crypto_wipe(raw, raw_len);
    lockfast_secret_free(raw);
    return ok;
}

static bool buf_append_csv_cell(OnePBuf *b, const char *s) {
    if (!s || s[0] == '\0') {
        return true;
    }
    bool need_quote = false;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        char c = s[i];
        if (c == '"' || c == ',' || c == '\n' || c == '\r') {
            need_quote = true;
            break;
        }
    }
    if (!need_quote) {
        return buf_append_cstr(b, s);
    }
    if (!buf_append_ch(b, '"')) { return false; }
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] == '"') {
            if (!buf_append_cstr(b, "\"\"")) { return false; }
        } else {
            if (!buf_append_ch(b, s[i])) { return false; }
        }
    }
    return buf_append_ch(b, '"');
}

static bool build_1p_csv_payload(sqlite3 *db,
                                   const uint8_t dek[VAULT_KEY_LEN],
                                   OnePBuf *dst,
                                   size_t *out_exported_count,
                                   char *err_buf,
                                   size_t err_cap) {
    memset(dst, 0, sizeof(*dst));
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    VaultSummary *list = NULL;
    size_t count = 0U;
    if (!db_list_entries(db, dek, NULL, &list, &count)) {
        onep_set_err(err_buf, err_cap, "Failed listing entries for CSV export.");
        return false;
    }

    OnePBuf out = {0};
    bool ok = buf_append_cstr(&out, "Title,Url,Username,Password,OTPAuth,Type,Tags,Favorite,Archived,Folder,Notes\n");
    size_t exported = 0U;

    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        ok = false;
        onep_set_err(err_buf, err_cap, "Out of locked memory.");
    }

    for (size_t i = 0U; ok && i < count; i++) {
        memset(entry, 0, sizeof(*entry));
        if (!db_get_entry(db, dek, list[i].id, entry)) {
            onep_set_err(err_buf, err_cap, "Failed decrypting entry for CSV export.");
            ok = false;
            break;
        }
        char *meta_str = NULL;
        char *sec_str = NULL;
        bool has_ext = false;
        if (!db_ext_get_entry(db, dek, list[i].id, &meta_str, &sec_str, &has_ext)) {
            onep_set_err(err_buf, err_cap, "Failed reading entry extended metadata.");
            ok = false;
            break;
        }
        JVal *mval = (has_ext && meta_str) ? jv_parse_root(meta_str, strlen(meta_str), NULL, 0U) : NULL;
        JVal *sval = (has_ext && sec_str) ? jv_parse_root(sec_str, strlen(sec_str), NULL, 0U) : NULL;

        if (jv_i64(jv_get(mval, "trashedAt"), 0) <= 0) {
            const char *itype = jv_str(jv_get(mval, "itemType"));
            if (itype[0] == '\0') { itype = "login"; }
            bool fav = jv_bool(jv_get(mval, "favorite"), false);
            bool arch = jv_bool(jv_get(mval, "archived"), false);
            const char *notes_out = jv_str(jv_get(sval, "longNotes"));
            if (notes_out[0] == '\0') { notes_out = entry->notes; }

            OnePBuf tag_joined = {0};
            const JVal *tags = jv_get(mval, "tags");
            if (tags && tags->kind == JV_ARR) {
                for (size_t t = 0U; t < tags->u.arr.count; t++) {
                    const char *ts = jv_str(tags->u.arr.items[t]);
                    if (ts[0] == '\0') { continue; }
                    if (tag_joined.len > 0U) { (void)buf_append_ch(&tag_joined, ','); }
                    (void)buf_append_cstr(&tag_joined, ts);
                }
            }

            ok = buf_append_csv_cell(&out, entry->title) && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, entry->url) && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, entry->username) && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, entry->password) && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, entry->totp) && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, itype) && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, tag_joined.data ? tag_joined.data : "") && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, fav ? "true" : "false") && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, arch ? "true" : "false") && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, entry->folder) && buf_append_ch(&out, ',') &&
                 buf_append_csv_cell(&out, notes_out) && buf_append_ch(&out, '\n');
            buf_free_wiped(&tag_joined);
            exported++;
        }

        jv_free(mval);
        jv_free(sval);
        if (meta_str) {
            crypto_wipe(meta_str, strlen(meta_str));
            lockfast_secret_free(meta_str);
        }
        if (sec_str) {
            crypto_wipe(sec_str, strlen(sec_str));
            lockfast_secret_free(sec_str);
        }
    }

    lockfast_secret_free(entry);
    if (list) {
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
    }

    if (!ok) {
        onep_set_err(err_buf, err_cap, "Failed serializing CSV export.");
        buf_free_wiped(&out);
        return false;
    }
    *dst = out;
    if (out_exported_count) {
        *out_exported_count = exported;
    }
    return true;
}

bool transfer_export_1p_csv_buf(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                uint8_t **out_buf,
                                size_t *out_len,
                                size_t *out_exported_count,
                                char *err_buf,
                                size_t err_cap) {
    if (!db || !dek || !out_buf || !out_len) {
        onep_set_err(err_buf, err_cap, "Invalid 1Password CSV export arguments.");
        return false;
    }
    *out_buf = NULL;
    *out_len = 0U;
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    OnePBuf out = {0};
    size_t exported = 0U;
    if (!build_1p_csv_payload(db, dek, &out, &exported, err_buf, err_cap)) {
        return false;
    }
    size_t csv_len = out.len;
    uint8_t *locked = sodium_malloc(csv_len + 1U);
    if (!locked) {
        buf_free_wiped(&out);
        onep_set_err(err_buf, err_cap, "Out of locked memory for CSV export.");
        return false;
    }
    if (csv_len > 0U && out.data) {
        memcpy(locked, out.data, csv_len);
    }
    locked[csv_len] = 0U;
    buf_free_wiped(&out);
    *out_buf = locked;
    *out_len = csv_len;
    if (out_exported_count) {
        *out_exported_count = exported;
    }
    return true;
}

bool transfer_export_1p_csv(sqlite3 *db,
                            const uint8_t dek[VAULT_KEY_LEN],
                            const char *out_path,
                            size_t *out_exported_count,
                            char *err_buf,
                            size_t err_cap) {
    if (!db || !dek || !out_path || out_path[0] == '\0') {
        onep_set_err(err_buf, err_cap, "Invalid 1Password CSV export arguments.");
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    OnePBuf out = {0};
    size_t exported = 0U;
    bool ok = build_1p_csv_payload(db, dek, &out, &exported, err_buf, err_cap);
    if (ok) {
        int fd = open(out_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) {
            onep_set_err(err_buf, err_cap, "Failed creating '%s': %s", out_path, strerror(errno));
            ok = false;
        } else {
            size_t written = 0U;
            while (written < out.len) {
                ssize_t n = write(fd, out.data + written, out.len - written);
                if (n < 0) {
                    if (errno == EINTR) { continue; }
                    ok = false;
                    onep_set_err(err_buf, err_cap, "Failed writing CSV output: %s", strerror(errno));
                    break;
                }
                written += (size_t)n;
            }
            close(fd);
            if (!ok) {
                (void)unlink(out_path);
            }
        }
    }

    if (ok && out_exported_count) {
        *out_exported_count = exported;
    }
    buf_free_wiped(&out);
    return ok;
}
