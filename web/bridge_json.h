#ifndef LOCKFAST_BRIDGE_JSON_H
#define LOCKFAST_BRIDGE_JSON_H

#include "db.h"
#include "json_mini.h"
#include "vault.h"

typedef struct {
    char    item_type[24];
    bool    favorite;
    bool    archived;
    int64_t trashed_at;
    int64_t updated_at;
} BridgeExtMeta;

static inline void bridge_parse_ext_meta(const char *json, BridgeExtMeta *out) {
    memset(out, 0, sizeof(*out));
    snprintf(out->item_type, sizeof(out->item_type), "login");
    if (!json || json[0] == '\0') return;

    char tbuf[24] = {0};
    if (bjson_get_str_buf(json, "itemType", tbuf, sizeof(tbuf)) && tbuf[0] != '\0') {
        snprintf(out->item_type, sizeof(out->item_type), "%s", tbuf);
    }
    out->favorite = bjson_get_bool(json, "favorite", false);
    out->archived = bjson_get_bool(json, "archived", false);
    out->trashed_at = bjson_get_i64(json, "trashedAt", 0);
    out->updated_at = bjson_get_i64(json, "updatedAt", 0);
}

static inline void bridge_emit_raw_array_member(const char *json, const char *key) {
    const char *v = NULL;
    size_t vlen = 0U;
    if (json && bjson_member(json, strlen(json), key, &v, &vlen) &&
        vlen >= 2U && v[0] == '[' && v[vlen - 1U] == ']') {
        fwrite(v, 1U, vlen, stdout);
    } else {
        fputs("[]", stdout);
    }
}

static inline void bridge_emit_ext_meta_members(const char *meta_json) {
    BridgeExtMeta m;
    bridge_parse_ext_meta(meta_json, &m);
    fputs(",\"itemType\":", stdout);
    bj_print_json_str(m.item_type);
    printf(",\"favorite\":%s,\"archived\":%s,\"trashedAt\":%" PRId64 ",\"updatedAt\":%" PRId64,
           m.favorite ? "true" : "false",
           m.archived ? "true" : "false",
           m.trashed_at,
           m.updated_at);
    fputs(",\"tags\":", stdout);
    bridge_emit_raw_array_member(meta_json, "tags");
    fputs(",\"extraUrls\":", stdout);
    bridge_emit_raw_array_member(meta_json, "extraUrls");
}

static inline char *bridge_rebuild_ext_meta_json(const BridgeExtMeta *m,
                                                 const char *orig_json,
                                                 const char *tags_json_override,
                                                 const char *extra_urls_override) {
    BjBuf b = {0};
    bool ok = bj_buf_cstr(&b, "{\"itemType\":") &&
              bj_buf_json_str(&b, m->item_type[0] ? m->item_type : "login") &&
              bj_buf_fmt(&b, ",\"favorite\":%s,\"archived\":%s,\"trashedAt\":%" PRId64
                             ",\"updatedAt\":%" PRId64,
                         m->favorite ? "true" : "false",
                         m->archived ? "true" : "false",
                         m->trashed_at,
                         m->updated_at);

    const char *tags_slice = "[]";
    size_t tags_len = 2U;
    if (tags_json_override && tags_json_override[0] == '[') {
        size_t l = strlen(tags_json_override);
        if (bjson_skip_val(tags_json_override, l, 0U, 0U) == l) {
            tags_slice = tags_json_override;
            tags_len = l;
        }
    } else if (orig_json && orig_json[0] != '\0') {
        const char *v = NULL;
        size_t vl = 0U;
        int mst = bjson_member_ex(orig_json, strlen(orig_json), "tags", &v, &vl);
        if (mst < 0) {
            ok = false;
        } else if (mst > 0 && vl >= 2U && v[0] == '[') {
            tags_slice = v;
            tags_len = vl;
        }
    }

    const char *urls_slice = "[]";
    size_t urls_len = 2U;
    if (extra_urls_override && extra_urls_override[0] == '[') {
        size_t l = strlen(extra_urls_override);
        if (bjson_skip_val(extra_urls_override, l, 0U, 0U) == l) {
            urls_slice = extra_urls_override;
            urls_len = l;
        }
    } else if (orig_json && orig_json[0] != '\0') {
        const char *v = NULL;
        size_t vl = 0U;
        int mst = bjson_member_ex(orig_json, strlen(orig_json), "extraUrls", &v, &vl);
        if (mst < 0) {
            ok = false;
        } else if (mst > 0 && vl >= 2U && v[0] == '[') {
            urls_slice = v;
            urls_len = vl;
        }
    }

    ok = ok && bj_buf_cstr(&b, ",\"tags\":") && bj_buf_mem(&b, tags_slice, tags_len) &&
         bj_buf_cstr(&b, ",\"extraUrls\":") && bj_buf_mem(&b, urls_slice, urls_len) &&
         bj_buf_ch(&b, '}');
    if (!ok) {
        bj_buf_free(&b);
        return NULL;
    }
    char *res = bjson_merge_objects(orig_json, b.data);
    bj_buf_free(&b);
    b.data = NULL;
    b.len = 0U;
    b.cap = 0U;
    return res;
}

static inline void bridge_emit_inspect_sec(const char *sec_json) {
    char *ln = bjson_get_str_alloc(sec_json, "longNotes");
    bool has_ln = (ln != NULL && ln[0] != '\0');
    if (ln) {
        crypto_wipe(ln, strlen(ln));
        free(ln);
    }
    printf(",\"hasLongNotes\":%s,\"sections\":[", has_ln ? "true" : "false");

    const char *secs = NULL;
    size_t secs_len = 0U;
    if (sec_json && bjson_member(sec_json, strlen(sec_json), "sections", &secs, &secs_len)) {
        const char *sec_el = NULL;
        size_t sec_el_len = 0U;
        for (size_t si = 0U; bjson_arr_get(secs, secs_len, si, &sec_el, &sec_el_len); si++) {
            if (si > 0U) putchar(',');
            const char *st_v = NULL;
            size_t st_vl = 0U;
            char *stitle = NULL;
            if (bjson_member(sec_el, sec_el_len, "title", &st_v, &st_vl)) {
                stitle = bjson_unquote_alloc(st_v, st_vl);
            }
            char *sec_id = bjson_get_str_alloc(sec_el, "id");
            if (sec_id && sec_id[0] != '\0') {
                fputs("{\"id\":", stdout);
                bj_print_json_str(sec_id);
                fputs(",\"title\":", stdout);
            } else {
                fputs("{\"title\":", stdout);
            }
            if (sec_id) { crypto_wipe(sec_id, strlen(sec_id)); free(sec_id); }
            bj_print_json_str(stitle ? stitle : "Details");
            if (stitle) { crypto_wipe(stitle, strlen(stitle)); free(stitle); }
            fputs(",\"fields\":[", stdout);

            const char *flds = NULL;
            size_t flds_len = 0U;
            if (bjson_member(sec_el, sec_el_len, "fields", &flds, &flds_len)) {
                const char *fel = NULL;
                size_t fel_len = 0U;
                for (size_t fi = 0U; bjson_arr_get(flds, flds_len, fi, &fel, &fel_len); fi++) {
                    if (fi > 0U) putchar(',');
                    const char *vptr = NULL;
                    size_t vlen = 0U;
                    char *fid = bjson_member(fel, fel_len, "id", &vptr, &vlen) ? bjson_unquote_alloc(vptr, vlen) : NULL;
                    char *lbl = bjson_member(fel, fel_len, "label", &vptr, &vlen) ? bjson_unquote_alloc(vptr, vlen) : NULL;
                    char *typ = bjson_member(fel, fel_len, "type", &vptr, &vlen) ? bjson_unquote_alloc(vptr, vlen) : NULL;
                    char *val = bjson_member(fel, fel_len, "value", &vptr, &vlen) ? bjson_unquote_alloc(vptr, vlen) : NULL;
                    const char *type_s = (typ && typ[0]) ? typ : "text";
                    bool concealed = (strcmp(type_s, "concealed") == 0 ||
                                      strcmp(type_s, "totp") == 0 ||
                                      strcmp(type_s, "sshKey") == 0);
                    size_t val_len = val ? strlen(val) : 0U;

                    if (fid && fid[0] != '\0') {
                        fputs("{\"id\":", stdout);
                        bj_print_json_str(fid);
                        fputs(",\"label\":", stdout);
                    } else {
                        fputs("{\"label\":", stdout);
                    }
                    bj_print_json_str(lbl ? lbl : "");
                    fputs(",\"type\":", stdout);
                    bj_print_json_str(type_s);
                    printf(",\"hasValue\":%s,\"masked\":%s,\"valueLen\":%zu,\"value\":",
                           val_len > 0U ? "true" : "false",
                           concealed ? "true" : "false",
                           val_len);
                    bj_print_json_str(concealed ? "" : (val ? val : ""));
                    putchar('}');

                    if (fid) { crypto_wipe(fid, strlen(fid)); free(fid); }
                    if (lbl) { crypto_wipe(lbl, strlen(lbl)); free(lbl); }
                    if (typ) { crypto_wipe(typ, strlen(typ)); free(typ); }
                    if (val) { crypto_wipe(val, strlen(val)); free(val); }
                }
            }
            fputs("]}", stdout);
        }
    }

    fputs("],\"pwHistory\":[", stdout);
    const char *pwh = NULL;
    size_t pwh_len = 0U;
    if (sec_json && bjson_member(sec_json, strlen(sec_json), "pwHistory", &pwh, &pwh_len)) {
        const char *hel = NULL;
        size_t hel_len = 0U;
        for (size_t hi = 0U; bjson_arr_get(pwh, pwh_len, hi, &hel, &hel_len); hi++) {
            const char *vptr = NULL;
            size_t vlen = 0U;
            int64_t ts = 0;
            if (bjson_member(hel, hel_len, "changedAt", &vptr, &vlen) && vlen < 32U) {
                char tmp[32];
                memcpy(tmp, vptr, vlen);
                tmp[vlen] = '\0';
                ts = (int64_t)strtoll(tmp, NULL, 10);
            }
            if (hi > 0U) putchar(',');
            printf("{\"index\":%zu,\"changedAt\":%" PRId64 "}", hi, ts);
        }
    }
    putchar(']');
}

/* Rebuilds extSec preserving/updating longNotes & sections, prepending old_pw to pwHistory if changed */
static inline char *bridge_rebuild_ext_sec(const char *orig_sec_json,
                                            const char *new_sec_json,
                                            const char *old_pw_if_changed,
                                            int64_t now_ms) {
    char *content_src = bjson_merge_objects(orig_sec_json, new_sec_json);
    if (!content_src) return NULL;
    const char *long_notes = NULL;
    size_t notes_len = 0;
    int notes_st = bjson_member_ex(content_src, strlen(content_src), "longNotes",
                                   &long_notes, &notes_len);
    bool has_notes = (notes_st > 0);
    const char *secs = NULL;
    size_t secs_len = 0U;
    int secs_st = bjson_member_ex(content_src, strlen(content_src), "sections", &secs, &secs_len);
    bool has_secs = (secs_st > 0 && secs_len >= 2U && secs[0] == '[');

    const char *orig_hist = NULL;
    size_t orig_hist_len = 0U;
    int hist_st = (orig_sec_json && orig_sec_json[0] != '\0')
                      ? bjson_member_ex(orig_sec_json, strlen(orig_sec_json), "pwHistory", &orig_hist, &orig_hist_len)
                      : 0;
    bool has_orig_hist = (hist_st > 0 && orig_hist_len >= 2U && orig_hist[0] == '[');

    BjBuf b = {0};
    bool ok = (notes_st >= 0 && secs_st >= 0 && hist_st >= 0) && bj_buf_ch(&b, '{');
    bool comma = false;
    if (has_notes) {
        ok = ok && bj_buf_cstr(&b, "\"longNotes\":") && bj_buf_mem(&b, long_notes, notes_len);
        comma = true;
    }
    if (has_secs) {
        if (comma) ok = ok && bj_buf_ch(&b, ',');
        ok = ok && bj_buf_cstr(&b, "\"sections\":") && bj_buf_mem(&b, secs, secs_len);
        comma = true;
    }

    if (ok && ((old_pw_if_changed && old_pw_if_changed[0] != '\0') || has_orig_hist)) {
        if (comma) ok = ok && bj_buf_ch(&b, ',');
        ok = ok && bj_buf_cstr(&b, "\"pwHistory\":[");
        size_t emitted = 0U;
        if (old_pw_if_changed && old_pw_if_changed[0] != '\0') {
            ok = ok && bj_buf_cstr(&b, "{\"value\":") &&
                 bj_buf_json_str(&b, old_pw_if_changed) &&
                 bj_buf_fmt(&b, ",\"changedAt\":%" PRId64 "}", now_ms);
            emitted++;
        }
        if (has_orig_hist) {
            const char *hel = NULL;
            size_t hel_len = 0U;
            for (size_t hi = 0U; ok && emitted < 20U && bjson_arr_get(orig_hist, orig_hist_len, hi, &hel, &hel_len); hi++) {
                if (emitted > 0U) ok = ok && bj_buf_ch(&b, ',');
                ok = ok && bj_buf_mem(&b, hel, hel_len);
                emitted++;
            }
        }
        ok = ok && bj_buf_ch(&b, ']');
    }

    ok = ok && bj_buf_ch(&b, '}');
    if (!ok) {
        bj_buf_free(&b);
        crypto_wipe(content_src, strlen(content_src));
        free(content_src);
        return NULL;
    }
    char *res = bjson_merge_objects(content_src, b.data);
    bj_buf_free(&b);
    crypto_wipe(content_src, strlen(content_src));
    free(content_src);
    b.data = NULL;
    b.len = 0U;
    b.cap = 0U;
    return res;
}

static inline bool bj_append_uri_component(BjBuf *b, const char *s) {
    static const char hex[] = "0123456789ABCDEF";
    if (!s) return true;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            if (!bj_buf_ch(b, (char)c)) return false;
        } else {
            char pct[3] = { '%', hex[(c >> 4U) & 0x0FU], hex[c & 0x0FU] };
            if (!bj_buf_mem(b, pct, 3U)) return false;
        }
    }
    return true;
}

static inline char *bridge_build_otpauth_uri(const VaultEntry *e) {
    if (!e || e->totp[0] == '\0') return NULL;
    BjBuf b = {0};
    const char *label = (e->title[0] != '\0') ? e->title : "Lockfast";
    const char *acct = (e->username[0] != '\0') ? e->username : "account";
    if (strncmp(e->totp, "otpauth://", 10) == 0) {
        const char *q = strchr(e->totp, '?');
        if (q) {
            bool has_issuer = (strstr(q, "issuer=") != NULL);
            bool ok = bj_buf_cstr(&b, "otpauth://totp/") &&
                      bj_append_uri_component(&b, label) &&
                      bj_buf_ch(&b, ':') &&
                      bj_append_uri_component(&b, acct) &&
                      bj_buf_cstr(&b, q);
            if (ok && !has_issuer) {
                ok = bj_buf_cstr(&b, "&issuer=") && bj_append_uri_component(&b, label);
            }
            if (!ok) { bj_buf_free(&b); return NULL; }
            char *r = b.data; b.data = NULL; b.len = 0U; b.cap = 0U;
            return r;
        }
    }
    bool ok = bj_buf_cstr(&b, "otpauth://totp/") &&
              bj_append_uri_component(&b, label) &&
              bj_buf_ch(&b, ':') &&
              bj_append_uri_component(&b, acct) &&
              bj_buf_cstr(&b, "?secret=") &&
              bj_append_uri_component(&b, e->totp) &&
              bj_buf_cstr(&b, "&issuer=") &&
              bj_append_uri_component(&b, label);
    if (!ok) { bj_buf_free(&b); return NULL; }
    char *r = b.data; b.data = NULL; b.len = 0U; b.cap = 0U;
    return r;
}

static inline const char *bridge_bsearch_meta(const DbExtMetaItem *arr, size_t count, int64_t id) {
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

#endif /* LOCKFAST_BRIDGE_JSON_H */
