#define _XOPEN_SOURCE 700
#include "registry.h"
#include "json_mini.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void reg_set_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf && err_cap > 0U) {
        snprintf(err_buf, err_cap, "%s", msg ? msg : "Registry error");
    }
}

static bool reg_str_eq(const char *a, const char *b) {
    return a && b && strcmp(a, b) == 0;
}

static bool reg_valid_kind(const char *kind) {
    return kind &&
           (strcmp(kind, "local") == 0 ||
            strcmp(kind, "work") == 0 ||
            strcmp(kind, "enterprise") == 0);
}

static bool reg_valid_scope_type(const char *t) {
    return t &&
           (strcmp(t, "vault") == 0 ||
            strcmp(t, "collection") == 0 ||
            strcmp(t, "all") == 0);
}

static bool reg_valid_uuid_str(const char *s) {
    uint8_t tmp[16];
    if (!s || strlen(s) != 36U) {
        return false;
    }
    bool ok = model_uuid_parse(s, tmp);
    crypto_wipe(tmp, sizeof(tmp));
    return ok;
}

static bool reg_split_path(const char *path,
                           char *dir_out,
                           size_t dir_cap,
                           char *base_out,
                           size_t base_cap) {
    if (!path || path[0] == '\0' || vault_str_has_ctrl(path)) {
        return false;
    }
    size_t len = strlen(path);
    if (len >= REGISTRY_PATH_MAX) {
        return false;
    }
    const char *slash = strrchr(path, '/');
    if (!slash) {
        if (dir_cap < 2U || strlen(path) >= base_cap) return false;
        snprintf(dir_out, dir_cap, ".");
        snprintf(base_out, base_cap, "%s", path);
    } else if (slash == path) {
        if (slash[1] == '\0' || dir_cap < 2U || strlen(slash + 1) >= base_cap) return false;
        snprintf(dir_out, dir_cap, "/");
        snprintf(base_out, base_cap, "%s", slash + 1);
    } else {
        size_t dlen = (size_t)(slash - path);
        const char *b = slash + 1;
        if (dlen == 0U || dlen >= dir_cap || b[0] == '\0' || strlen(b) >= base_cap) {
            return false;
        }
        memcpy(dir_out, path, dlen);
        dir_out[dlen] = '\0';
        snprintf(base_out, base_cap, "%s", b);
    }
    if (strcmp(base_out, ".") == 0 || strcmp(base_out, "..") == 0 ||
        strchr(base_out, '/') != NULL) {
        return false;
    }
    return true;
}

static bool reg_mkdir_p_0700(const char *dir_path) {
    char tmp[REGISTRY_PATH_MAX];
    size_t len = strlen(dir_path);
    if (len == 0U || len >= sizeof(tmp)) {
        return false;
    }
    memcpy(tmp, dir_path, len + 1U);
    for (size_t i = 1U; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
                return false;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
        return false;
    }
    return true;
}

static int reg_open_dir_secure(const char *dir_path, bool create_if_missing, RegistryStatus *out_st, char *err_buf, size_t err_cap) {
    if (create_if_missing && !reg_mkdir_p_0700(dir_path)) {
        if (out_st) *out_st = REGISTRY_STATUS_IO_ERR;
        reg_set_err(err_buf, err_cap, "Failed creating registry directory");
        return -1;
    }
    int fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP || errno == ENOTDIR) {
            if (out_st) *out_st = REGISTRY_STATUS_UNSAFE;
            reg_set_err(err_buf, err_cap, "Registry parent directory must not be a symlink");
        } else if (errno == ENOENT) {
            if (out_st) *out_st = REGISTRY_STATUS_NOT_FOUND;
            reg_set_err(err_buf, err_cap, "Registry directory not found");
        } else {
            if (out_st) *out_st = REGISTRY_STATUS_IO_ERR;
            reg_set_err(err_buf, err_cap, "Cannot open registry directory");
        }
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        close(fd);
        if (out_st) *out_st = REGISTRY_STATUS_IO_ERR;
        reg_set_err(err_buf, err_cap, "Registry parent stat failed");
        return -1;
    }
    if (st.st_uid != geteuid() || (st.st_mode & 0077U) != 0U) {
        close(fd);
        if (out_st) *out_st = REGISTRY_STATUS_UNSAFE;
        reg_set_err(err_buf, err_cap, "Registry directory must be user-owned with 0700 permissions");
        return -1;
    }
    return fd;
}

void registry_init_defaults(RegistryState *state) {
    if (!state) return;
    memset(state, 0, sizeof(*state));
    state->version = REGISTRY_VERSION;
    state->namespace_count = 1U;
    model_uuid_v4_str(state->namespaces[0].id);
    snprintf(state->namespaces[0].name, sizeof(state->namespaces[0].name), "Personal");
    snprintf(state->namespaces[0].kind, sizeof(state->namespaces[0].kind), "local");
    state->namespaces[0].created_at = (int64_t)time(NULL) * INT64_C(1000);
    snprintf(state->selection.type, sizeof(state->selection.type), "all");
}

void registry_free(RegistryState *state) {
    if (!state) return;
    for (size_t i = 0U; i < state->journal_count && i < REGISTRY_MAX_JOURNAL_OPS; i++) {
        free(state->journal[i].items);
        state->journal[i].items = NULL;
        state->journal[i].item_count = 0U;
    }
    memset(state, 0, sizeof(*state));
}

const char *registry_status_str(RegistryStatus st) {
    switch (st) {
    case REGISTRY_STATUS_OK: return "ok";
    case REGISTRY_STATUS_NOT_FOUND: return "not_found";
    case REGISTRY_STATUS_CORRUPT: return "corrupt";
    case REGISTRY_STATUS_UNSAFE: return "unsafe";
    case REGISTRY_STATUS_IO_ERR: return "io_error";
    }
    return "error";
}

bool registry_default_path(char *out_path, size_t cap) {
    if (!out_path || cap < 16U) return false;
    out_path[0] = '\0';
    const char *env = getenv("LOCKFAST_REGISTRY");
    if (env && env[0] != '\0') {
        if (vault_str_has_ctrl(env) || strlen(env) >= cap) {
            return false;
        }
        snprintf(out_path, cap, "%s", env);
        return true;
    }
    char db_buf[REGISTRY_PATH_MAX];
    if (!db_default_vault_path(db_buf, sizeof(db_buf))) {
        return false;
    }
    size_t len = strlen(db_buf);
    const char *suffix = "/vault.db";
    size_t slen = strlen(suffix);
    if (len < slen || strcmp(db_buf + (len - slen), suffix) != 0) {
        return false;
    }
    db_buf[len - slen] = '\0';
    int n = snprintf(out_path, cap, "%s/registry.json", db_buf);
    return n > 0 && (size_t)n < cap;
}

bool registry_canonical_path(const char *path,
                             char *out_path,
                             size_t cap,
                             char *err_buf,
                             size_t err_cap) {
    if (!out_path || cap == 0U) return false;
    out_path[0] = '\0';
    char dir[REGISTRY_PATH_MAX];
    char base[REGISTRY_PATH_MAX];
    if (!reg_split_path(path, dir, sizeof(dir), base, sizeof(base))) {
        reg_set_err(err_buf, err_cap, "Invalid vault path");
        return false;
    }

    struct stat st;
    if (lstat(path, &st) == 0 && S_ISLNK(st.st_mode)) {
        reg_set_err(err_buf, err_cap, "Symlink vault paths are not permitted");
        return false;
    }

    char resolved_dir[PATH_MAX];
    if (realpath(dir, resolved_dir) != NULL) {
        int n;
        if (strcmp(resolved_dir, "/") == 0) {
            n = snprintf(out_path, cap, "/%s", base);
        } else {
            n = snprintf(out_path, cap, "%s/%s", resolved_dir, base);
        }
        if (n <= 0 || (size_t)n >= cap) {
            out_path[0] = '\0';
            reg_set_err(err_buf, err_cap, "Vault path too long");
            return false;
        }
    } else if (path[0] == '/') {
        if (strlen(path) >= cap) {
            reg_set_err(err_buf, err_cap, "Vault path too long");
            return false;
        }
        snprintf(out_path, cap, "%s", path);
    } else {
        reg_set_err(err_buf, err_cap, "Cannot resolve vault parent directory");
        return false;
    }

    if (lstat(out_path, &st) == 0 && S_ISLNK(st.st_mode)) {
        out_path[0] = '\0';
        reg_set_err(err_buf, err_cap, "Symlink vault paths are not permitted");
        return false;
    }
    return true;
}

static bool reg_parse_json(const char *raw, RegistryState *out, char *err_buf, size_t err_cap) {
    if (!raw || raw[0] != '{' || !bjson_is_valid(raw)) {
        reg_set_err(err_buf, err_cap, "Registry file is not valid JSON object");
        return false;
    }

    RegistryState tmp;
    memset(&tmp, 0, sizeof(tmp));

    const char *vptr = NULL;
    size_t vlen = 0U;
    size_t raw_len = strlen(raw);
    if (!bjson_member(raw, raw_len, "version", &vptr, &vlen)) {
        reg_set_err(err_buf, err_cap, "Registry missing version field");
        return false;
    }
    int64_t ver = bjson_get_i64(raw, "version", -1);
    if (ver != (int64_t)REGISTRY_VERSION) {
        reg_set_err(err_buf, err_cap, "Unsupported or invalid registry version");
        return false;
    }
    tmp.version = (int)ver;

    /* Namespaces */
    const char *ns_arr = NULL;
    size_t ns_len = 0U;
    if (!bjson_member(raw, raw_len, "namespaces", &ns_arr, &ns_len) || ns_len < 2U || ns_arr[0] != '[') {
        reg_set_err(err_buf, err_cap, "Registry missing valid namespaces array");
        return false;
    }
    for (size_t i = 0U; ; i++) {
        const char *el = NULL;
        size_t el_len = 0U;
        if (!bjson_arr_get(ns_arr, ns_len, i, &el, &el_len)) break;
        if (i >= REGISTRY_MAX_NAMESPACES || el_len < 2U || el[0] != '{') {
            registry_free(&tmp);
            reg_set_err(err_buf, err_cap, "Corrupt namespace entry in registry");
            return false;
        }
        char *obj = malloc(el_len + 1U);
        if (!obj) { registry_free(&tmp); return false; }
        memcpy(obj, el, el_len);
        obj[el_len] = '\0';

        RegistryNamespace ns;
        memset(&ns, 0, sizeof(ns));
        bool has_id = bjson_get_str_buf(obj, "id", ns.id, sizeof(ns.id));
        bool has_name = bjson_get_str_buf(obj, "name", ns.name, sizeof(ns.name));
        if (!bjson_get_str_buf(obj, "kind", ns.kind, sizeof(ns.kind))) {
            snprintf(ns.kind, sizeof(ns.kind), "local");
        }
        ns.created_at = bjson_get_i64(obj, "createdAt", 0);
        free(obj);

        if (!has_id || !reg_valid_uuid_str(ns.id) || !has_name || ns.name[0] == '\0' ||
            vault_str_has_ctrl(ns.name) || !reg_valid_kind(ns.kind)) {
            registry_free(&tmp);
            reg_set_err(err_buf, err_cap, "Invalid namespace fields in registry");
            return false;
        }
        for (size_t j = 0U; j < tmp.namespace_count; j++) {
            if (reg_str_eq(tmp.namespaces[j].id, ns.id)) {
                registry_free(&tmp);
                reg_set_err(err_buf, err_cap, "Duplicate namespace ID in registry");
                return false;
            }
        }
        tmp.namespaces[tmp.namespace_count++] = ns;
    }
    if (tmp.namespace_count == 0U) {
        registry_free(&tmp);
        reg_set_err(err_buf, err_cap, "Registry must contain at least one namespace");
        return false;
    }

    /* Vaults */
    const char *v_arr = NULL;
    size_t v_len = 0U;
    if (!bjson_member(raw, raw_len, "vaults", &v_arr, &v_len) || v_len < 2U || v_arr[0] != '[') {
        registry_free(&tmp);
        reg_set_err(err_buf, err_cap, "Registry missing valid vaults array");
        return false;
    }
    for (size_t i = 0U; ; i++) {
        const char *el = NULL;
        size_t el_len = 0U;
        if (!bjson_arr_get(v_arr, v_len, i, &el, &el_len)) break;
        if (i >= REGISTRY_MAX_VAULTS || el_len < 2U || el[0] != '{') {
            registry_free(&tmp);
            reg_set_err(err_buf, err_cap, "Corrupt vault record in registry");
            return false;
        }
        char *obj = malloc(el_len + 1U);
        if (!obj) { registry_free(&tmp); return false; }
        memcpy(obj, el, el_len);
        obj[el_len] = '\0';

        RegistryVault v;
        memset(&v, 0, sizeof(v));
        bool ok_u = bjson_get_str_buf(obj, "uuid", v.uuid, sizeof(v.uuid));
        bool ok_ns = bjson_get_str_buf(obj, "namespaceId", v.namespace_id, sizeof(v.namespace_id));
        bool ok_p = bjson_get_str_buf(obj, "path", v.path, sizeof(v.path));
        v.enrolled_at = bjson_get_i64(obj, "enrolledAt", 0);
        free(obj);

        if (!ok_u || !reg_valid_uuid_str(v.uuid) || !ok_ns || !ok_p ||
            v.path[0] == '\0' || vault_str_has_ctrl(v.path)) {
            registry_free(&tmp);
            reg_set_err(err_buf, err_cap, "Invalid vault fields in registry");
            return false;
        }
        bool ns_found = false;
        for (size_t k = 0U; k < tmp.namespace_count; k++) {
            if (reg_str_eq(tmp.namespaces[k].id, v.namespace_id)) {
                ns_found = true;
                break;
            }
        }
        if (!ns_found) {
            registry_free(&tmp);
            reg_set_err(err_buf, err_cap, "Vault references unknown namespace in registry");
            return false;
        }
        for (size_t j = 0U; j < tmp.vault_count; j++) {
            if (reg_str_eq(tmp.vaults[j].uuid, v.uuid) || reg_str_eq(tmp.vaults[j].path, v.path)) {
                registry_free(&tmp);
                reg_set_err(err_buf, err_cap, "Duplicate vault UUID or path in registry");
                return false;
            }
        }
        tmp.vaults[tmp.vault_count++] = v;
    }

    /* Collections */
    const char *c_arr = NULL;
    size_t c_len = 0U;
    if (!bjson_member(raw, raw_len, "collections", &c_arr, &c_len) || c_len < 2U || c_arr[0] != '[') {
        registry_free(&tmp);
        reg_set_err(err_buf, err_cap, "Registry missing valid collections array");
        return false;
    }
    for (size_t i = 0U; ; i++) {
        const char *el = NULL;
        size_t el_len = 0U;
        if (!bjson_arr_get(c_arr, c_len, i, &el, &el_len)) break;
        if (i >= REGISTRY_MAX_COLLECTIONS || el_len < 2U || el[0] != '{') {
            registry_free(&tmp);
            reg_set_err(err_buf, err_cap, "Corrupt collection record in registry");
            return false;
        }
        char *obj = malloc(el_len + 1U);
        if (!obj) { registry_free(&tmp); return false; }
        memcpy(obj, el, el_len);
        obj[el_len] = '\0';

        RegistryCollection c;
        memset(&c, 0, sizeof(c));
        bool ok_id = bjson_get_str_buf(obj, "id", c.id, sizeof(c.id));
        bool ok_name = bjson_get_str_buf(obj, "name", c.name, sizeof(c.name));
        (void)bjson_get_str_buf(obj, "icon", c.icon, sizeof(c.icon));
        c.created_at = bjson_get_i64(obj, "createdAt", 0);
        const char *vu_arr = NULL;
        size_t vu_len = 0U;
        bool has_vu = bjson_member(obj, el_len, "vaultUuids", &vu_arr, &vu_len) && vu_len >= 2U && vu_arr[0] == '[';
        if (has_vu) {
            for (size_t k = 0U; ; k++) {
                const char *uel = NULL;
                size_t ulen = 0U;
                if (!bjson_arr_get(vu_arr, vu_len, k, &uel, &ulen)) break;
                if (ulen < 2U || uel[0] != '"' || c.vault_count >= REGISTRY_MAX_COLL_VAULTS) {
                    free(obj);
                    registry_free(&tmp);
                    reg_set_err(err_buf, err_cap, "Invalid collection vaultUuids in registry");
                    return false;
                }
                char *u_str = bjson_unquote_alloc(uel, ulen);
                if (!u_str || !reg_valid_uuid_str(u_str)) {
                    free(u_str);
                    free(obj);
                    registry_free(&tmp);
                    reg_set_err(err_buf, err_cap, "Invalid vault UUID in collection");
                    return false;
                }
                bool dup = false;
                for (size_t d = 0U; d < c.vault_count; d++) {
                    if (reg_str_eq(c.vault_uuids[d], u_str)) { dup = true; break; }
                }
                if (!dup) {
                    snprintf(c.vault_uuids[c.vault_count++], REGISTRY_UUID_CAP, "%s", u_str);
                }
                free(u_str);
            }
        }
        free(obj);

        if (!ok_id || !reg_valid_uuid_str(c.id) || !ok_name || c.name[0] == '\0' ||
            vault_str_has_ctrl(c.name) || vault_str_has_ctrl(c.icon) || !has_vu) {
            registry_free(&tmp);
            reg_set_err(err_buf, err_cap, "Invalid collection fields in registry");
            return false;
        }
        tmp.collections[tmp.collection_count++] = c;
    }

    /* Selection */
    snprintf(tmp.selection.type, sizeof(tmp.selection.type), "all");
    const char *sel_obj = NULL;
    size_t sel_len = 0U;
    if (bjson_member(raw, raw_len, "selection", &sel_obj, &sel_len)) {
        if (sel_len < 2U || sel_obj[0] != '{') {
            registry_free(&tmp);
            reg_set_err(err_buf, err_cap, "Corrupt selection object in registry");
            return false;
        }
        char *obj = malloc(sel_len + 1U);
        if (!obj) { registry_free(&tmp); return false; }
        memcpy(obj, sel_obj, sel_len);
        obj[sel_len] = '\0';
        (void)bjson_get_str_buf(obj, "type", tmp.selection.type, sizeof(tmp.selection.type));
        (void)bjson_get_str_buf(obj, "targetId", tmp.selection.target_id, sizeof(tmp.selection.target_id));
        (void)bjson_get_str_buf(obj, "activeVaultUuid", tmp.selection.active_vault_uuid, sizeof(tmp.selection.active_vault_uuid));
        free(obj);
        if (!reg_valid_scope_type(tmp.selection.type)) {
            snprintf(tmp.selection.type, sizeof(tmp.selection.type), "all");
            tmp.selection.target_id[0] = '\0';
        }
    }
    if (reg_str_eq(tmp.selection.type, "vault") &&
        !registry_find_vault_by_uuid(&tmp, tmp.selection.target_id)) {
        snprintf(tmp.selection.type, sizeof(tmp.selection.type), "all");
        tmp.selection.target_id[0] = '\0';
    } else if (reg_str_eq(tmp.selection.type, "collection") &&
               !registry_find_collection(&tmp, tmp.selection.target_id)) {
        snprintf(tmp.selection.type, sizeof(tmp.selection.type), "all");
        tmp.selection.target_id[0] = '\0';
    }
    if (tmp.selection.active_vault_uuid[0] != '\0' &&
        !registry_find_vault_by_uuid(&tmp, tmp.selection.active_vault_uuid)) {
        tmp.selection.active_vault_uuid[0] = '\0';
    }
    if (tmp.selection.active_vault_uuid[0] == '\0' && tmp.vault_count > 0U) {
        snprintf(tmp.selection.active_vault_uuid, sizeof(tmp.selection.active_vault_uuid),
                 "%s", tmp.vaults[0].uuid);
    }

    /* Transfer journal */
    const char *j_arr = NULL;
    size_t j_len = 0U;
    if (bjson_member(raw, raw_len, "journal", &j_arr, &j_len)) {
        if (j_len < 2U || j_arr[0] != '[') {
            registry_free(&tmp);
            reg_set_err(err_buf, err_cap, "Corrupt journal array in registry");
            return false;
        }
        for (size_t i = 0U; ; i++) {
            const char *el = NULL;
            size_t el_len = 0U;
            if (!bjson_arr_get(j_arr, j_len, i, &el, &el_len)) break;
            if (i >= REGISTRY_MAX_JOURNAL_OPS || el_len < 2U || el[0] != '{') {
                registry_free(&tmp);
                reg_set_err(err_buf, err_cap, "Corrupt journal op in registry");
                return false;
            }
            char *obj = malloc(el_len + 1U);
            if (!obj) { registry_free(&tmp); return false; }
            memcpy(obj, el, el_len);
            obj[el_len] = '\0';

            RegistryJournalOp op;
            memset(&op, 0, sizeof(op));
            bool ok_oid = bjson_get_str_buf(obj, "opId", op.op_id, sizeof(op.op_id));
            bool ok_k = bjson_get_str_buf(obj, "kind", op.kind, sizeof(op.kind));
            bool ok_sv = bjson_get_str_buf(obj, "srcVaultUuid", op.src_vault_uuid, sizeof(op.src_vault_uuid));
            bool ok_dv = bjson_get_str_buf(obj, "dstVaultUuid", op.dst_vault_uuid, sizeof(op.dst_vault_uuid));
            op.created_at = bjson_get_i64(obj, "createdAt", 0);

            if (!ok_oid || !reg_valid_uuid_str(op.op_id) ||
                !ok_k || (strcmp(op.kind, "copy") != 0 && strcmp(op.kind, "move") != 0) ||
                !ok_sv || !reg_valid_uuid_str(op.src_vault_uuid) ||
                !ok_dv || !reg_valid_uuid_str(op.dst_vault_uuid)) {
                free(obj);
                registry_free(&tmp);
                reg_set_err(err_buf, err_cap, "Invalid journal op metadata in registry");
                return false;
            }

            const char *it_arr = NULL;
            size_t it_len = 0U;
            if (!bjson_member(obj, el_len, "items", &it_arr, &it_len) || it_len < 2U || it_arr[0] != '[') {
                free(obj);
                registry_free(&tmp);
                reg_set_err(err_buf, err_cap, "Journal op missing items array");
                return false;
            }
            size_t cnt = 0U;
            const char *probe = NULL;
            size_t plen = 0U;
            while (bjson_arr_get(it_arr, it_len, cnt, &probe, &plen)) {
                cnt++;
                if (cnt > REGISTRY_MAX_JOURNAL_ITEMS) {
                    free(obj);
                    registry_free(&tmp);
                    reg_set_err(err_buf, err_cap, "Journal op exceeds maximum items");
                    return false;
                }
            }
            if (cnt > 0U) {
                op.items = calloc(cnt, sizeof(RegistryJournalItem));
                if (!op.items) {
                    free(obj);
                    registry_free(&tmp);
                    return false;
                }
                op.item_count = cnt;
                for (size_t k = 0U; k < cnt; k++) {
                    const char *iel = NULL;
                    size_t ilen = 0U;
                    (void)bjson_arr_get(it_arr, it_len, k, &iel, &ilen);
                    if (!iel || ilen < 2U || iel[0] != '{') {
                        free(op.items);
                        free(obj);
                        registry_free(&tmp);
                        reg_set_err(err_buf, err_cap, "Corrupt journal item in registry");
                        return false;
                    }
                    char *iobj = malloc(ilen + 1U);
                    if (!iobj) {
                        free(op.items);
                        free(obj);
                        registry_free(&tmp);
                        return false;
                    }
                    memcpy(iobj, iel, ilen);
                    iobj[ilen] = '\0';
                    op.items[k].src_entry_id = bjson_get_i64(iobj, "srcEntryId", 0);
                    (void)bjson_get_str_buf(iobj, "srcUuid", op.items[k].src_uuid, sizeof(op.items[k].src_uuid));
                    op.items[k].dst_entry_id = bjson_get_i64(iobj, "dstEntryId", 0);
                    (void)bjson_get_str_buf(iobj, "dstUuid", op.items[k].dst_uuid, sizeof(op.items[k].dst_uuid));
                    int64_t step = bjson_get_i64(iobj, "step", -1);
                    free(iobj);
                    if (op.items[k].src_entry_id <= 0 ||
                        !reg_valid_uuid_str(op.items[k].src_uuid) ||
                        !reg_valid_uuid_str(op.items[k].dst_uuid) ||
                        step < REGISTRY_XFER_STEP_PENDING || step > REGISTRY_XFER_STEP_COMPLETED) {
                        free(op.items);
                        free(obj);
                        registry_free(&tmp);
                        reg_set_err(err_buf, err_cap, "Invalid journal item values in registry");
                        return false;
                    }
                    op.items[k].step = (int)step;
                }
            }
            free(obj);
            tmp.journal[tmp.journal_count++] = op;
        }
    }

    *out = tmp;
    return true;
}

RegistryStatus registry_load(const char *path,
                             RegistryState *out,
                             char *err_buf,
                             size_t err_cap) {
    if (!out) return REGISTRY_STATUS_IO_ERR;
    memset(out, 0, sizeof(*out));
    char dir[REGISTRY_PATH_MAX];
    char base[REGISTRY_PATH_MAX];
    if (!reg_split_path(path, dir, sizeof(dir), base, sizeof(base))) {
        reg_set_err(err_buf, err_cap, "Invalid registry path");
        return REGISTRY_STATUS_UNSAFE;
    }

    RegistryStatus dir_st = REGISTRY_STATUS_OK;
    int dir_fd = reg_open_dir_secure(dir, false, &dir_st, err_buf, err_cap);
    if (dir_fd < 0) {
        return dir_st;
    }

    int fd = openat(dir_fd, base, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(dir_fd);
    if (fd < 0) {
        if (errno == ENOENT) {
            return REGISTRY_STATUS_NOT_FOUND;
        }
        if (errno == ELOOP) {
            reg_set_err(err_buf, err_cap, "Registry file must not be a symlink");
            return REGISTRY_STATUS_UNSAFE;
        }
        reg_set_err(err_buf, err_cap, "Failed opening registry file");
        return REGISTRY_STATUS_IO_ERR;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        reg_set_err(err_buf, err_cap, "Registry path is not a regular file");
        return REGISTRY_STATUS_UNSAFE;
    }
    if (st.st_uid != geteuid() || (st.st_mode & 0077U) != 0U) {
        close(fd);
        reg_set_err(err_buf, err_cap, "Registry file ownership or 0600 mode invalid");
        return REGISTRY_STATUS_UNSAFE;
    }
    if (st.st_size <= 0 || st.st_size > (off_t)(1024 * 1024)) {
        close(fd);
        reg_set_err(err_buf, err_cap, "Registry file size invalid or corrupt");
        return REGISTRY_STATUS_CORRUPT;
    }

    size_t fsz = (size_t)st.st_size;
    char *buf = malloc(fsz + 1U);
    if (!buf) {
        close(fd);
        reg_set_err(err_buf, err_cap, "Out of memory reading registry");
        return REGISTRY_STATUS_IO_ERR;
    }
    size_t total = 0U;
    while (total < fsz) {
        ssize_t n = read(fd, buf + total, fsz - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            reg_set_err(err_buf, err_cap, "Failed reading registry file");
            return REGISTRY_STATUS_IO_ERR;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    if (total != fsz) {
        free(buf);
        reg_set_err(err_buf, err_cap, "Short read on registry file");
        return REGISTRY_STATUS_CORRUPT;
    }
    buf[total] = '\0';

    bool parsed = reg_parse_json(buf, out, err_buf, err_cap);
    if (parsed) {
        crypto_generichash(out->fingerprint, sizeof(out->fingerprint), (const uint8_t *)buf, total, NULL, 0);
        out->has_fingerprint = true;
    }
    free(buf);
    return parsed ? REGISTRY_STATUS_OK : REGISTRY_STATUS_CORRUPT;
}

RegistryStatus registry_load_or_init(const char *path,
                                     RegistryState *out,
                                     bool *out_created,
                                     char *err_buf,
                                     size_t err_cap) {
    if (out_created) *out_created = false;
    RegistryStatus st = registry_load(path, out, err_buf, err_cap);
    if (st == REGISTRY_STATUS_NOT_FOUND) {
        registry_init_defaults(out);
        if (out_created) *out_created = true;
        return REGISTRY_STATUS_OK;
    }
    return st;
}

static bool reg_serialize_json(const RegistryState *s, BjBuf *b) {
    if (!bj_buf_fmt(b, "{\"version\":%d,\"namespaces\":[", s->version > 0 ? s->version : REGISTRY_VERSION)) {
        return false;
    }
    for (size_t i = 0U; i < s->namespace_count; i++) {
        const RegistryNamespace *ns = &s->namespaces[i];
        if (i > 0U && !bj_buf_ch(b, ',')) return false;
        if (!bj_buf_cstr(b, "{\"id\":") || !bj_buf_json_str(b, ns->id) ||
            !bj_buf_cstr(b, ",\"name\":") || !bj_buf_json_str(b, ns->name) ||
            !bj_buf_cstr(b, ",\"kind\":") || !bj_buf_json_str(b, ns->kind) ||
            !bj_buf_fmt(b, ",\"createdAt\":%lld}", (long long)ns->created_at)) {
            return false;
        }
    }
    if (!bj_buf_cstr(b, "],\"vaults\":[")) return false;
    for (size_t i = 0U; i < s->vault_count; i++) {
        const RegistryVault *v = &s->vaults[i];
        if (i > 0U && !bj_buf_ch(b, ',')) return false;
        if (!bj_buf_cstr(b, "{\"uuid\":") || !bj_buf_json_str(b, v->uuid) ||
            !bj_buf_cstr(b, ",\"namespaceId\":") || !bj_buf_json_str(b, v->namespace_id) ||
            !bj_buf_cstr(b, ",\"path\":") || !bj_buf_json_str(b, v->path) ||
            !bj_buf_fmt(b, ",\"enrolledAt\":%lld}", (long long)v->enrolled_at)) {
            return false;
        }
    }
    if (!bj_buf_cstr(b, "],\"collections\":[")) return false;
    for (size_t i = 0U; i < s->collection_count; i++) {
        const RegistryCollection *c = &s->collections[i];
        if (i > 0U && !bj_buf_ch(b, ',')) return false;
        if (!bj_buf_cstr(b, "{\"id\":") || !bj_buf_json_str(b, c->id) ||
            !bj_buf_cstr(b, ",\"name\":") || !bj_buf_json_str(b, c->name) ||
            !bj_buf_cstr(b, ",\"icon\":") || !bj_buf_json_str(b, c->icon) ||
            !bj_buf_fmt(b, ",\"createdAt\":%lld,\"vaultUuids\":[", (long long)c->created_at)) {
            return false;
        }
        for (size_t k = 0U; k < c->vault_count; k++) {
            if (k > 0U && !bj_buf_ch(b, ',')) return false;
            if (!bj_buf_json_str(b, c->vault_uuids[k])) return false;
        }
        if (!bj_buf_cstr(b, "]}")) return false;
    }
    if (!bj_buf_cstr(b, "],\"selection\":{\"type\":") ||
        !bj_buf_json_str(b, s->selection.type[0] ? s->selection.type : "all") ||
        !bj_buf_cstr(b, ",\"targetId\":") ||
        !bj_buf_json_str(b, s->selection.target_id) ||
        !bj_buf_cstr(b, ",\"activeVaultUuid\":") ||
        !bj_buf_json_str(b, s->selection.active_vault_uuid) ||
        !bj_buf_cstr(b, "},\"journal\":[")) {
        return false;
    }
    for (size_t i = 0U; i < s->journal_count; i++) {
        const RegistryJournalOp *op = &s->journal[i];
        if (i > 0U && !bj_buf_ch(b, ',')) return false;
        if (!bj_buf_cstr(b, "{\"opId\":") || !bj_buf_json_str(b, op->op_id) ||
            !bj_buf_cstr(b, ",\"kind\":") || !bj_buf_json_str(b, op->kind) ||
            !bj_buf_cstr(b, ",\"srcVaultUuid\":") || !bj_buf_json_str(b, op->src_vault_uuid) ||
            !bj_buf_cstr(b, ",\"dstVaultUuid\":") || !bj_buf_json_str(b, op->dst_vault_uuid) ||
            !bj_buf_fmt(b, ",\"createdAt\":%lld,\"items\":[", (long long)op->created_at)) {
            return false;
        }
        for (size_t k = 0U; k < op->item_count; k++) {
            const RegistryJournalItem *it = &op->items[k];
            if (k > 0U && !bj_buf_ch(b, ',')) return false;
            if (!bj_buf_fmt(b, "{\"srcEntryId\":%lld,\"srcUuid\":", (long long)it->src_entry_id) ||
                !bj_buf_json_str(b, it->src_uuid) ||
                !bj_buf_fmt(b, ",\"dstEntryId\":%lld,\"dstUuid\":", (long long)it->dst_entry_id) ||
                !bj_buf_json_str(b, it->dst_uuid) ||
                !bj_buf_fmt(b, ",\"step\":%d}", it->step)) {
                return false;
            }
        }
        if (!bj_buf_cstr(b, "]}")) return false;
    }
    return bj_buf_cstr(b, "]}\n");
}

static bool registry_write_locked(const char *path,
                   const RegistryState *state,
                   char *err_buf,
                   size_t err_cap) {
    if (!state || state->namespace_count == 0U) {
        reg_set_err(err_buf, err_cap, "Invalid registry state");
        return false;
    }
    char dir[REGISTRY_PATH_MAX];
    char base[REGISTRY_PATH_MAX];
    if (!reg_split_path(path, dir, sizeof(dir), base, sizeof(base))) {
        reg_set_err(err_buf, err_cap, "Invalid registry path");
        return false;
    }

    RegistryStatus dir_st = REGISTRY_STATUS_OK;
    int dir_fd = reg_open_dir_secure(dir, true, &dir_st, err_buf, err_cap);
    if (dir_fd < 0) {
        return false;
    }

    /* Check target itself is not a symlink or unsafe before writing */
    struct stat existing_st;
    if (fstatat(dir_fd, base, &existing_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(existing_st.st_mode) || !S_ISREG(existing_st.st_mode) ||
            existing_st.st_uid != geteuid()) {
            close(dir_fd);
            reg_set_err(err_buf, err_cap, "Refusing to overwrite unsafe registry file");
            return false;
        }
    }

    BjBuf buf = {0};
    if (!reg_serialize_json(state, &buf)) {
        bj_buf_free(&buf);
        close(dir_fd);
        reg_set_err(err_buf, err_cap, "Failed serializing registry");
        return false;
    }

    char tmp_name[64];
    uint32_t rnd = randombytes_random();
    snprintf(tmp_name, sizeof(tmp_name), ".reg.tmp.%ld.%08x",
             (long)getpid(), (unsigned)rnd);
    int fd = openat(dir_fd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        bj_buf_free(&buf);
        close(dir_fd);
        reg_set_err(err_buf, err_cap, "Failed creating registry temp file");
        return false;
    }

    size_t written = 0U;
    bool write_ok = true;
    while (written < buf.len) {
        ssize_t n = write(fd, buf.data + written, buf.len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            write_ok = false;
            break;
        }
        written += (size_t)n;
    }
    bj_buf_free(&buf);

    if (write_ok && (fchmod(fd, 0600) != 0 || fsync(fd) != 0)) {
        write_ok = false;
    }
    if (close(fd) != 0) {
        write_ok = false;
    }
    if (!write_ok || renameat(dir_fd, tmp_name, dir_fd, base) != 0) {
        (void)unlinkat(dir_fd, tmp_name, 0);
        close(dir_fd);
        reg_set_err(err_buf, err_cap, "Failed persisting registry atomically");
        return false;
    }
    (void)fsync(dir_fd);
    close(dir_fd);
    return true;
}

/* A separate lock inode survives atomic registry replacement. Reject stale snapshots
 * instead of allowing CLI and web processes to overwrite each other's enrollment/journal. */
bool registry_save(const char *path, RegistryState *state, char *err_buf, size_t err_cap) {
    if (!state) return false;
    char dir[REGISTRY_PATH_MAX], base[REGISTRY_PATH_MAX];
    if (!reg_split_path(path, dir, sizeof(dir), base, sizeof(base))) return false;
    RegistryStatus status;
    int dir_fd = reg_open_dir_secure(dir, true, &status, err_buf, err_cap);
    if (dir_fd < 0) return false;
    int lock_fd = openat(dir_fd, ".lockfast-registry.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    close(dir_fd);
    struct stat lock_st;
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    bool locked = lock_fd >= 0 && fstat(lock_fd, &lock_st) == 0 && S_ISREG(lock_st.st_mode) &&
                  lock_st.st_uid == geteuid() && (lock_st.st_mode & 0077U) == 0U && lock_st.st_nlink == 1;
    if (locked) {
        int rc;
        do { rc = fcntl(lock_fd, F_SETLKW, &lock); } while (rc < 0 && errno == EINTR);
        locked = rc == 0;
    }
    if (!locked) {
        if (lock_fd >= 0) close(lock_fd);
        reg_set_err(err_buf, err_cap, "Cannot lock registry safely");
        return false;
    }
    RegistryState *current = calloc(1, sizeof(*current));
    BjBuf serialized = {0};
    bool ok = false;
    if (current) {
        status = registry_load(path, current, err_buf, err_cap);
        bool matches = status == REGISTRY_STATUS_NOT_FOUND ? !state->has_fingerprint :
                       status == REGISTRY_STATUS_OK && state->has_fingerprint &&
                       sodium_memcmp(current->fingerprint, state->fingerprint, 32) == 0;
        if (!matches) {
            reg_set_err(err_buf, err_cap, "Registry changed or is unavailable; reload before retrying");
        } else if (reg_serialize_json(state, &serialized) &&
                   registry_write_locked(path, state, err_buf, err_cap)) {
            crypto_generichash(state->fingerprint, 32, (const uint8_t *)serialized.data, serialized.len, NULL, 0);
            state->has_fingerprint = true;
            ok = true;
        }
        registry_free(current);
        free(current);
    }
    bj_buf_free(&serialized);
    close(lock_fd);
    return ok;
}

bool registry_reset_corrupt(const char *path,
                            RegistryState *out,
                            char *err_buf,
                            size_t err_cap) {
    if (!path || !out) return false;
    char dir[REGISTRY_PATH_MAX];
    char base[REGISTRY_PATH_MAX];
    if (!reg_split_path(path, dir, sizeof(dir), base, sizeof(base))) {
        reg_set_err(err_buf, err_cap, "Invalid registry path");
        return false;
    }
    RegistryStatus dir_st = REGISTRY_STATUS_OK;
    int dir_fd = reg_open_dir_secure(dir, true, &dir_st, err_buf, err_cap);
    if (dir_fd < 0) return false;

    char bak_name[REGISTRY_PATH_MAX];
    int n = snprintf(bak_name, sizeof(bak_name), "%s.corrupt.%lld", base, (long long)time(NULL));
    if (n > 0 && (size_t)n < sizeof(bak_name)) {
        struct stat st;
        if (fstatat(dir_fd, base, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
            (void)renameat(dir_fd, base, dir_fd, bak_name);
        }
    }
    close(dir_fd);

    registry_free(out);
    registry_init_defaults(out);
    return registry_save(path, out, err_buf, err_cap);
}

const RegistryNamespace *registry_find_namespace(const RegistryState *s, const char *id_or_name) {
    if (!s || !id_or_name || id_or_name[0] == '\0') return NULL;
    for (size_t i = 0U; i < s->namespace_count; i++) {
        if (strcmp(s->namespaces[i].id, id_or_name) == 0 ||
            strcmp(s->namespaces[i].name, id_or_name) == 0) {
            return &s->namespaces[i];
        }
    }
    return NULL;
}

bool registry_create_namespace(RegistryState *s,
                               const char *name,
                               const char *kind,
                               char out_id[REGISTRY_UUID_CAP],
                               char *err_buf,
                               size_t err_cap) {
    if (out_id) out_id[0] = '\0';
    if (!s || s->namespace_count >= REGISTRY_MAX_NAMESPACES) {
        reg_set_err(err_buf, err_cap, "Maximum account namespace count reached");
        return false;
    }
    if (!model_validate_single_line(name, "Namespace name", REGISTRY_NAME_MAX - 1U, true, err_buf, err_cap)) {
        return false;
    }
    const char *use_kind = (kind && kind[0] != '\0') ? kind : "local";
    if (!reg_valid_kind(use_kind)) {
        reg_set_err(err_buf, err_cap, "Namespace kind must be local, work, or enterprise");
        return false;
    }
    for (size_t i = 0U; i < s->namespace_count; i++) {
        if (strcmp(s->namespaces[i].name, name) == 0) {
            reg_set_err(err_buf, err_cap, "A namespace with that name already exists");
            return false;
        }
    }
    RegistryNamespace *ns = &s->namespaces[s->namespace_count++];
    memset(ns, 0, sizeof(*ns));
    model_uuid_v4_str(ns->id);
    snprintf(ns->name, sizeof(ns->name), "%s", name);
    snprintf(ns->kind, sizeof(ns->kind), "%s", use_kind);
    ns->created_at = (int64_t)time(NULL) * INT64_C(1000);
    if (out_id) snprintf(out_id, REGISTRY_UUID_CAP, "%s", ns->id);
    return true;
}

bool registry_rename_namespace(RegistryState *s,
                               const char *id,
                               const char *new_name,
                               const char *new_kind,
                               char *err_buf,
                               size_t err_cap) {
    if (!s || !id || id[0] == '\0') {
        reg_set_err(err_buf, err_cap, "Missing namespace id");
        return false;
    }
    size_t idx = SIZE_MAX;
    for (size_t i = 0U; i < s->namespace_count; i++) {
        if (strcmp(s->namespaces[i].id, id) == 0) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
        reg_set_err(err_buf, err_cap, "Namespace not found");
        return false;
    }
    if (new_name && new_name[0] != '\0') {
        if (!model_validate_single_line(new_name, "Namespace name", REGISTRY_NAME_MAX - 1U, true, err_buf, err_cap)) {
            return false;
        }
        for (size_t i = 0U; i < s->namespace_count; i++) {
            if (i != idx && strcmp(s->namespaces[i].name, new_name) == 0) {
                reg_set_err(err_buf, err_cap, "Namespace name already in use");
                return false;
            }
        }
        snprintf(s->namespaces[idx].name, sizeof(s->namespaces[idx].name), "%s", new_name);
    }
    if (new_kind && new_kind[0] != '\0') {
        if (!reg_valid_kind(new_kind)) {
            reg_set_err(err_buf, err_cap, "Invalid namespace kind");
            return false;
        }
        snprintf(s->namespaces[idx].kind, sizeof(s->namespaces[idx].kind), "%s", new_kind);
    }
    return true;
}

bool registry_delete_namespace(RegistryState *s,
                               const char *id,
                               const char *reassign_ns_id,
                               char *err_buf,
                               size_t err_cap) {
    if (!s || !id || s->namespace_count <= 1U) {
        reg_set_err(err_buf, err_cap, "Cannot delete the last account namespace");
        return false;
    }
    size_t idx = SIZE_MAX;
    for (size_t i = 0U; i < s->namespace_count; i++) {
        if (strcmp(s->namespaces[i].id, id) == 0) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
        reg_set_err(err_buf, err_cap, "Namespace not found");
        return false;
    }
    const char *target_ns = NULL;
    if (reassign_ns_id && reassign_ns_id[0] != '\0') {
        for (size_t i = 0U; i < s->namespace_count; i++) {
            if (i != idx && strcmp(s->namespaces[i].id, reassign_ns_id) == 0) {
                target_ns = s->namespaces[i].id;
                break;
            }
        }
        if (!target_ns) {
            reg_set_err(err_buf, err_cap, "Reassignment namespace not found");
            return false;
        }
    }
    for (size_t v = 0U; v < s->vault_count; v++) {
        if (strcmp(s->vaults[v].namespace_id, id) == 0) {
            if (!target_ns) {
                reg_set_err(err_buf, err_cap, "Namespace still has enrolled vaults");
                return false;
            }
        }
    }
    if (target_ns) {
        for (size_t v = 0U; v < s->vault_count; v++) {
            if (strcmp(s->vaults[v].namespace_id, id) == 0) {
                snprintf(s->vaults[v].namespace_id, sizeof(s->vaults[v].namespace_id), "%s", target_ns);
            }
        }
    }
    for (size_t i = idx; i + 1U < s->namespace_count; i++) {
        s->namespaces[i] = s->namespaces[i + 1U];
    }
    s->namespace_count--;
    memset(&s->namespaces[s->namespace_count], 0, sizeof(s->namespaces[0]));
    return true;
}

const RegistryVault *registry_find_vault_by_uuid(const RegistryState *s, const char *uuid) {
    if (!s || !uuid || uuid[0] == '\0') return NULL;
    for (size_t i = 0U; i < s->vault_count; i++) {
        if (strcmp(s->vaults[i].uuid, uuid) == 0) return &s->vaults[i];
    }
    return NULL;
}

const RegistryVault *registry_find_vault_by_path(const RegistryState *s, const char *path) {
    if (!s || !path || path[0] == '\0') return NULL;
    char canon[REGISTRY_PATH_MAX];
    const char *lookup = registry_canonical_path(path, canon, sizeof(canon), NULL, 0U) ? canon : path;
    for (size_t i = 0U; i < s->vault_count; i++) {
        if (strcmp(s->vaults[i].path, lookup) == 0 || strcmp(s->vaults[i].path, path) == 0) {
            return &s->vaults[i];
        }
    }
    return NULL;
}

bool registry_enroll_vault(RegistryState *s,
                           const char *path,
                           const char *opt_uuid,
                           const char *opt_namespace_id,
                           char out_uuid[REGISTRY_UUID_CAP],
                           bool *out_added,
                           char *err_buf,
                           size_t err_cap) {
    if (out_uuid) out_uuid[0] = '\0';
    if (out_added) *out_added = false;
    if (!s || s->namespace_count == 0U) {
        reg_set_err(err_buf, err_cap, "Registry uninitialized");
        return false;
    }

    char canon[REGISTRY_PATH_MAX];
    if (!registry_canonical_path(path, canon, sizeof(canon), err_buf, err_cap)) {
        return false;
    }

    const RegistryVault *existing = registry_find_vault_by_path(s, canon);
    if (existing) {
        if (out_uuid) snprintf(out_uuid, REGISTRY_UUID_CAP, "%s", existing->uuid);
        return true;
    }
    if (s->vault_count >= REGISTRY_MAX_VAULTS) {
        reg_set_err(err_buf, err_cap, "Maximum enrolled vaults limit reached");
        return false;
    }

    const char *ns_id = s->namespaces[0].id;
    if (opt_namespace_id && opt_namespace_id[0] != '\0') {
        const RegistryNamespace *ns = registry_find_namespace(s, opt_namespace_id);
        if (!ns) {
            reg_set_err(err_buf, err_cap, "Target namespace not found");
            return false;
        }
        ns_id = ns->id;
    }

    char use_uuid[REGISTRY_UUID_CAP];
    uint8_t stored_uuid[16];
    bool has_uuid = false;
    struct stat vault_st;
    if (lstat(canon, &vault_st) == 0) {
        sqlite3 *probe = NULL;
        if (!S_ISREG(vault_st.st_mode) || !db_open(canon, &probe)) {
            reg_set_err(err_buf, err_cap, "Cannot enroll unsafe or invalid vault");
            return false;
        }
        bool valid = db_ext_get_schema_version(probe, NULL, stored_uuid, &has_uuid);
        db_close(probe);
        if (!valid) return false;
    } else if (errno != ENOENT) {
        reg_set_err(err_buf, err_cap, "Cannot inspect vault path");
        return false;
    }
    if (has_uuid) {
        model_uuid_format(stored_uuid, use_uuid);
        if (opt_uuid && opt_uuid[0] && strcmp(opt_uuid, use_uuid)) {
            reg_set_err(err_buf, err_cap, "Enrolled UUID must match vault identity");
            return false;
        }
    } else if (opt_uuid && opt_uuid[0] != '\0') {
        if (!reg_valid_uuid_str(opt_uuid)) {
            reg_set_err(err_buf, err_cap, "Invalid vault UUID");
            return false;
        }
        snprintf(use_uuid, sizeof(use_uuid), "%s", opt_uuid);
    } else {
        model_uuid_v4_str(use_uuid);
    }
    if (registry_find_vault_by_uuid(s, use_uuid)) {
        reg_set_err(err_buf, err_cap, "Vault UUID already enrolled at another path");
        return false;
    }

    RegistryVault *v = &s->vaults[s->vault_count++];
    memset(v, 0, sizeof(*v));
    snprintf(v->uuid, sizeof(v->uuid), "%s", use_uuid);
    snprintf(v->namespace_id, sizeof(v->namespace_id), "%s", ns_id);
    snprintf(v->path, sizeof(v->path), "%s", canon);
    v->enrolled_at = (int64_t)time(NULL) * INT64_C(1000);

    if (s->selection.active_vault_uuid[0] == '\0') {
        snprintf(s->selection.active_vault_uuid, sizeof(s->selection.active_vault_uuid), "%s", v->uuid);
        if (strcmp(s->selection.type, "all") == 0 && s->vault_count == 1U) {
            snprintf(s->selection.type, sizeof(s->selection.type), "vault");
            snprintf(s->selection.target_id, sizeof(s->selection.target_id), "%s", v->uuid);
        }
    }
    if (out_uuid) snprintf(out_uuid, REGISTRY_UUID_CAP, "%s", v->uuid);
    if (out_added) *out_added = true;
    return true;
}

bool registry_assign_vault_namespace(RegistryState *s,
                                     const char *vault_uuid,
                                     const char *namespace_id,
                                     char *err_buf,
                                     size_t err_cap) {
    if (!s || !vault_uuid || !namespace_id) return false;
    const RegistryNamespace *ns = registry_find_namespace(s, namespace_id);
    if (!ns) {
        reg_set_err(err_buf, err_cap, "Namespace not found");
        return false;
    }
    for (size_t i = 0U; i < s->vault_count; i++) {
        if (strcmp(s->vaults[i].uuid, vault_uuid) == 0) {
            snprintf(s->vaults[i].namespace_id, sizeof(s->vaults[i].namespace_id), "%s", ns->id);
            return true;
        }
    }
    reg_set_err(err_buf, err_cap, "Enrolled vault not found");
    return false;
}

bool registry_remove_vault(RegistryState *s,
                           const char *uuid,
                           char *err_buf,
                           size_t err_cap) {
    if (!s || !uuid || uuid[0] == '\0') {
        reg_set_err(err_buf, err_cap, "Missing vault UUID");
        return false;
    }
    size_t idx = SIZE_MAX;
    for (size_t i = 0U; i < s->vault_count; i++) {
        if (strcmp(s->vaults[i].uuid, uuid) == 0) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
        reg_set_err(err_buf, err_cap, "Vault is not enrolled in registry");
        return false;
    }

    for (size_t i = idx; i + 1U < s->vault_count; i++) {
        s->vaults[i] = s->vaults[i + 1U];
    }
    s->vault_count--;
    memset(&s->vaults[s->vault_count], 0, sizeof(s->vaults[0]));

    for (size_t c = 0U; c < s->collection_count; c++) {
        RegistryCollection *col = &s->collections[c];
        size_t w = 0U;
        for (size_t k = 0U; k < col->vault_count; k++) {
            if (strcmp(col->vault_uuids[k], uuid) != 0) {
                if (w != k) {
                    memmove(col->vault_uuids[w], col->vault_uuids[k], REGISTRY_UUID_CAP);
                }
                w++;
            }
        }
        col->vault_count = w;
    }

    if (strcmp(s->selection.active_vault_uuid, uuid) == 0) {
        if (s->vault_count > 0U) {
            snprintf(s->selection.active_vault_uuid, sizeof(s->selection.active_vault_uuid),
                     "%s", s->vaults[0].uuid);
        } else {
            s->selection.active_vault_uuid[0] = '\0';
        }
    }
    if (strcmp(s->selection.type, "vault") == 0 && strcmp(s->selection.target_id, uuid) == 0) {
        if (s->vault_count > 0U) {
            snprintf(s->selection.target_id, sizeof(s->selection.target_id), "%s", s->vaults[0].uuid);
        } else {
            snprintf(s->selection.type, sizeof(s->selection.type), "all");
            s->selection.target_id[0] = '\0';
        }
    }
    return true;
}

const RegistryCollection *registry_find_collection(const RegistryState *s, const char *id) {
    if (!s || !id || id[0] == '\0') return NULL;
    for (size_t i = 0U; i < s->collection_count; i++) {
        if (strcmp(s->collections[i].id, id) == 0) return &s->collections[i];
    }
    return NULL;
}

bool registry_collection_contains(const RegistryCollection *c, const char *vault_uuid) {
    if (!c || !vault_uuid || vault_uuid[0] == '\0') return false;
    for (size_t i = 0U; i < c->vault_count; i++) {
        if (strcmp(c->vault_uuids[i], vault_uuid) == 0) return true;
    }
    return false;
}

bool registry_upsert_collection(RegistryState *s,
                                const char *opt_id,
                                const char *name,
                                const char *icon,
                                const char *const *vault_uuids,
                                size_t vault_count,
                                char out_id[REGISTRY_UUID_CAP],
                                char *err_buf,
                                size_t err_cap) {
    if (out_id) out_id[0] = '\0';
    if (!s) return false;
    if (!model_validate_single_line(name, "Collection name", REGISTRY_NAME_MAX - 1U, true, err_buf, err_cap)) {
        return false;
    }
    const char *use_icon = (icon && icon[0] != '\0') ? icon : "collection";
    if (!model_validate_single_line(use_icon, "Collection icon", REGISTRY_ICON_MAX - 1U, true, err_buf, err_cap)) {
        return false;
    }
    if (vault_count > REGISTRY_MAX_COLL_VAULTS) {
        reg_set_err(err_buf, err_cap, "Too many vaults in collection");
        return false;
    }

    size_t idx = SIZE_MAX;
    if (opt_id && opt_id[0] != '\0') {
        for (size_t i = 0U; i < s->collection_count; i++) {
            if (strcmp(s->collections[i].id, opt_id) == 0) { idx = i; break; }
        }
        if (idx == SIZE_MAX) {
            reg_set_err(err_buf, err_cap, "Collection not found");
            return false;
        }
    } else if (s->collection_count >= REGISTRY_MAX_COLLECTIONS) {
        reg_set_err(err_buf, err_cap, "Maximum collections reached");
        return false;
    }

    RegistryCollection tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (idx != SIZE_MAX) {
        snprintf(tmp.id, sizeof(tmp.id), "%s", s->collections[idx].id);
        tmp.created_at = s->collections[idx].created_at;
    } else {
        model_uuid_v4_str(tmp.id);
        tmp.created_at = (int64_t)time(NULL) * INT64_C(1000);
    }
    snprintf(tmp.name, sizeof(tmp.name), "%s", name);
    snprintf(tmp.icon, sizeof(tmp.icon), "%s", use_icon);

    for (size_t i = 0U; i < vault_count; i++) {
        const char *vu = vault_uuids ? vault_uuids[i] : NULL;
        if (!vu || !registry_find_vault_by_uuid(s, vu)) {
            reg_set_err(err_buf, err_cap, "Collection references unknown vault UUID");
            return false;
        }
        if (!registry_collection_contains(&tmp, vu)) {
            snprintf(tmp.vault_uuids[tmp.vault_count++], REGISTRY_UUID_CAP, "%s", vu);
        }
    }

    if (idx != SIZE_MAX) {
        s->collections[idx] = tmp;
    } else {
        s->collections[s->collection_count++] = tmp;
    }
    if (out_id) snprintf(out_id, REGISTRY_UUID_CAP, "%s", tmp.id);
    return true;
}

bool registry_delete_collection(RegistryState *s,
                                const char *id,
                                char *err_buf,
                                size_t err_cap) {
    if (!s || !id || id[0] == '\0') {
        reg_set_err(err_buf, err_cap, "Missing collection id");
        return false;
    }
    size_t idx = SIZE_MAX;
    for (size_t i = 0U; i < s->collection_count; i++) {
        if (strcmp(s->collections[i].id, id) == 0) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
        reg_set_err(err_buf, err_cap, "Collection not found");
        return false;
    }
    for (size_t i = idx; i + 1U < s->collection_count; i++) {
        s->collections[i] = s->collections[i + 1U];
    }
    s->collection_count--;
    memset(&s->collections[s->collection_count], 0, sizeof(s->collections[0]));

    if (strcmp(s->selection.type, "collection") == 0 && strcmp(s->selection.target_id, id) == 0) {
        snprintf(s->selection.type, sizeof(s->selection.type), "all");
        s->selection.target_id[0] = '\0';
    }
    return true;
}

bool registry_set_selection(RegistryState *s,
                            const char *scope_type,
                            const char *target_id,
                            const char *active_vault_uuid,
                            char *err_buf,
                            size_t err_cap) {
    if (!s || !reg_valid_scope_type(scope_type)) {
        reg_set_err(err_buf, err_cap, "Invalid scope type");
        return false;
    }
    if (strcmp(scope_type, "vault") == 0) {
        if (!target_id || !registry_find_vault_by_uuid(s, target_id)) {
            reg_set_err(err_buf, err_cap, "Selected vault not enrolled");
            return false;
        }
        snprintf(s->selection.type, sizeof(s->selection.type), "vault");
        snprintf(s->selection.target_id, sizeof(s->selection.target_id), "%s", target_id);
        snprintf(s->selection.active_vault_uuid, sizeof(s->selection.active_vault_uuid), "%s", target_id);
    } else if (strcmp(scope_type, "collection") == 0) {
        const RegistryCollection *col = target_id ? registry_find_collection(s, target_id) : NULL;
        if (!col) {
            reg_set_err(err_buf, err_cap, "Selected collection not found");
            return false;
        }
        snprintf(s->selection.type, sizeof(s->selection.type), "collection");
        snprintf(s->selection.target_id, sizeof(s->selection.target_id), "%s", col->id);
    } else {
        snprintf(s->selection.type, sizeof(s->selection.type), "all");
        s->selection.target_id[0] = '\0';
    }
    if (active_vault_uuid && active_vault_uuid[0] != '\0') {
        if (!registry_find_vault_by_uuid(s, active_vault_uuid)) {
            reg_set_err(err_buf, err_cap, "Active vault UUID not enrolled");
            return false;
        }
        snprintf(s->selection.active_vault_uuid, sizeof(s->selection.active_vault_uuid),
                 "%s", active_vault_uuid);
    }
    return true;
}

bool registry_vault_in_scope(const RegistryState *s, const char *vault_uuid) {
    if (!s || !vault_uuid || vault_uuid[0] == '\0') return false;
    if (strcmp(s->selection.type, "all") == 0 || s->selection.type[0] == '\0') {
        return true;
    }
    if (strcmp(s->selection.type, "vault") == 0) {
        return strcmp(s->selection.target_id, vault_uuid) == 0;
    }
    if (strcmp(s->selection.type, "collection") == 0) {
        const RegistryCollection *c = registry_find_collection(s, s->selection.target_id);
        return c ? registry_collection_contains(c, vault_uuid) : false;
    }
    return false;
}

RegistryJournalOp *registry_journal_find(RegistryState *s, const char *op_id) {
    if (!s || !op_id || op_id[0] == '\0') return NULL;
    for (size_t i = 0U; i < s->journal_count; i++) {
        if (strcmp(s->journal[i].op_id, op_id) == 0) return &s->journal[i];
    }
    return NULL;
}

bool registry_journal_begin(RegistryState *s,
                            const char *kind,
                            const char *src_vault_uuid,
                            const char *dst_vault_uuid,
                            const int64_t *src_ids,
                            const char *const *src_uuids,
                            size_t count,
                            char out_op_id[REGISTRY_UUID_CAP],
                            char *err_buf,
                            size_t err_cap) {
    if (out_op_id) out_op_id[0] = '\0';
    if (!s || !kind || (strcmp(kind, "copy") != 0 && strcmp(kind, "move") != 0)) {
        reg_set_err(err_buf, err_cap, "Transfer kind must be copy or move");
        return false;
    }
    if (!src_vault_uuid || !dst_vault_uuid || strcmp(src_vault_uuid, dst_vault_uuid) == 0) {
        reg_set_err(err_buf, err_cap, "Source and destination vaults must differ");
        return false;
    }
    if (!registry_find_vault_by_uuid(s, src_vault_uuid) || !registry_find_vault_by_uuid(s, dst_vault_uuid)) {
        reg_set_err(err_buf, err_cap, "Source and destination vaults must both be enrolled");
        return false;
    }
    if (count == 0U || count > REGISTRY_MAX_JOURNAL_ITEMS || !src_ids || !src_uuids) {
        reg_set_err(err_buf, err_cap, "Invalid item batch for cross-vault transfer");
        return false;
    }
    if (s->journal_count >= REGISTRY_MAX_JOURNAL_OPS) {
        reg_set_err(err_buf, err_cap, "Transfer journal full; resume or discard pending operations");
        return false;
    }

    RegistryJournalItem *items = calloc(count, sizeof(RegistryJournalItem));
    if (!items) {
        reg_set_err(err_buf, err_cap, "Out of memory initializing transfer journal");
        return false;
    }
    for (size_t i = 0U; i < count; i++) {
        if (src_ids[i] <= 0 || !src_uuids[i] || !reg_valid_uuid_str(src_uuids[i])) {
            free(items);
            reg_set_err(err_buf, err_cap, "Invalid source entry identity for transfer");
            return false;
        }
        items[i].src_entry_id = src_ids[i];
        snprintf(items[i].src_uuid, REGISTRY_UUID_CAP, "%s", src_uuids[i]);
        model_uuid_v4_str(items[i].dst_uuid);
        items[i].step = REGISTRY_XFER_STEP_PENDING;
    }

    RegistryJournalOp *op = &s->journal[s->journal_count++];
    memset(op, 0, sizeof(*op));
    model_uuid_v4_str(op->op_id);
    snprintf(op->kind, sizeof(op->kind), "%s", kind);
    snprintf(op->src_vault_uuid, sizeof(op->src_vault_uuid), "%s", src_vault_uuid);
    snprintf(op->dst_vault_uuid, sizeof(op->dst_vault_uuid), "%s", dst_vault_uuid);
    op->created_at = (int64_t)time(NULL) * INT64_C(1000);
    op->item_count = count;
    op->items = items;
    if (out_op_id) snprintf(out_op_id, REGISTRY_UUID_CAP, "%s", op->op_id);
    return true;
}

bool registry_journal_remove(RegistryState *s, const char *op_id) {
    if (!s || !op_id) return false;
    for (size_t i = 0U; i < s->journal_count; i++) {
        if (strcmp(s->journal[i].op_id, op_id) == 0) {
            free(s->journal[i].items);
            s->journal[i].items = NULL;
            for (size_t j = i; j + 1U < s->journal_count; j++) {
                s->journal[j] = s->journal[j + 1U];
            }
            s->journal_count--;
            memset(&s->journal[s->journal_count], 0, sizeof(s->journal[0]));
            return true;
        }
    }
    return false;
}

static bool insert_reencrypted_copy(LockfastSession *src,
                                    LockfastSession *dst,
                                    const RegistryJournalItem *it,
                                    int64_t *out_dst_id,
                                    ServiceStatus *out_status,
                                    char *err_buf,
                                    size_t err_cap) {
    int64_t src_id = 0;
    ServiceStatus resolve_st = SVC_OK;
    if (!service_resolve_item_id(src, it->src_uuid, &src_id, &resolve_st, err_buf, err_cap)) {
        if (out_status) *out_status = resolve_st;
        return false;
    }

    ServiceItemDetail detail;
    memset(&detail, 0, sizeof(detail));
    if (!service_get_item(src, src_id, &detail, out_status, err_buf, err_cap)) {
        return false;
    }

    VaultEntry *copy_e = sodium_malloc(sizeof(VaultEntry));
    if (!copy_e) {
        service_detail_free(&detail);
        if (out_status) *out_status = SVC_ERR;
        reg_set_err(err_buf, err_cap, "Out of memory allocating destination entry");
        return false;
    }
    memcpy(copy_e, &detail.entry, sizeof(*copy_e));
    copy_e->id = 0;

    uint8_t dst_uuid_raw[16];
    if (!model_uuid_parse(it->dst_uuid, dst_uuid_raw)) {
        crypto_wipe(copy_e, sizeof(*copy_e));
        sodium_free(copy_e);
        service_detail_free(&detail);
        if (out_status) *out_status = SVC_ERR;
        reg_set_err(err_buf, err_cap, "Invalid destination UUID in transfer journal");
        return false;
    }

    bool nested = !sqlite3_get_autocommit(dst->db);
    if (sqlite3_exec(dst->db, nested ? "SAVEPOINT xfer_dst;" : "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        crypto_wipe(dst_uuid_raw, sizeof(dst_uuid_raw));
        crypto_wipe(copy_e, sizeof(*copy_e));
        sodium_free(copy_e);
        service_detail_free(&detail);
        if (out_status) *out_status = SVC_ERR;
        reg_set_err(err_buf, err_cap, "Failed starting destination vault transaction");
        return false;
    }

    int64_t new_id = 0;
    bool ok = db_insert_entry_with_identity(
        dst->db,
        dst->dek,
        copy_e,
        dst_uuid_raw,
        detail.created_at[0] ? detail.created_at : NULL,
        &new_id);
    if (ok) {
        const char *meta_j = detail.ext_meta_json ? detail.ext_meta_json : "{}";
        const char *sec_j = detail.ext_sec_json ? detail.ext_sec_json : "{}";
        ok = db_ext_set_entry(dst->db, dst->dek, new_id, meta_j, sec_j);
    }

    if (ok && sqlite3_exec(dst->db, nested ? "RELEASE xfer_dst;" : "COMMIT;", NULL, NULL, NULL) != SQLITE_OK) {
        ok = false;
    }
    if (!ok) {
        (void)sqlite3_exec(dst->db, nested ? "ROLLBACK TO xfer_dst; RELEASE xfer_dst;" : "ROLLBACK;", NULL, NULL, NULL);
        if (out_status) *out_status = SVC_ERR;
        reg_set_err(err_buf, err_cap, "Failed writing re-encrypted item into destination vault");
    } else if (out_dst_id) {
        *out_dst_id = new_id;
    }

    crypto_wipe(dst_uuid_raw, sizeof(dst_uuid_raw));
    crypto_wipe(copy_e, sizeof(*copy_e));
    sodium_free(copy_e);
    service_detail_free(&detail);
    return ok;
}

static bool transfer_details_equal(const ServiceItemDetail *a, const ServiceItemDetail *b) {
    const VaultEntry *x = &a->entry, *y = &b->entry;
    if (strcmp(a->created_at, b->created_at) || strcmp(x->title, y->title) ||
        strcmp(x->username, y->username) || strcmp(x->url, y->url) ||
        strcmp(x->folder, y->folder) || strcmp(x->collection, y->collection) ||
        strcmp(x->password, y->password) || strcmp(x->notes, y->notes) ||
        strcmp(x->totp, y->totp) || x->passkey.present != y->passkey.present ||
        strcmp(a->ext_meta_json ? a->ext_meta_json : "{}", b->ext_meta_json ? b->ext_meta_json : "{}") ||
        strcmp(a->ext_sec_json ? a->ext_sec_json : "{}", b->ext_sec_json ? b->ext_sec_json : "{}")) return false;
    if (x->passkey.present) {
        for (size_t i = 0; i < VAULT_PASSKEY_FIELD_COUNT; i++) {
            size_t offset, cap;
            if (!vault_passkey_field_meta(i, &offset, &cap) ||
                strcmp((const char *)&x->passkey + offset, (const char *)&y->passkey + offset)) return false;
        }
    }
    return true;
}

static bool remove_source_links(sqlite3 *db, const char *uuid) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entry_links'",
                         -1, &stmt, NULL) != SQLITE_OK) return false;
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc == SQLITE_DONE) return true;
    if (rc != SQLITE_ROW) return false;
    uint8_t raw[16];
    if (!model_uuid_parse(uuid, raw)) return false;
    bool ok = sqlite3_prepare_v2(db, "DELETE FROM entry_links WHERE src_uuid=? OR dst_uuid=?",
                                 -1, &stmt, NULL) == SQLITE_OK &&
              sqlite3_bind_blob(stmt, 1, raw, 16, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_bind_blob(stmt, 2, raw, 16, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return ok;
}

/* Hold both databases against writers until comparison and source commit finish.
 * A persisted VERIFIED marker is only a recovery hint: always re-read destination. */
static bool verify_transfer_item(LockfastSession *src, LockfastSession *dst,
                                 const RegistryJournalItem *item, bool remove_source,
                                 bool *deleted, ServiceStatus *status, char *err, size_t err_cap) {
    *deleted = false;
    if (status) *status = SVC_ERR;
    if (sqlite3_exec(src->db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) return false;
    if (sqlite3_exec(dst->db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(src->db, "ROLLBACK", NULL, NULL, NULL);
        return false;
    }
    ServiceItemDetail source = {0}, destination = {0};
    int64_t src_id = 0, dst_id = 0;
    ServiceStatus src_status = SVC_OK;
    bool found = service_resolve_item_id(src, item->src_uuid, &src_id, &src_status, err, err_cap);
    bool ok = service_resolve_item_id(dst, item->dst_uuid, &dst_id, status, err, err_cap) &&
              service_get_item(dst, dst_id, &destination, status, err, err_cap);
    if (ok && found) {
        ok = service_get_item(src, src_id, &source, status, err, err_cap);
        if (ok && !transfer_details_equal(&source, &destination)) {
            if (status) *status = SVC_CONFLICT;
            reg_set_err(err, err_cap, "Transfer contents changed; source preserved for reconciliation");
            ok = false;
        }
        if (ok && remove_source)
            ok = remove_source_links(src->db, item->src_uuid) && db_delete_entry(src->db, src_id, deleted);
    } else if (!found && (src_status != SVC_NOT_FOUND || item->step < REGISTRY_XFER_STEP_VERIFIED)) {
        if (status) *status = src_status;
        ok = false;
    }
    service_detail_free(&source);
    service_detail_free(&destination);
    if (ok) ok = sqlite3_exec(src->db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
    if (!ok) {
        (void)sqlite3_exec(src->db, "ROLLBACK", NULL, NULL, NULL);
        if (status && *status == SVC_OK) *status = SVC_ERR;
    } else if (status) {
        *status = SVC_OK;
    }
    (void)sqlite3_exec(dst->db, "ROLLBACK", NULL, NULL, NULL);
    return ok;
}

static bool session_matches_enrollment(const RegistryState *reg, const char *uuid, LockfastSession *session) {
    const RegistryVault *vault = registry_find_vault_by_uuid(reg, uuid);
    const char *path = sqlite3_db_filename(session->db, "main");
    char canonical[REGISTRY_PATH_MAX];
    uint8_t stored_uuid[16], expected_uuid[16];
    bool has_uuid = false;
    return vault && path && registry_canonical_path(path, canonical, sizeof(canonical), NULL, 0) &&
           strcmp(canonical, vault->path) == 0 &&
           db_ext_get_schema_version(session->db, NULL, stored_uuid, &has_uuid) &&
           (!has_uuid || (model_uuid_parse(uuid, expected_uuid) && sodium_memcmp(stored_uuid, expected_uuid, 16) == 0));
}

bool registry_execute_transfer(RegistryState *reg,
                               const char *reg_path,
                               const char *op_id,
                               LockfastSession *src,
                               LockfastSession *dst,
                               int fault_stop_step,
                               RegistryTransferResult *out_res,
                               ServiceStatus *out_status,
                               char *err_buf,
                               size_t err_cap) {
    if (out_res) {
        memset(out_res, 0, sizeof(*out_res));
        if (op_id) snprintf(out_res->op_id, sizeof(out_res->op_id), "%s", op_id);
    }
    if (!reg || !reg_path || !op_id) {
        if (out_status) *out_status = SVC_INVALID;
        reg_set_err(err_buf, err_cap, "Missing transfer arguments");
        return false;
    }
    if (!src || !src->unlocked || !dst || !dst->unlocked) {
        if (out_status) *out_status = SVC_LOCKED;
        reg_set_err(err_buf, err_cap, "Both source and destination vaults must be unlocked");
        return false;
    }
    if (src->db == dst->db) {
        if (out_status) *out_status = SVC_INVALID;
        reg_set_err(err_buf, err_cap, "Source and destination vaults must differ");
        return false;
    }
    RegistryJournalOp *op = registry_journal_find(reg, op_id);
    if (!op) {
        if (out_status) *out_status = SVC_NOT_FOUND;
        reg_set_err(err_buf, err_cap, "Transfer journal operation not found");
        return false;
    }
    if (!sqlite3_get_autocommit(src->db) || !sqlite3_get_autocommit(dst->db) ||
        !session_matches_enrollment(reg, op->src_vault_uuid, src) ||
        !session_matches_enrollment(reg, op->dst_vault_uuid, dst)) {
        if (out_status) *out_status = SVC_CONFLICT;
        reg_set_err(err_buf, err_cap, "Transfer vault identity mismatch or active transaction");
        return false;
    }
    if (out_res) out_res->total_items = op->item_count;

    bool fault_armed = (fault_stop_step > 0);
    for (size_t i = 0U; i < op->item_count; i++) {
        RegistryJournalItem *it = &op->items[i];
        if (it->step >= REGISTRY_XFER_STEP_COMPLETED) {
            if (out_res) out_res->completed_items++;
            continue;
        }

        if (it->step < REGISTRY_XFER_STEP_VERIFIED) {
            int64_t dst_id = 0;
            ServiceStatus dst_rst = SVC_OK;
            bool exists_in_dst = service_resolve_item_id(dst, it->dst_uuid, &dst_id, &dst_rst, NULL, 0U);
            if (!exists_in_dst) {
                if (dst_rst != SVC_NOT_FOUND) {
                    if (out_status) *out_status = dst_rst;
                    reg_set_err(err_buf, err_cap, "Failed checking destination vault state");
                    return false;
                }
                if (!insert_reencrypted_copy(src, dst, it, &dst_id, out_status, err_buf, err_cap)) {
                    return false;
                }
                it->dst_entry_id = dst_id;
                if (out_res) out_res->copied_items++;
                if (fault_armed && fault_stop_step == 1) {
                    if (out_res) out_res->interrupted_by_fault = true;
                    if (out_status) *out_status = SVC_ERR;
                    reg_set_err(err_buf, err_cap, "Simulated fault after destination commit");
                    return false;
                }
                it->step = REGISTRY_XFER_STEP_COPIED;
                if (!registry_save(reg_path, reg, err_buf, err_cap)) {
                    if (out_status) *out_status = SVC_ERR;
                    return false;
                }
                if (fault_armed && fault_stop_step == 2) {
                    if (out_res) out_res->interrupted_by_fault = true;
                    if (out_status) *out_status = SVC_ERR;
                    reg_set_err(err_buf, err_cap, "Simulated fault after journal COPIED");
                    return false;
                }
            } else {
                it->dst_entry_id = dst_id;
                if (it->step == REGISTRY_XFER_STEP_PENDING) {
                    it->step = REGISTRY_XFER_STEP_COPIED;
                    if (!registry_save(reg_path, reg, err_buf, err_cap)) {
                        if (out_status) *out_status = SVC_ERR;
                        return false;
                    }
                }
            }

            bool deleted = false;
            if (!verify_transfer_item(src, dst, it, false, &deleted, out_status, err_buf, err_cap)) return false;

            it->step = REGISTRY_XFER_STEP_VERIFIED;
            if (!registry_save(reg_path, reg, err_buf, err_cap)) {
                if (out_status) *out_status = SVC_ERR;
                return false;
            }
            if (fault_armed && fault_stop_step == 3) {
                if (out_res) out_res->interrupted_by_fault = true;
                if (out_status) *out_status = SVC_ERR;
                reg_set_err(err_buf, err_cap, "Simulated fault before source cleanup");
                return false;
            }
        }

        if (it->step == REGISTRY_XFER_STEP_VERIFIED) {
            bool deleted = false;
            if (!verify_transfer_item(src, dst, it, strcmp(op->kind, "move") == 0,
                                      &deleted, out_status, err_buf, err_cap)) return false;
            if (deleted && out_res) out_res->deleted_source_items++;
            it->step = REGISTRY_XFER_STEP_COMPLETED;
            if (!registry_save(reg_path, reg, err_buf, err_cap)) {
                if (out_status) *out_status = SVC_ERR;
                return false;
            }
            if (out_res) out_res->completed_items++;
        }
    }

    (void)registry_journal_remove(reg, op_id);
    if (!registry_save(reg_path, reg, err_buf, err_cap)) {
        if (out_status) *out_status = SVC_ERR;
        return false;
    }
    if (out_status) *out_status = SVC_OK;
    return true;
}
