#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE

#include "agent.h"
#include "clipboard.h"
#include "crypto.h"
#include "db.h"
#include "json_mini.h"
#include "model.h"
#include "registry.h"
#include "runtime.h"
#include "service.h"
#include "session.h"
#include "sss.h"
#include "totp.h"
#include "transfer.h"
#include "vault.h"
#include "bridge_json.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SERVE_MAX_ARGS        16
#define SERVE_ARG_CAP         2048U
#define SERVE_MAX_LINES       32
#define SERVE_LINE_CAP        2048U
#define SERVE_DYN_MAX         (256U * 1024U)
#define BRIDGE_DEFAULT_SLOTS  16U
#define BRIDGE_MAX_SLOTS      64U

typedef struct {
    bool            used;
    LockfastSession s;
    char            vault_uuid[REGISTRY_UUID_CAP];
    char            vault_path[1024];
    bool            has_stat;
    dev_t           db_dev;
    ino_t           db_ino;
    bool            agent_cached;
    bool            agent_allowed;
    int             idle_sec;
    int             hard_sec;
    uint64_t        touch_seq;
} BridgeVaultSlot;

typedef struct {
    BridgeVaultSlot slots[BRIDGE_MAX_SLOTS];
    size_t          slot_capacity;
    uint64_t        touch_seq;
    RegistryState   reg;
    char            reg_path[1024];
    RegistryStatus  reg_status;
    char            reg_err[256];
    char            default_vault_dir[1024];
    char            vault_path[1024];
    char            startup_vault_path[1024];
    bool            startup_existed_at_boot;
    char            active_vault_uuid[REGISTRY_UUID_CAP];
    char            evicted_vault_uuid[REGISTRY_UUID_CAP];
    char            sock_path[128];
    bool            no_agent;
    bool            idle_env_override;
    int             idle_sec;
    int             hard_sec;
} BridgeCtx;

static uint64_t monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000) + (uint64_t)(ts.tv_nsec / 1000L);
}

static uint64_t elapsed_us_since(uint64_t start_us) {
    uint64_t now_us = monotonic_us();
    return (now_us >= start_us) ? (now_us - start_us) : 0U;
}

static void print_json_str(const char *s) {
    putchar('"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
            unsigned char c = *p;
            if (c == '"') fputs("\\\"", stdout);
            else if (c == '\\') fputs("\\\\", stdout);
            else if (c == '\b') fputs("\\b", stdout);
            else if (c == '\f') fputs("\\f", stdout);
            else if (c == '\n') fputs("\\n", stdout);
            else if (c == '\r') fputs("\\r", stdout);
            else if (c == '\t') fputs("\\t", stdout);
            else if (c < 0x20U) fprintf(stdout, "\\u%04x", (unsigned)c);
            else putchar((int)c);
        }
    }
    putchar('"');
}

static int json_err_us(const char *msg, uint64_t elapsed_us) {
    fputs("{\"ok\":false,\"error\":", stdout);
    print_json_str(msg);
    printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us);
    fflush(stdout);
    return 1;
}

static int json_err(const char *msg) {
    return json_err_us(msg, 0U);
}

static void free_dyn_lines(char **lines, size_t count) {
    if (!lines) return;
    for (size_t i = 0; i < count; i++) {
        if (lines[i]) {
            crypto_wipe(lines[i], strlen(lines[i]));
            free(lines[i]);
            lines[i] = NULL;
        }
    }
}

static bool read_dyn_line_buf(char **out_line) {
    *out_line = NULL;
    size_t cap = 512U;
    size_t len = 0U;
    char *buf = calloc(cap, 1U);
    if (!buf) return false;

    int ch = EOF;
    bool got_any = false;
    while ((ch = getchar()) != EOF) {
        got_any = true;
        if (ch == '\n') {
            break;
        }
        if (len + 2U >= cap) {
            if (cap >= SERVE_DYN_MAX) {
                while ((ch = getchar()) != '\n' && ch != EOF) {
                }
                crypto_wipe(buf, cap);
                free(buf);
                return false;
            }
            size_t next_cap = cap * 2U;
            if (next_cap > SERVE_DYN_MAX) next_cap = SERVE_DYN_MAX;
            char *next = calloc(next_cap, 1U);
            if (!next) {
                crypto_wipe(buf, cap);
                free(buf);
                return false;
            }
            memcpy(next, buf, len);
            crypto_wipe(buf, cap);
            free(buf);
            buf = next;
            cap = next_cap;
        }
        buf[len++] = (char)ch;
    }

    if (!got_any && ch == EOF) {
        crypto_wipe(buf, cap);
        free(buf);
        return false;
    }
    while (len > 0U && buf[len - 1U] == '\r') {
        buf[--len] = '\0';
    }
    buf[len] = '\0';
    *out_line = buf;
    return true;
}

static bool read_line_buf(char *buf, size_t cap) {
    if (!buf || cap == 0U) return false;
    buf[0] = '\0';
    if (!fgets(buf, (int)cap, stdin)) {
        return false;
    }
    size_t len = strlen(buf);
    bool saw_nl = (len > 0U && buf[len - 1U] == '\n');
    while (len > 0U && (buf[len - 1U] == '\n' || buf[len - 1U] == '\r')) {
        buf[--len] = '\0';
    }
    if (!saw_nl && len == cap - 1U) {
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {
        }
        crypto_wipe(buf, cap);
        return false;
    }
    return true;
}

static bool resolve_vault_and_agent(char *vault_path, size_t v_cap, char *sock_path, size_t s_cap) {
    const char *env_vault = getenv("LOCKFAST_VAULT");
    if (env_vault && env_vault[0] != '\0') {
        if (strlen(env_vault) >= v_cap) return false;
        snprintf(vault_path, v_cap, "%s", env_vault);
    } else if (!db_default_vault_path(vault_path, v_cap)) {
        return false;
    }
    return agent_default_socket_path(sock_path, s_cap);
}

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static void capture_vault_dir(BridgeCtx *ctx, const char *vault_path) {
    ctx->default_vault_dir[0] = '\0';
    if (!vault_path) return;
    const char *slash = strrchr(vault_path, '/');
    if (!slash) {
        snprintf(ctx->default_vault_dir, sizeof(ctx->default_vault_dir), ".");
        return;
    }
    size_t dlen = (size_t)(slash - vault_path);
    if (dlen == 0U) {
        snprintf(ctx->default_vault_dir, sizeof(ctx->default_vault_dir), "/");
        return;
    }
    if (dlen >= sizeof(ctx->default_vault_dir)) dlen = sizeof(ctx->default_vault_dir) - 1U;
    memcpy(ctx->default_vault_dir, vault_path, dlen);
    ctx->default_vault_dir[dlen] = '\0';
    char resolved[PATH_MAX];
    if (realpath(ctx->default_vault_dir, resolved) != NULL &&
        strlen(resolved) < sizeof(ctx->default_vault_dir)) {
        snprintf(ctx->default_vault_dir, sizeof(ctx->default_vault_dir), "%s", resolved);
    }
}

static bool parse_env_nonneg_sec(const char *name, int *out_sec) {
    const char *raw = getenv(name);
    if (!raw || raw[0] == '\0') return false;
    int val = 0;
    if (!vault_parse_nonneg_int(raw, 86400, &val)) return false;
    *out_sec = val;
    return true;
}

static const char *path_basename_c(const char *p);

static bool slot_can_use_agent(const BridgeCtx *ctx, const BridgeVaultSlot *slot) {
    return (ctx && slot && !ctx->no_agent && slot->agent_allowed && ctx->sock_path[0] != '\0');
}

static void slot_sync_prefs_timeout(const BridgeCtx *ctx, BridgeVaultSlot *slot, const char *prefs_json) {
    if (!ctx || !slot || !prefs_json || prefs_json[0] != '{') return;
    slot->agent_allowed = bjson_get_bool(prefs_json, "agentAllowed", true);
    if (!ctx->idle_env_override) {
        int64_t val = bjson_get_i64(prefs_json, "lockTimeoutSec", -1);
        if (val >= 0 && val <= 86400) {
            slot->idle_sec = (int)val;
            session_set_timeout(&slot->s, slot->idle_sec, slot->hard_sec);
        }
    }
}

static void slot_sync_prefs_timeout_from_db(const BridgeCtx *ctx, BridgeVaultSlot *slot) {
    if (!ctx || !slot || !session_is_unlocked(&slot->s)) return;
    bool prev_passive = slot->s.passive_suppress_touch;
    session_set_passive_read(&slot->s, true);
    char *prefs_json = NULL;
    bool has_p = false;
    if (db_ext_get_prefs(slot->s.db, slot->s.dek, &prefs_json, &has_p) && has_p && prefs_json) {
        slot_sync_prefs_timeout(ctx, slot, prefs_json);
    }
    if (prefs_json) {
        crypto_wipe(prefs_json, strlen(prefs_json));
        lockfast_secret_free(prefs_json);
    }
    session_set_passive_read(&slot->s, prev_passive);
}

static void slot_lock(BridgeVaultSlot *slot) {
    if (!slot) return;
    session_lock(&slot->s);
    slot->has_stat = false;
    slot->db_dev = 0;
    slot->db_ino = 0;
    slot->agent_cached = false;
    slot->agent_allowed = true;
}

static void ctx_lock_all(BridgeCtx *ctx, bool wipe_slot_assignments) {
    if (!ctx) return;
    for (size_t i = 0U; i < BRIDGE_MAX_SLOTS; i++) {
        if (ctx->slots[i].used || ctx->slots[i].s.db || ctx->slots[i].s.unlocked) {
            slot_lock(&ctx->slots[i]);
            if (wipe_slot_assignments) {
                memset(&ctx->slots[i], 0, sizeof(ctx->slots[i]));
            }
        }
    }
}

static void ctx_destroy(BridgeCtx *ctx) {
    if (!ctx) return;
    ctx_lock_all(ctx, true);
    registry_free(&ctx->reg);
}

static void ctx_sync_active_paths(BridgeCtx *ctx) {
    if (!ctx) return;
    if (ctx->reg_status == REGISTRY_STATUS_OK && ctx->reg.vault_count > 0U) {
        const char *au = ctx->reg.selection.active_vault_uuid;
        const RegistryVault *rv = (au[0] != '\0') ? registry_find_vault_by_uuid(&ctx->reg, au) : NULL;
        if (!rv && strcmp(ctx->reg.selection.type, "vault") == 0 && ctx->reg.selection.target_id[0] != '\0') {
            rv = registry_find_vault_by_uuid(&ctx->reg, ctx->reg.selection.target_id);
        }
        if (!rv) rv = &ctx->reg.vaults[0];
        snprintf(ctx->active_vault_uuid, sizeof(ctx->active_vault_uuid), "%s", rv->uuid);
        snprintf(ctx->vault_path, sizeof(ctx->vault_path), "%s", rv->path);
        capture_vault_dir(ctx, ctx->vault_path);
    } else {
        ctx->active_vault_uuid[0] = '\0';
        if (ctx->vault_path[0] == '\0') {
            snprintf(ctx->vault_path, sizeof(ctx->vault_path), "%s", ctx->startup_vault_path);
        }
    }
}

static BridgeVaultSlot *ctx_find_slot(BridgeCtx *ctx, const char *vault_uuid, const char *vault_path) {
    if (!ctx) return NULL;
    for (size_t i = 0U; i < ctx->slot_capacity && i < BRIDGE_MAX_SLOTS; i++) {
        BridgeVaultSlot *sl = &ctx->slots[i];
        if (!sl->used) continue;
        if (vault_uuid && vault_uuid[0] != '\0' && strcmp(sl->vault_uuid, vault_uuid) == 0) {
            return sl;
        }
        if (vault_path && vault_path[0] != '\0' && strcmp(sl->vault_path, vault_path) == 0) {
            return sl;
        }
    }
    return NULL;
}

static BridgeVaultSlot *ctx_acquire_slot(BridgeCtx *ctx, const char *vault_uuid, const char *vault_path) {
    if (!ctx || !vault_path || vault_path[0] == '\0') return NULL;
    BridgeVaultSlot *hit = ctx_find_slot(ctx, vault_uuid, vault_path);
    if (hit) {
        if (vault_uuid && vault_uuid[0] != '\0' && hit->vault_uuid[0] == '\0') {
            snprintf(hit->vault_uuid, sizeof(hit->vault_uuid), "%s", vault_uuid);
        }
        snprintf(hit->vault_path, sizeof(hit->vault_path), "%s", vault_path);
        hit->touch_seq = ++ctx->touch_seq;
        return hit;
    }

    size_t cap = ctx->slot_capacity;
    if (cap < 1U || cap > BRIDGE_MAX_SLOTS) cap = BRIDGE_DEFAULT_SLOTS;

    for (size_t i = 0U; i < cap; i++) {
        if (!ctx->slots[i].used) {
            BridgeVaultSlot *sl = &ctx->slots[i];
            memset(sl, 0, sizeof(*sl));
            sl->used = true;
            sl->idle_sec = ctx->idle_sec;
            sl->hard_sec = ctx->hard_sec;
            sl->agent_allowed = true;
            session_init(&sl->s, sl->idle_sec);
            session_set_timeout(&sl->s, sl->idle_sec, sl->hard_sec);
            if (vault_uuid) snprintf(sl->vault_uuid, sizeof(sl->vault_uuid), "%s", vault_uuid);
            snprintf(sl->vault_path, sizeof(sl->vault_path), "%s", vault_path);
            sl->touch_seq = ++ctx->touch_seq;
            return sl;
        }
    }

    /* Evict LRU slot (prefer already-locked slot before evicting an unlocked slot) */
    size_t lru_locked = SIZE_MAX;
    size_t lru_any = 0U;
    for (size_t i = 0U; i < cap; i++) {
        if (!ctx->slots[i].s.unlocked) {
            if (lru_locked == SIZE_MAX || ctx->slots[i].touch_seq < ctx->slots[lru_locked].touch_seq) {
                lru_locked = i;
            }
        }
        if (ctx->slots[i].touch_seq < ctx->slots[lru_any].touch_seq) {
            lru_any = i;
        }
    }
    size_t victim = (lru_locked != SIZE_MAX) ? lru_locked : lru_any;
    BridgeVaultSlot *vslot = &ctx->slots[victim];
    if (vslot->s.unlocked && vslot->vault_uuid[0] != '\0') {
        snprintf(ctx->evicted_vault_uuid, sizeof(ctx->evicted_vault_uuid), "%s", vslot->vault_uuid);
    }
    slot_lock(vslot);
    memset(vslot, 0, sizeof(*vslot));
    vslot->used = true;
    vslot->idle_sec = ctx->idle_sec;
    vslot->hard_sec = ctx->hard_sec;
    vslot->agent_allowed = true;
    session_init(&vslot->s, vslot->idle_sec);
    session_set_timeout(&vslot->s, vslot->idle_sec, vslot->hard_sec);
    if (vault_uuid) snprintf(vslot->vault_uuid, sizeof(vslot->vault_uuid), "%s", vault_uuid);
    snprintf(vslot->vault_path, sizeof(vslot->vault_path), "%s", vault_path);
    vslot->touch_seq = ++ctx->touch_seq;
    return vslot;
}

typedef struct {
    bool        exists;
    bool        initialized;
    bool        has_db_uuid;
    uint8_t     db_uuid[16];
    int         ext_schema_ver;
    int64_t     size;
    const char *state; /* "uninitialized" | "locked" | "unlocked" | "missing" | "offline" | "corrupt" */
} VaultProbeInfo;

static bool probe_sqlite_header(const char *path, int64_t *out_size, const char **out_err_state) {
    struct stat lst;
    if (lstat(path, &lst) != 0) {
        if (errno == ENOENT) *out_err_state = "missing";
        else if (errno == EACCES || errno == EIO || errno == ENOTDIR || errno == ENODEV || errno == ENXIO) {
            *out_err_state = "offline";
        } else {
            *out_err_state = "corrupt";
        }
        return false;
    }
    if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        *out_err_state = "corrupt";
        return false;
    }
    *out_size = (int64_t)lst.st_size;
    if (lst.st_size == 0) {
        *out_err_state = "uninitialized";
        return false;
    }
    if (lst.st_size < 100) {
        *out_err_state = "corrupt";
        return false;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        *out_err_state = (errno == EACCES || errno == EIO) ? "offline" : "corrupt";
        return false;
    }
    char hdr[16];
    ssize_t n = read(fd, hdr, sizeof(hdr));
    close(fd);
    if (n != 16 || memcmp(hdr, "SQLite format 3\000", 16U) != 0) {
        *out_err_state = "corrupt";
        return false;
    }
    return true;
}

/* Passive enumeration must never evict a session retained by another result row. */
static BridgeVaultSlot *ctx_acquire_without_eviction(BridgeCtx *ctx, const char *uuid, const char *path) {
    BridgeVaultSlot *existing = ctx_find_slot(ctx, uuid, path);
    if (existing) return existing;
    for (size_t i = 0; i < ctx->slot_capacity; i++) {
        if (!ctx->slots[i].s.unlocked) return ctx_acquire_slot(ctx, uuid, path);
    }
    return NULL;
}

static bool slot_open_db(BridgeVaultSlot *slot, bool *out_initialized) {
    if (!slot || slot->vault_path[0] == '\0') return false;
    struct stat st;
    if (stat(slot->vault_path, &st) == 0) {
        if (slot->s.db && slot->has_stat &&
            (st.st_dev != slot->db_dev || st.st_ino != slot->db_ino)) {
            slot_lock(slot);
        }
    } else if (slot->s.db) {
        slot_lock(slot);
    }

    if (!slot->s.db) {
        if (!session_open(&slot->s, slot->vault_path, out_initialized)) {
            return false;
        }
        if (stat(slot->vault_path, &st) == 0) {
            slot->has_stat = true;
            slot->db_dev = st.st_dev;
            slot->db_ino = st.st_ino;
        }
        return true;
    }
    return db_is_initialized(slot->s.db, out_initialized);
}

static void slot_checkpoint_passive(BridgeVaultSlot *slot) {
    if (slot && slot->s.db) {
        (void)sqlite3_wal_checkpoint_v2(slot->s.db, NULL, SQLITE_CHECKPOINT_PASSIVE, NULL, NULL);
    }
}

static bool slot_verify_or_unlock_via_agent(BridgeCtx *ctx,
                                            BridgeVaultSlot *slot,
                                            bool touch_activity,
                                            const char **out_err) {
    if (!ctx || !slot) {
        *out_err = "Vault slot unavailable";
        return false;
    }
    slot->touch_seq = ++ctx->touch_seq;

    bool initialized = false;
    if (!slot_open_db(slot, &initialized)) {
        *out_err = "Failed to open vault database";
        return false;
    }
    if (!initialized) {
        slot_lock(slot);
        *out_err = "Vault is not initialized yet";
        return false;
    }

    uint8_t salt[VAULT_SALT_LEN];
    uint8_t vault_id[AGENT_VAULT_ID_LEN];
    bool vid_ok = (session_get_vault_salt(&slot->s, salt) &&
                   agent_compute_vault_id(slot->vault_path, salt, vault_id));
    crypto_wipe(salt, sizeof(salt));

    if (!slot->s.unlocked) {
        if (!slot_can_use_agent(ctx, slot)) {
            crypto_wipe(vault_id, sizeof(vault_id));
            slot_lock(slot);
            *out_err = "Vault is locked (unlock first)";
            return false;
        }
        bool peek_unsupported = false;
        bool peek_ok = vid_ok && agent_peek_vault_ex(ctx->sock_path, vault_id, NULL, &peek_unsupported);
        if (!vid_ok || (!peek_ok && !peek_unsupported) ||
            !session_unlock_via_agent(&slot->s, slot->vault_path, ctx->sock_path)) {
            crypto_wipe(vault_id, sizeof(vault_id));
            slot_lock(slot);
            *out_err = "Vault is locked (unlock first)";
            return false;
        }
        crypto_wipe(vault_id, sizeof(vault_id));
        slot->agent_cached = true;
        slot_sync_prefs_timeout_from_db(ctx, slot);
        if (!slot_can_use_agent(ctx, slot)) {
            (void)session_lock_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
            slot_lock(slot);
            *out_err = "Agent unlock disabled for this vault; enter master password";
            return false;
        }
        if (!touch_activity) {
            session_touch(&slot->s);
        }
        return true;
    }

    if (session_is_expired(&slot->s)) {
        if (slot->agent_cached && vid_ok) {
            (void)agent_lock_vault(ctx->sock_path, vault_id);
        }
        crypto_wipe(vault_id, sizeof(vault_id));
        slot_lock(slot);
        *out_err = "Vault is locked (unlock first)";
        return false;
    }

    if (!vid_ok) {
        crypto_wipe(vault_id, sizeof(vault_id));
        slot_lock(slot);
        *out_err = "Vault is locked (unlock first)";
        return false;
    }
    if (slot->agent_cached) {
        bool peek_unsupported = false;
        if (!agent_peek_vault_ex(ctx->sock_path, vault_id, NULL, &peek_unsupported)) {
            bool recovered = false;
            if (peek_unsupported) {
                uint8_t *tmp_dek = sodium_malloc(VAULT_KEY_LEN);
                if (tmp_dek) {
                    if (agent_get_dek(ctx->sock_path, vault_id, tmp_dek, NULL) &&
                        sodium_memcmp(tmp_dek, slot->s.dek, VAULT_KEY_LEN) == 0) {
                        recovered = true;
                    }
                    crypto_wipe(tmp_dek, VAULT_KEY_LEN);
                    lockfast_secret_free(tmp_dek);
                }
            }
            if (!recovered) {
                crypto_wipe(vault_id, sizeof(vault_id));
                slot_lock(slot);
                *out_err = "Vault is locked (unlock first)";
                return false;
            }
        }
    }

    if (!slot->agent_cached && session_is_expired(&slot->s)) {
        crypto_wipe(vault_id, sizeof(vault_id));
        slot_lock(slot);
        *out_err = "Vault is locked (unlock first)";
        return false;
    }

    if (touch_activity && slot->agent_cached) {
        uint8_t *tmp_dek = sodium_malloc(VAULT_KEY_LEN);
        if (tmp_dek) {
            memset(tmp_dek, 0, VAULT_KEY_LEN);
            if (!agent_get_dek(ctx->sock_path, vault_id, tmp_dek, NULL)) {
                crypto_wipe(tmp_dek, VAULT_KEY_LEN);
                lockfast_secret_free(tmp_dek);
                crypto_wipe(vault_id, sizeof(vault_id));
                slot_lock(slot);
                *out_err = "Vault is locked (unlock first)";
                return false;
            }
            if (sodium_memcmp(tmp_dek, slot->s.dek, VAULT_KEY_LEN) != 0) {
                slot_lock(slot);
                bool init2 = false;
                if (!slot_open_db(slot, &init2) || !init2 || !session_unlock_with_dek(&slot->s, tmp_dek)) {
                    crypto_wipe(tmp_dek, VAULT_KEY_LEN);
                    lockfast_secret_free(tmp_dek);
                    crypto_wipe(vault_id, sizeof(vault_id));
                    slot_lock(slot);
                    *out_err = "Vault key changed; please re-unlock";
                    return false;
                }
                slot->agent_cached = true;
            }
            crypto_wipe(tmp_dek, VAULT_KEY_LEN);
            lockfast_secret_free(tmp_dek);
        }
    }

    crypto_wipe(vault_id, sizeof(vault_id));
    if (touch_activity) {
        session_touch(&slot->s);
    }
    return true;
}

static void ctx_probe_vault_file(const BridgeCtx *ctx,
                                 const char *path,
                                 BridgeVaultSlot *opt_slot,
                                 bool check_agent,
                                 VaultProbeInfo *out) {
    memset(out, 0, sizeof(*out));
    out->state = "missing";
    if (!path || path[0] == '\0') return;

    const char *hdr_err = "missing";
    if (!probe_sqlite_header(path, &out->size, &hdr_err)) {
        if (strcmp(hdr_err, "missing") == 0 && ctx && !ctx->startup_existed_at_boot &&
            strcmp(path, ctx->startup_vault_path) == 0 && strcmp(path, ctx->vault_path) == 0) {
            out->state = "uninitialized";
        } else {
            out->state = hdr_err;
        }
        return;
    }
    out->exists = true;

    sqlite3 *probe_db = NULL;
    bool close_after = false;
    if (opt_slot && opt_slot->s.db && strcmp(opt_slot->vault_path, path) == 0) {
        probe_db = opt_slot->s.db;
    } else {
        if (!db_open(path, &probe_db)) {
            out->state = "corrupt";
            return;
        }
        close_after = true;
    }

    bool init = false;
    if (!db_is_initialized(probe_db, &init)) {
        out->state = "corrupt";
        if (close_after) db_close(probe_db);
        return;
    }
    out->initialized = init;
    if (!init) {
        out->state = "uninitialized";
        if (close_after) db_close(probe_db);
        return;
    }
    (void)db_ext_get_schema_version(probe_db, &out->ext_schema_ver, out->db_uuid, &out->has_db_uuid);
    if (close_after) db_close(probe_db);

    if (opt_slot && opt_slot->s.unlocked) {
        out->state = "unlocked";
        return;
    }
    if (check_agent && opt_slot && slot_can_use_agent(ctx, opt_slot)) {
        const char *dummy = NULL;
        if (slot_verify_or_unlock_via_agent((BridgeCtx *)(uintptr_t)ctx, opt_slot, false, &dummy)) {
            out->state = "unlocked";
            return;
        }
    }
    out->state = "locked";
}

static void derive_fallback_display_name(const char *path, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    const char *base = path_basename_c(path);
    size_t bl = strlen(base);
    if (bl >= cap) bl = cap - 1U;
    if (bl > 0U) memcpy(out, base, bl);
    out[bl] = '\0';
    if (bl > 3U && strcmp(out + bl - 3U, ".db") == 0) {
        out[bl - 3U] = '\0';
    }
}

static void slot_read_display_meta(BridgeVaultSlot *slot,
                                   char *out_name,
                                   size_t name_cap,
                                   char *out_icon,
                                   size_t icon_cap,
                                   char *out_color,
                                   size_t color_cap) {
    if (out_name && name_cap > 0U) out_name[0] = '\0';
    if (out_icon && icon_cap > 0U) out_icon[0] = '\0';
    if (out_color && color_cap > 0U) out_color[0] = '\0';
    if (!slot || !slot->s.unlocked || !slot->s.db) return;

    char *meta = NULL;
    bool present = false;
    if (db_ext_get_vault_meta(slot->s.db, slot->s.dek, &meta, &present) && present && meta) {
        if (out_name && name_cap > 0U) (void)bjson_get_str_buf(meta, "displayName", out_name, name_cap);
        if (out_icon && icon_cap > 0U) (void)bjson_get_str_buf(meta, "icon", out_icon, icon_cap);
        if (out_color && color_cap > 0U) (void)bjson_get_str_buf(meta, "color", out_color, color_cap);
    }
    if (meta) {
        crypto_wipe(meta, strlen(meta));
        lockfast_secret_free(meta);
    }
    if (out_name && name_cap > 0U && out_name[0] == '\0') {
        derive_fallback_display_name(slot->vault_path, out_name, name_cap);
    }
}

static bool slot_write_display_meta(BridgeVaultSlot *slot,
                                    const char *vault_uuid_str,
                                    const char *display_name,
                                    const char *icon,
                                    const char *color) {
    if (!slot || !slot->s.unlocked || !slot->s.db) return false;
    if (display_name && display_name[0] != '\0' &&
        !model_validate_single_line(display_name, "Vault name", REGISTRY_NAME_MAX - 1U, true, NULL, 0U)) {
        return false;
    }

    char *existing = NULL;
    bool present = false;
    (void)db_ext_get_vault_meta(slot->s.db, slot->s.dek, &existing, &present);

    BjBuf patch = {0};
    bool ok = bj_buf_ch(&patch, '{');
    bool first = true;
    if (ok && display_name && display_name[0] != '\0') {
        ok = bj_buf_cstr(&patch, "\"displayName\":") && bj_buf_json_str(&patch, display_name);
        first = false;
    }
    if (ok && icon) {
        if (!first) ok = bj_buf_ch(&patch, ',');
        ok = ok && bj_buf_cstr(&patch, "\"icon\":") && bj_buf_json_str(&patch, icon);
        first = false;
    }
    if (ok && color) {
        if (!first) ok = bj_buf_ch(&patch, ',');
        ok = ok && bj_buf_cstr(&patch, "\"color\":") && bj_buf_json_str(&patch, color);
    }
    ok = ok && bj_buf_ch(&patch, '}');

    char *merged = NULL;
    if (ok) {
        merged = bjson_merge_objects((present && existing && existing[0] == '{') ? existing : "{}", patch.data);
    }
    bj_buf_free(&patch);
    if (existing) {
        crypto_wipe(existing, strlen(existing));
        lockfast_secret_free(existing);
    }
    if (!merged) return false;

    uint8_t uuid_raw[16];
    const uint8_t *use_u = NULL;
    if (vault_uuid_str && model_uuid_parse(vault_uuid_str, uuid_raw)) {
        use_u = uuid_raw;
    }
    bool saved = db_ext_set_vault_meta_with_uuid(slot->s.db, slot->s.dek, use_u, DB_EXT_SCHEMA_V4, merged);
    crypto_wipe(uuid_raw, sizeof(uuid_raw));
    crypto_wipe(merged, strlen(merged));
    free(merged);
    return saved;
}

static void ctx_init(BridgeCtx *ctx, const char *vault_path, const char *sock_path) {
    memset(ctx, 0, sizeof(*ctx));
    const char *env_no_agent = getenv("LOCKFAST_NO_AGENT");
    ctx->no_agent = (env_no_agent != NULL && strcmp(env_no_agent, "1") == 0);
    ctx->idle_sec = AGENT_DEFAULT_IDLE_SEC;
    ctx->hard_sec = AGENT_DEFAULT_MAX_TTL_SEC;
    int env_idle = 0;
    if (parse_env_nonneg_sec("LOCKFAST_WEB_IDLE_LOCK_SEC", &env_idle)) {
        ctx->idle_env_override = true;
        ctx->idle_sec = env_idle;
    }
    int env_hard = 0;
    if (parse_env_nonneg_sec("LOCKFAST_WEB_HARD_TTL_SEC", &env_hard)) {
        ctx->hard_sec = env_hard;
    }
    ctx->slot_capacity = BRIDGE_DEFAULT_SLOTS;
    const char *env_cap = getenv("LOCKFAST_MAX_OPEN_VAULTS");
    if (env_cap && env_cap[0] != '\0') {
        int vcap = 0;
        if (vault_parse_nonneg_int(env_cap, (int)BRIDGE_MAX_SLOTS, &vcap) && vcap >= 1) {
            ctx->slot_capacity = (size_t)vcap;
        }
    }

    snprintf(ctx->startup_vault_path, sizeof(ctx->startup_vault_path), "%s", vault_path);
    snprintf(ctx->vault_path, sizeof(ctx->vault_path), "%s", vault_path);
    snprintf(ctx->sock_path, sizeof(ctx->sock_path), "%s", sock_path);
    capture_vault_dir(ctx, vault_path);

    struct stat sst;
    ctx->startup_existed_at_boot = (lstat(ctx->startup_vault_path, &sst) == 0);

    if (!registry_default_path(ctx->reg_path, sizeof(ctx->reg_path))) {
        ctx->reg_status = REGISTRY_STATUS_IO_ERR;
        snprintf(ctx->reg_err, sizeof(ctx->reg_err), "Cannot resolve registry path");
        return;
    }

    bool created_reg = false;
    ctx->reg_status = registry_load_or_init(ctx->reg_path, &ctx->reg, &created_reg,
                                            ctx->reg_err, sizeof(ctx->reg_err));
    if (ctx->reg_status == REGISTRY_STATUS_OK) {
        char canon_startup[REGISTRY_PATH_MAX];
        const char *enroll_p = registry_canonical_path(ctx->startup_vault_path, canon_startup, sizeof(canon_startup), NULL, 0U)
                                   ? canon_startup
                                   : ctx->startup_vault_path;
        snprintf(ctx->startup_vault_path, sizeof(ctx->startup_vault_path), "%s", enroll_p);
        if (!registry_find_vault_by_path(&ctx->reg, enroll_p)) {
            char existing_uuid[REGISTRY_UUID_CAP] = {0};
            const char *hdr_err = NULL;
            int64_t fsz = 0;
            if (probe_sqlite_header(enroll_p, &fsz, &hdr_err)) {
                sqlite3 *db_chk = NULL;
                if (db_open(enroll_p, &db_chk)) {
                    uint8_t u16[16];
                    bool has_u = false;
                    if (db_ext_get_schema_version(db_chk, NULL, u16, &has_u) && has_u) {
                        model_uuid_format(u16, existing_uuid);
                    }
                    crypto_wipe(u16, sizeof(u16));
                    db_close(db_chk);
                }
            }
            char assigned_uuid[REGISTRY_UUID_CAP] = {0};
            bool added = false;
            if (registry_enroll_vault(&ctx->reg, enroll_p,
                                      existing_uuid[0] ? existing_uuid : NULL,
                                      NULL, assigned_uuid, &added,
                                      ctx->reg_err, sizeof(ctx->reg_err))) {
                if (created_reg || ctx->reg.selection.active_vault_uuid[0] == '\0') {
                    (void)registry_set_selection(&ctx->reg, "vault", assigned_uuid, assigned_uuid, NULL, 0U);
                }
                (void)registry_save(ctx->reg_path, &ctx->reg, ctx->reg_err, sizeof(ctx->reg_err));
            }
        } else if (created_reg) {
            (void)registry_save(ctx->reg_path, &ctx->reg, ctx->reg_err, sizeof(ctx->reg_err));
        }
        ctx_sync_active_paths(ctx);
    }
}

static BridgeVaultSlot *ctx_resolve_target_slot(BridgeCtx *ctx,
                                                const char *opt_vault_uuid,
                                                const char **out_err) {
    if (!ctx) {
        if (out_err) *out_err = "Invalid bridge context";
        return NULL;
    }
    if (opt_vault_uuid && opt_vault_uuid[0] != '\0') {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            if (out_err) *out_err = ctx->reg_err[0] ? ctx->reg_err : "Registry is unreadable";
            return NULL;
        }
        const RegistryVault *rv = registry_find_vault_by_uuid(&ctx->reg, opt_vault_uuid);
        if (!rv) {
            if (out_err) *out_err = "Requested vault is not enrolled";
            return NULL;
        }
        return ctx_acquire_slot(ctx, rv->uuid, rv->path);
    }
    ctx_sync_active_paths(ctx);
    if (ctx->vault_path[0] == '\0') {
        if (out_err) *out_err = "No active vault selected";
        return NULL;
    }
    return ctx_acquire_slot(ctx, ctx->active_vault_uuid, ctx->vault_path);
}

static void ctx_ensure_active_enrolled_uuid(BridgeCtx *ctx, BridgeVaultSlot *slot) {
    if (!ctx || !slot || ctx->reg_status != REGISTRY_STATUS_OK) return;
    if (slot->vault_uuid[0] != '\0') return;
    const RegistryVault *rv = registry_find_vault_by_path(&ctx->reg, slot->vault_path);
    if (rv) {
        snprintf(slot->vault_uuid, sizeof(slot->vault_uuid), "%s", rv->uuid);
        return;
    }
    char out_u[REGISTRY_UUID_CAP] = {0};
    bool added = false;
    if (registry_enroll_vault(&ctx->reg, slot->vault_path, NULL, NULL, out_u, &added, NULL, 0U)) {
        snprintf(slot->vault_uuid, sizeof(slot->vault_uuid), "%s", out_u);
        (void)registry_save(ctx->reg_path, &ctx->reg, NULL, 0U);
        ctx_sync_active_paths(ctx);
    }
}

static bool ascii_ends_with_ci(const char *str, const char *suffix) {
    if (!str || !suffix) return false;
    size_t slen = strlen(str);
    size_t suflen = strlen(suffix);
    if (slen < suflen) return false;
    const char *p = str + (slen - suflen);
    for (size_t i = 0; i < suflen; i++) {
        if (tolower((unsigned char)p[i]) != tolower((unsigned char)suffix[i])) {
            return false;
        }
    }
    return true;
}

static bool url_is_insecure_http(const char *url) {
    if (!url || strncmp(url, "http://", 7) != 0) {
        return false;
    }
    const char *host = url + 7;
    if (strncmp(host, "localhost", 9) == 0 &&
        (host[9] == '\0' || host[9] == ':' || host[9] == '/')) {
        return false;
    }
    if (strncmp(host, "127.0.0.1", 9) == 0 &&
        (host[9] == '\0' || host[9] == ':' || host[9] == '/')) {
        return false;
    }
    if (strncmp(host, "[::1]", 5) == 0 &&
        (host[5] == '\0' || host[5] == ':' || host[5] == '/')) {
        return false;
    }
    return true;
}

static bool query_scalar_count(sqlite3 *db, const char *sql, int64_t *out_val) {
    *out_val = 0;
    if (!db) return false;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }
    bool ok = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        *out_val = (int64_t)sqlite3_column_int64(stmt, 0);
        ok = true;
    }
    sqlite3_finalize(stmt);
    return ok;
}

static void print_passkey_json(const VaultPasskey *pk) {
    if (!pk || !pk->present) {
        fputs("null", stdout);
        return;
    }
    fputs("{\"rpId\":", stdout);
    print_json_str(pk->rp_id);
    fputs(",\"rpName\":", stdout);
    print_json_str(pk->rp_name);
    fputs(",\"userName\":", stdout);
    print_json_str(pk->user_name);
    fputs(",\"userDisplayName\":", stdout);
    print_json_str(pk->user_display_name);
    fputs(",\"keyType\":", stdout);
    print_json_str(pk->key_type);
    fputs(",\"keyAlgorithm\":", stdout);
    print_json_str(pk->key_algorithm);
    fputs(",\"keyCurve\":", stdout);
    print_json_str(pk->key_curve);
    fputs(",\"credentialId\":", stdout);
    print_json_str(pk->credential_id);
    fputs(",\"userHandle\":", stdout);
    print_json_str(pk->user_handle);
    fputs(",\"counter\":", stdout);
    print_json_str(pk->counter);
    fputs(",\"discoverable\":", stdout);
    print_json_str(pk->discoverable);
    fputs(",\"creationDate\":", stdout);
    print_json_str(pk->creation_date);
    putchar('}');
}

static char *bridge_find_sec_field_value(const char *ext_sec, const char *spec) {
    if (!ext_sec || !spec || spec[0] == '\0') return NULL;
    const char *secs = NULL;
    size_t sl = 0U;
    if (!bjson_member(ext_sec, strlen(ext_sec), "sections", &secs, &sl)) return NULL;

    const char *colon = strchr(spec, ':');
    if (colon != NULL) {
        char sbuf[32];
        size_t slen = (size_t)(colon - spec);
        if (slen == 0U || slen >= sizeof(sbuf)) return NULL;
        memcpy(sbuf, spec, slen);
        sbuf[slen] = '\0';
        int si = 0, fi = 0;
        if (!vault_parse_nonneg_int(sbuf, (int)MODEL_SECTIONS_MAX, &si) ||
            !vault_parse_nonneg_int(colon + 1, (int)MODEL_FIELDS_PER_SEC_MAX, &fi)) {
            return NULL;
        }
        const char *sec_el = NULL, *flds = NULL, *fel = NULL, *vp = NULL;
        size_t sel = 0U, fl = 0U, fell = 0U, vl = 0U;
        if (bjson_arr_get(secs, sl, (size_t)si, &sec_el, &sel) &&
            bjson_member(sec_el, sel, "fields", &flds, &fl) &&
            bjson_arr_get(flds, fl, (size_t)fi, &fel, &fell) &&
            bjson_member(fel, fell, "value", &vp, &vl)) {
            return bjson_unquote_alloc(vp, vl);
        }
        return NULL;
    }

    for (size_t s = 0U; s < MODEL_SECTIONS_MAX; s++) {
        const char *sec_el = NULL, *flds = NULL;
        size_t sel = 0U, fl = 0U;
        if (!bjson_arr_get(secs, sl, s, &sec_el, &sel)) break;
        if (!bjson_member(sec_el, sel, "fields", &flds, &fl)) continue;
        for (size_t f = 0U; f < MODEL_FIELDS_PER_SEC_MAX; f++) {
            const char *fel = NULL, *idp = NULL, *vp = NULL;
            size_t fell = 0U, idl = 0U, vl = 0U;
            if (!bjson_arr_get(flds, fl, f, &fel, &fell)) break;
            if (bjson_member(fel, fell, "id", &idp, &idl)) {
                char *fid = bjson_unquote_alloc(idp, idl);
                bool match = (fid && strcmp(fid, spec) == 0);
                if (fid) { crypto_wipe(fid, strlen(fid)); free(fid); }
                if (match && bjson_member(fel, fell, "value", &vp, &vl)) {
                    return bjson_unquote_alloc(vp, vl);
                }
            }
        }
    }
    return NULL;
}

typedef struct {
    int64_t     id;
    bool        has_password;
    size_t      password_len;
    uint32_t    entropy_bits;
    uint32_t    strength_score;
    const char *strength_tier;
    char        reuse_tag[17];
    bool        reused;
    bool        has_totp;
    bool        has_passkey;
    bool        has_notes;
    bool        insecure_http;
    bool        missing_2fa;
    bool        trashed;
    bool        archived;
    bool        is_stale;
    int64_t     age_days;
    char        item_type[24];
    char        vault_uuid[REGISTRY_UUID_CAP];
    char        vault_name[REGISTRY_NAME_MAX];
    char        namespace_id[REGISTRY_UUID_CAP];
} AuditItem;

typedef struct {
    size_t idx;
    char   tag[17];
} AuditSortRow;

static int cmp_audit_sort_row(const void *a, const void *b) {
    const AuditSortRow *sa = (const AuditSortRow *)a;
    const AuditSortRow *sb = (const AuditSortRow *)b;
    int cmp = strcmp(sa->tag, sb->tag);
    if (cmp != 0) return cmp;
    return (sa->idx > sb->idx) - (sa->idx < sb->idx);
}

static int64_t wall_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0 && ts.tv_sec > 0) {
        return (int64_t)ts.tv_sec * INT64_C(1000) + (int64_t)(ts.tv_nsec / 1000000L);
    }
    time_t t = time(NULL);
    return (t > 0) ? ((int64_t)t * INT64_C(1000)) : INT64_C(0);
}

static bool valid_vault_filename(const char *name) {
    if (!name || name[0] == '\0') return false;
    size_t len = strlen(name);
    if (len < 4U || len > 64U) return false;
    if (!isalnum((unsigned char)name[0])) return false;
    if (len < 3U || strcmp(name + len - 3U, ".db") != 0) return false;
    if (strstr(name, "..") != NULL) return false;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) return false;
    }
    return true;
}

static const char *path_basename_c(const char *p) {
    if (!p) return "";
    const char *s = strrchr(p, '/');
    return s ? (s + 1) : p;
}

static size_t ctx_count_unlocked_slots(const BridgeCtx *ctx) {
    size_t cnt = 0U;
    for (size_t i = 0U; i < ctx->slot_capacity && i < BRIDGE_MAX_SLOTS; i++) {
        if (ctx->slots[i].used && ctx->slots[i].s.unlocked) cnt++;
    }
    return cnt;
}

static void emit_registry_collections_and_ns(const BridgeCtx *ctx) {
    fputs(",\"namespaces\":[", stdout);
    for (size_t i = 0U; i < ctx->reg.namespace_count; i++) {
        const RegistryNamespace *ns = &ctx->reg.namespaces[i];
        if (i > 0U) putchar(',');
        fputs("{\"id\":", stdout);
        print_json_str(ns->id);
        fputs(",\"name\":", stdout);
        print_json_str(ns->name);
        fputs(",\"kind\":", stdout);
        print_json_str(ns->kind);
        printf(",\"createdAt\":%" PRId64 "}", ns->created_at);
    }
    fputs("],\"collections\":[", stdout);
    for (size_t i = 0U; i < ctx->reg.collection_count; i++) {
        const RegistryCollection *c = &ctx->reg.collections[i];
        if (i > 0U) putchar(',');
        fputs("{\"id\":", stdout);
        print_json_str(c->id);
        fputs(",\"name\":", stdout);
        print_json_str(c->name);
        fputs(",\"icon\":", stdout);
        print_json_str(c->icon);
        printf(",\"createdAt\":%" PRId64 ",\"vaultUuids\":[", c->created_at);
        for (size_t k = 0U; k < c->vault_count; k++) {
            if (k > 0U) putchar(',');
            print_json_str(c->vault_uuids[k]);
        }
        fputs("]}", stdout);
    }
    fputs("],\"selection\":{\"type\":", stdout);
    print_json_str(ctx->reg.selection.type[0] ? ctx->reg.selection.type : "all");
    fputs(",\"targetId\":", stdout);
    print_json_str(ctx->reg.selection.target_id);
    fputs(",\"activeVaultUuid\":", stdout);
    print_json_str(ctx->reg.selection.active_vault_uuid);
    putchar('}');
}

static void emit_vault_descriptor_json(BridgeCtx *ctx,
                                       const RegistryVault *rv,
                                       bool check_agent,
                                       bool keep_open) {
    BridgeVaultSlot *slot = ctx_find_slot(ctx, rv->uuid, rv->path);
    bool allocated_temp = false;
    if (!slot && check_agent) {
        /* Only open/peek if file exists and slot capacity allows without evicting unlocked peers */
        VaultProbeInfo pre;
        ctx_probe_vault_file(ctx, rv->path, NULL, false, &pre);
        if (strcmp(pre.state, "locked") == 0 && !ctx->no_agent && ctx->sock_path[0] != '\0') {
            uint8_t salt[VAULT_SALT_LEN];
            uint8_t vid[AGENT_VAULT_ID_LEN];
            sqlite3 *tdb = NULL;
            bool peek_hit = false;
            if (db_open(rv->path, &tdb)) {
                if (db_get_vault_salt(tdb, salt) && agent_compute_vault_id(rv->path, salt, vid)) {
                    bool unsup = false;
                    peek_hit = agent_peek_vault_ex(ctx->sock_path, vid, NULL, &unsup);
                }
                crypto_wipe(salt, sizeof(salt));
                crypto_wipe(vid, sizeof(vid));
                db_close(tdb);
            }
            if (peek_hit) {
                slot = ctx_acquire_without_eviction(ctx, rv->uuid, rv->path);
                allocated_temp = true;
            }
        }
    }

    VaultProbeInfo p;
    ctx_probe_vault_file(ctx, rv->path, slot, check_agent, &p);
    bool unlocked = (strcmp(p.state, "unlocked") == 0 && slot && slot->s.unlocked);
    int64_t entry_count = 0;
    char dname[REGISTRY_NAME_MAX] = {0};
    char icon[32] = {0};
    char color[32] = {0};
    if (unlocked) {
        (void)query_scalar_count(slot->s.db, "SELECT COUNT(*) FROM entries;", &entry_count);
        slot_read_display_meta(slot, dname, sizeof(dname), icon, sizeof(icon), color, sizeof(color));
        if (!keep_open) {
            slot_lock(slot);
            if (allocated_temp) memset(slot, 0, sizeof(*slot));
            unlocked = false;
            p.state = "locked";
            dname[0] = '\0';
            entry_count = 0;
        }
    }

    bool is_active = (strcmp(rv->uuid, ctx->active_vault_uuid) == 0);
    bool in_scope = registry_vault_in_scope(&ctx->reg, rv->uuid);
    const char *base = path_basename_c(rv->path);

    fputs("{\"uuid\":", stdout);
    print_json_str(rv->uuid);
    fputs(",\"namespaceId\":", stdout);
    print_json_str(rv->namespace_id);
    fputs(",\"filename\":", stdout);
    print_json_str(base);
    fputs(",\"path\":", stdout);
    print_json_str(rv->path);
    printf(",\"active\":%s,\"inScope\":%s,\"initialized\":%s,\"unlocked\":%s,\"state\":",
           is_active ? "true" : "false",
           in_scope ? "true" : "false",
           p.initialized ? "true" : "false",
           unlocked ? "true" : "false");
    print_json_str(p.state);
    /* Security rule: displayName, icon, color, entryCount stay null/0 while locked! */
    fputs(",\"displayName\":", stdout);
    if (unlocked && dname[0] != '\0') print_json_str(dname);
    else fputs("null", stdout);
    fputs(",\"icon\":", stdout);
    if (unlocked && icon[0] != '\0') print_json_str(icon);
    else fputs("null", stdout);
    fputs(",\"color\":", stdout);
    if (unlocked && color[0] != '\0') print_json_str(color);
    else fputs("null", stdout);
    printf(",\"entryCount\":%" PRId64 ",\"extSchemaVersion\":%d,\"size\":%" PRId64 ",\"enrolledAt\":%" PRId64 "}",
           unlocked ? entry_count : INT64_C(0),
           p.ext_schema_ver,
           p.size,
           rv->enrolled_at);
}

static bool cmd_handle_status(BridgeCtx *ctx, bool keep_open, uint64_t t0) {
    AgentStatusInfo info;
    memset(&info, 0, sizeof(info));
    bool agent_ok = agent_ping(ctx->sock_path, &info);
    ctx_sync_active_paths(ctx);

    BridgeVaultSlot *slot = NULL;
    if (ctx->reg_status == REGISTRY_STATUS_OK && ctx->vault_path[0] != '\0') {
        slot = ctx_acquire_without_eviction(ctx, ctx->active_vault_uuid, ctx->vault_path);
    }

    bool initialized = false;
    bool unlocked = false;
    int ext_schema_ver = 0;
    int64_t entry_count = 0;
    int64_t keyslot_count = 0;
    char *prefs_json = NULL;
    char dname[REGISTRY_NAME_MAX] = {0};
    VaultProbeInfo probe;
    memset(&probe, 0, sizeof(probe));
    probe.state = "missing";

    if (slot) {
        ctx_probe_vault_file(ctx, slot->vault_path, slot, false, &probe);
        initialized = probe.initialized;
        ext_schema_ver = probe.ext_schema_ver;
        if (probe.exists && initialized &&
            (slot->s.unlocked || (slot_can_use_agent(ctx, slot) && agent_ok))) {
            const char *dummy_err = NULL;
            unlocked = slot_verify_or_unlock_via_agent(ctx, slot, false, &dummy_err);
            if (unlocked) {
                (void)query_scalar_count(slot->s.db, "SELECT COUNT(*) FROM entries;", &entry_count);
                (void)query_scalar_count(slot->s.db, "SELECT COUNT(*) FROM keyslots;", &keyslot_count);
                bool has_p = false;
                if (!db_ext_get_prefs(slot->s.db, slot->s.dek, &prefs_json, &has_p)) {
                    prefs_json = NULL;
                } else if (has_p && prefs_json) {
                    slot_sync_prefs_timeout(ctx, slot, prefs_json);
                    if (session_is_expired(&slot->s)) {
                        if (slot->agent_cached) {
                            (void)session_lock_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
                        }
                        slot_lock(slot);
                        unlocked = false;
                        crypto_wipe(prefs_json, strlen(prefs_json));
                        lockfast_secret_free(prefs_json);
                        prefs_json = NULL;
                    }
                }
                if (unlocked) {
                    slot_read_display_meta(slot, dname, sizeof(dname), NULL, 0U, NULL, 0U);
                    probe.state = "unlocked";
                }
            }
        }
        if (!keep_open || !unlocked) {
            slot_lock(slot);
        }
    }

    if (!slot) {
        ctx_probe_vault_file(ctx, ctx->vault_path, NULL, false, &probe);
        initialized = probe.initialized;
        ext_schema_ver = probe.ext_schema_ver;
    }
    size_t unlocked_slots = keep_open ? ctx_count_unlocked_slots(ctx) : 0U;
    bool slot_agent_allowed = slot ? slot->agent_allowed : true;

    printf("{\"ok\":true,\"agentRunning\":%s,\"cachedVaults\":%u,\"agentMaxSlots\":%u,"
           "\"agentIdleTimeoutSec\":%u,\"agentMaxTtlSec\":%u,\"agentPid\":%u,"
           "\"agentAllowed\":%s,\"noAgent\":%s,"
           "\"slotCapacity\":%zu,\"slotsUsed\":%zu,"
           "\"initialized\":%s,\"unlocked\":%s,\"extSchemaVersion\":%d,\"entryCount\":%" PRId64 ","
           "\"keyslotCount\":%" PRId64 ",\"clipboardAvailable\":%s,"
           "\"enrolledCount\":%zu,\"pendingJournalCount\":%zu,\"registryStatus\":",
           agent_ok ? "true" : "false",
           agent_ok ? info.cached_count : 0U,
           agent_ok ? info.max_slots : 0U,
           agent_ok ? info.idle_timeout_sec : 0U,
           agent_ok ? info.max_ttl_sec : 0U,
           agent_ok ? info.daemon_pid : 0U,
           slot_agent_allowed ? "true" : "false",
           ctx->no_agent ? "true" : "false",
           ctx->slot_capacity,
           unlocked_slots,
           initialized ? "true" : "false",
           unlocked ? "true" : "false",
           ext_schema_ver,
           unlocked ? entry_count : INT64_C(0),
           unlocked ? keyslot_count : INT64_C(0),
           clipboard_available() ? "true" : "false",
           ctx->reg.vault_count,
           ctx->reg.journal_count);
    print_json_str(registry_status_str(ctx->reg_status));
    char registry_revision[65];
    sodium_bin2hex(registry_revision, sizeof(registry_revision), ctx->reg.fingerprint, 32);
    fputs(",\"registryRevision\":", stdout);
    print_json_str(registry_revision);
    fputs(",\"registryError\":", stdout);
    print_json_str(ctx->reg_err);
    fputs(",\"vaultState\":", stdout);
    print_json_str(probe.state);
    fputs(",\"version\":", stdout);
    print_json_str(LOCKFAST_VERSION);
    fputs(",\"vaultPath\":", stdout);
    print_json_str(ctx->vault_path);
    fputs(",\"activeVault\":", stdout);
    print_json_str(path_basename_c(ctx->vault_path));
    fputs(",\"activeVaultUuid\":", stdout);
    print_json_str(ctx->active_vault_uuid);
    fputs(",\"evictedVaultUuid\":", stdout);
    print_json_str(ctx->evicted_vault_uuid);
    fputs(",\"displayName\":", stdout);
    if (unlocked && dname[0] != '\0') print_json_str(dname);
    else fputs("null", stdout);
    emit_registry_collections_and_ns(ctx);
    fputs(",\"prefs\":", stdout);
    if (unlocked && prefs_json && bjson_is_valid(prefs_json) && prefs_json[0] == '{') {
        fputs(prefs_json, stdout);
    } else {
        fputs("{}", stdout);
    }
    if (prefs_json) {
        crypto_wipe(prefs_json, strlen(prefs_json));
        lockfast_secret_free(prefs_json);
    }
    printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
    fflush(stdout);
    return true;
}

static void print_json_b64_stream(const uint8_t *buf, size_t len) {
    char b64[4100];
    size_t off = 0U;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > 3072U) chunk = 3072U;
        if (!sodium_bin2base64(b64, sizeof(b64), buf + off, chunk, sodium_base64_VARIANT_ORIGINAL)) {
            break;
        }
        fwrite(b64, 1U, strlen(b64), stdout);
        off += chunk;
    }
    crypto_wipe(b64, sizeof(b64));
}

static bool bridge_eq_ci(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool bridge_extract_vault_flag(int *argc_io, char **argv, char *out_vault, size_t out_cap) {
    if (!out_vault || out_cap == 0U) return false;
    out_vault[0] = '\0';
    if (!argc_io || !argv || *argc_io <= 0) return true;
    int w = 0;
    for (int i = 0; i < *argc_io; i++) {
        if (argv[i] && strncmp(argv[i], "--vault=", 8) == 0) {
            const char *val = argv[i] + 8;
            if (strlen(val) >= out_cap) return false;
            snprintf(out_vault, out_cap, "%s", val);
            continue;
        }
        argv[w++] = argv[i];
    }
    *argc_io = w;
    return true;
}

typedef struct {
    BridgeVaultSlot *slot;
    char             vault_uuid[REGISTRY_UUID_CAP];
    char             vault_name[REGISTRY_NAME_MAX];
    char             namespace_id[REGISTRY_UUID_CAP];
} ScopeSlotMatch;

typedef struct {
    size_t total_in_scope;
    size_t unlocked_count;
    size_t locked_count;
    size_t missing_count;
    size_t offline_count;
    size_t corrupt_count;
} ScopeSummary;

static bool vault_filter_matches_unlocked(BridgeVaultSlot *slot, const char *filter) {
    if (!filter || filter[0] == '\0') return true;
    if (!slot || !slot->s.unlocked) return false;
    size_t flen = strlen(filter);
    if (strlen(slot->vault_uuid) >= flen && strncasecmp(slot->vault_uuid, filter, flen) == 0) {
        return true;
    }
    char dname[REGISTRY_NAME_MAX] = {0};
    slot_read_display_meta(slot, dname, sizeof(dname), NULL, 0U, NULL, 0U);
    if (dname[0] != '\0' && bridge_eq_ci(dname, filter)) {
        return true;
    }
    const char *base = path_basename_c(slot->vault_path);
    if (bridge_eq_ci(base, filter)) return true;
    char stem[128] = {0};
    derive_fallback_display_name(slot->vault_path, stem, sizeof(stem));
    return bridge_eq_ci(stem, filter);
}

static bool ctx_collect_scope_slots(BridgeCtx *ctx,
                                    const char *opt_vault_uuid,
                                    const char *opt_vault_filter,
                                    bool touch_activity,
                                    ScopeSlotMatch *out_matches,
                                    size_t max_matches,
                                    ScopeSummary *out_sum,
                                    char *err_buf,
                                    size_t err_cap) {
    memset(out_sum, 0, sizeof(*out_sum));
    if (ctx->reg_status != REGISTRY_STATUS_OK) {
        snprintf(err_buf, err_cap, "%s", ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe");
        return false;
    }

    if (opt_vault_uuid && opt_vault_uuid[0] != '\0') {
        const RegistryVault *rv = registry_find_vault_by_uuid(&ctx->reg, opt_vault_uuid);
        if (!rv) {
            snprintf(err_buf, err_cap, "Requested vault is not enrolled");
            return false;
        }
        out_sum->total_in_scope = 1U;
        BridgeVaultSlot *sl = ctx_acquire_slot(ctx, rv->uuid, rv->path);
        const char *oerr = "Vault is locked (unlock first)";
        if (!sl || !slot_verify_or_unlock_via_agent(ctx, sl, touch_activity, &oerr)) {
            out_sum->locked_count = 1U;
            snprintf(err_buf, err_cap, "%s", oerr);
            return false;
        }
        out_sum->unlocked_count = 1U;
        if (max_matches > 0U) {
            memset(&out_matches[0], 0, sizeof(out_matches[0]));
            out_matches[0].slot = sl;
            snprintf(out_matches[0].vault_uuid, REGISTRY_UUID_CAP, "%s", rv->uuid);
            snprintf(out_matches[0].namespace_id, REGISTRY_UUID_CAP, "%s", rv->namespace_id);
            slot_read_display_meta(sl, out_matches[0].vault_name, sizeof(out_matches[0].vault_name),
                                   NULL, 0U, NULL, 0U);
        }
        return true;
    }

    if (strcmp(ctx->reg.selection.type, "vault") == 0) {
        const RegistryVault *rv = registry_find_vault_by_uuid(&ctx->reg, ctx->reg.selection.target_id);
        if (!rv) rv = (ctx->reg.vault_count > 0U) ? &ctx->reg.vaults[0] : NULL;
        if (!rv) {
            snprintf(err_buf, err_cap, "No enrolled vaults configured");
            return false;
        }
        out_sum->total_in_scope = 1U;
        VaultProbeInfo probe;
        BridgeVaultSlot *sl = ctx_acquire_slot(ctx, rv->uuid, rv->path);
        ctx_probe_vault_file(ctx, rv->path, sl, false, &probe);
        if (strcmp(probe.state, "missing") == 0) { out_sum->missing_count = 1U; snprintf(err_buf, err_cap, "Vault file not found"); return false; }
        if (strcmp(probe.state, "offline") == 0) { out_sum->offline_count = 1U; snprintf(err_buf, err_cap, "Vault storage is offline"); return false; }
        if (strcmp(probe.state, "corrupt") == 0) { out_sum->corrupt_count = 1U; snprintf(err_buf, err_cap, "Vault file is corrupt"); return false; }
        const char *oerr = "Vault is locked (unlock first)";
        if (!sl || !slot_verify_or_unlock_via_agent(ctx, sl, touch_activity, &oerr)) {
            out_sum->locked_count = 1U;
            snprintf(err_buf, err_cap, "%s", oerr);
            return false;
        }
        if (vault_filter_matches_unlocked(sl, opt_vault_filter)) {
            out_sum->unlocked_count = 1U;
            if (max_matches > 0U) {
                memset(&out_matches[0], 0, sizeof(out_matches[0]));
                out_matches[0].slot = sl;
                snprintf(out_matches[0].vault_uuid, REGISTRY_UUID_CAP, "%s", rv->uuid);
                snprintf(out_matches[0].namespace_id, REGISTRY_UUID_CAP, "%s", rv->namespace_id);
                slot_read_display_meta(sl, out_matches[0].vault_name, sizeof(out_matches[0].vault_name),
                                       NULL, 0U, NULL, 0U);
            }
        }
        return true;
    }

    size_t matched_unlocked = 0U;
    for (size_t i = 0U; i < ctx->reg.vault_count; i++) {
        const RegistryVault *rv = &ctx->reg.vaults[i];
        if (!registry_vault_in_scope(&ctx->reg, rv->uuid)) continue;
        out_sum->total_in_scope++;

        BridgeVaultSlot *sl = ctx_find_slot(ctx, rv->uuid, rv->path);
        VaultProbeInfo probe;
        ctx_probe_vault_file(ctx, rv->path, sl, false, &probe);
        if (strcmp(probe.state, "missing") == 0) { out_sum->missing_count++; continue; }
        if (strcmp(probe.state, "offline") == 0) { out_sum->offline_count++; continue; }
        if (strcmp(probe.state, "corrupt") == 0) { out_sum->corrupt_count++; continue; }
        if (!probe.initialized) { out_sum->locked_count++; continue; }

        bool unlocked = false;
        if (sl && sl->s.unlocked) {
            const char *derr = NULL;
            unlocked = slot_verify_or_unlock_via_agent(ctx, sl, touch_activity, &derr);
        } else if (!ctx->no_agent && ctx->sock_path[0] != '\0') {
            uint8_t salt[VAULT_SALT_LEN], vid[AGENT_VAULT_ID_LEN];
            sqlite3 *tdb = NULL;
            bool peek_hit = false;
            if (db_open(rv->path, &tdb)) {
                if (db_get_vault_salt(tdb, salt) && agent_compute_vault_id(rv->path, salt, vid)) {
                    bool unsup = false;
                    peek_hit = agent_peek_vault_ex(ctx->sock_path, vid, NULL, &unsup);
                }
                crypto_wipe(salt, sizeof(salt));
                crypto_wipe(vid, sizeof(vid));
                db_close(tdb);
            }
            if (peek_hit) {
                sl = ctx_acquire_without_eviction(ctx, rv->uuid, rv->path);
                const char *derr = NULL;
                unlocked = (sl && slot_verify_or_unlock_via_agent(ctx, sl, touch_activity, &derr));
            }
        }
        if (!unlocked || !sl) {
            out_sum->locked_count++;
            continue;
        }
        out_sum->unlocked_count++;
        if (vault_filter_matches_unlocked(sl, opt_vault_filter) && matched_unlocked < max_matches) {
            memset(&out_matches[matched_unlocked], 0, sizeof(out_matches[0]));
            out_matches[matched_unlocked].slot = sl;
            snprintf(out_matches[matched_unlocked].vault_uuid, REGISTRY_UUID_CAP, "%s", rv->uuid);
            snprintf(out_matches[matched_unlocked].namespace_id, REGISTRY_UUID_CAP, "%s", rv->namespace_id);
            slot_read_display_meta(sl, out_matches[matched_unlocked].vault_name,
                                   sizeof(out_matches[0].vault_name), NULL, 0U, NULL, 0U);
            matched_unlocked++;
        }
    }

    if (out_sum->total_in_scope == 0U) {
        return true;
    }
    if (out_sum->unlocked_count == 0U) {
        if (out_sum->corrupt_count > 0U && out_sum->locked_count == 0U) {
            snprintf(err_buf, err_cap, "Vault database in selected scope is corrupt");
        } else if (out_sum->missing_count > 0U && out_sum->locked_count == 0U) {
            snprintf(err_buf, err_cap, "Vault files in selected scope are missing");
        } else {
            snprintf(err_buf, err_cap, "Vault is locked (unlock at least one vault in scope)");
        }
        return false;
    }
    out_sum->unlocked_count = matched_unlocked;
    return true;
}

static void print_scope_summary_json(const ScopeSummary *sum) {
    printf(",\"scopeSummary\":{\"totalVaults\":%zu,\"unlockedVaults\":%zu,\"lockedVaults\":%zu"
           ",\"missingVaults\":%zu,\"offlineVaults\":%zu,\"corruptVaults\":%zu}",
           sum->total_in_scope, sum->unlocked_count, sum->locked_count,
           sum->missing_count, sum->offline_count, sum->corrupt_count);
}

static int cmd_handle_list_multi(BridgeCtx *ctx,
                                 bool serve_mode,
                                 const char *opt_vault_uuid,
                                 int argc,
                                 char **argv,
                                 uint64_t t0) {
    const char *raw_query = (argc >= 1 && argv[0][0] != '\0') ? argv[0] : NULL;
    const char *query = raw_query ? raw_query : "status:all";
    bool is_passive = (argc >= 2 && strcmp(argv[1], "passive") == 0);

    ModelQuery mq;
    model_query_parse(query, &mq);

    ScopeSlotMatch matches[BRIDGE_MAX_SLOTS];
    ScopeSummary sum;
    char err_buf[256] = {0};
    if (!ctx_collect_scope_slots(ctx, opt_vault_uuid,
                                 mq.vault_filter[0] ? mq.vault_filter : NULL,
                                 !is_passive, matches, BRIDGE_MAX_SLOTS, &sum, err_buf, sizeof(err_buf))) {
        return json_err_us(err_buf[0] ? err_buf : "Vault is locked (unlock first)", elapsed_us_since(t0));
    }

    fputs("{\"ok\":true,\"entries\":[", stdout);
    bool first_row = true;
    for (size_t vi = 0U; vi < sum.unlocked_count; vi++) {
        ScopeSlotMatch *m = &matches[vi];
        session_set_passive_read(&m->slot->s, is_passive);
        ServiceItemSummary *items = NULL;
        size_t count = 0U;
        ServiceStatus st = SVC_OK;
        char serr[256] = {0};
        if (!service_list_items(&m->slot->s, query, &items, &count, &st, serr, sizeof(serr))) {
            session_set_passive_read(&m->slot->s, false);
            continue;
        }
        for (size_t i = 0U; i < count; i++) {
            if (!first_row) putchar(',');
            first_row = false;
            printf("{\"id\":%" PRId64 ",\"uuid\":", items[i].base.id);
            print_json_str(items[i].uuid_hex);
            fputs(",\"vaultUuid\":", stdout);
            print_json_str(m->vault_uuid);
            fputs(",\"vaultName\":", stdout);
            print_json_str(m->vault_name);
            fputs(",\"namespaceId\":", stdout);
            print_json_str(m->namespace_id);
            fputs(",\"title\":", stdout);
            print_json_str(items[i].base.title);
            fputs(",\"username\":", stdout);
            print_json_str(items[i].base.username);
            fputs(",\"url\":", stdout);
            print_json_str(items[i].base.url);
            fputs(",\"folder\":", stdout);
            print_json_str(items[i].base.folder);
            fputs(",\"collection\":", stdout);
            print_json_str(items[i].base.collection);
            fputs(",\"revision\":", stdout);
            print_json_str(items[i].revision);
            printf(",\"hasTotp\":%s,\"hasPasskey\":%s",
                   items[i].has_totp ? "true" : "false",
                   items[i].has_passkey ? "true" : "false");
            bridge_emit_ext_meta_members(items[i].ext_meta_json);
            putchar('}');
        }
        service_list_free(items, count);
        session_set_passive_read(&m->slot->s, false);
        if (!serve_mode) slot_lock(m->slot);
    }
    putchar(']');
    print_scope_summary_json(&sum);
    printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
    fflush(stdout);
    return 0;
}

static int cmd_handle_audit_multi(BridgeCtx *ctx,
                                  bool serve_mode,
                                  const char *opt_vault_uuid,
                                  uint64_t t0) {
    ScopeSlotMatch matches[BRIDGE_MAX_SLOTS];
    ScopeSummary sum;
    char err_buf[256] = {0};
    if (!ctx_collect_scope_slots(ctx, opt_vault_uuid, NULL, false,
                                 matches, BRIDGE_MAX_SLOTS, &sum, err_buf, sizeof(err_buf))) {
        return json_err_us(err_buf[0] ? err_buf : "Vault is locked (unlock first)", elapsed_us_since(t0));
    }

    uint8_t *eph_key = sodium_malloc(32U);
    VaultEntry *e = sodium_malloc(sizeof(*e));
    if (!eph_key || !e) {
        lockfast_secret_free(eph_key);
        lockfast_secret_free(e);
        return json_err_us("Out of locked memory", elapsed_us_since(t0));
    }
    randombytes_buf(eph_key, 32U);
    int64_t now_ms = wall_now_ms();

    AuditItem *items = NULL;
    size_t valid_count = 0U, cap_items = 0U;
    size_t trashed_cnt = 0U, archived_cnt = 0U;

    for (size_t vi = 0U; vi < sum.unlocked_count; vi++) {
        ScopeSlotMatch *m = &matches[vi];
        session_set_passive_read(&m->slot->s, true);
        VaultSummary *list = NULL;
        size_t count = 0U;
        if (!session_list_entries(&m->slot->s, NULL, &list, &count)) {
            session_set_passive_read(&m->slot->s, false);
            continue;
        }
        DbExtMetaItem *ext_items = NULL;
        size_t ext_count = 0U;
        if (!session_ext_list_meta(&m->slot->s, &ext_items, &ext_count)) {
            if (list) { crypto_wipe(list, count * sizeof(VaultSummary)); free(list); }
            session_set_passive_read(&m->slot->s, false);
            continue;
        }
        if (valid_count + count > cap_items) {
            size_t next_cap = cap_items ? cap_items : 64U;
            while (next_cap < valid_count + count) next_cap *= 2U;
            AuditItem *grown = realloc(items, next_cap * sizeof(AuditItem));
            if (!grown) {
                db_ext_meta_list_free(ext_items, ext_count);
                if (list) { crypto_wipe(list, count * sizeof(VaultSummary)); free(list); }
                session_set_passive_read(&m->slot->s, false);
                continue;
            }
            items = grown;
            cap_items = next_cap;
        }

        for (size_t i = 0U; i < count; i++) {
            const char *mjson = bridge_bsearch_meta(ext_items, ext_count, list[i].id);
            BridgeExtMeta bm;
            bridge_parse_ext_meta(mjson, &bm);
            if (bm.trashed_at > 0) {
                trashed_cnt++;
                continue;
            }
            memset(e, 0, sizeof(*e));
            if (!session_get_entry(&m->slot->s, list[i].id, e)) continue;

            AuditItem *it = &items[valid_count++];
            memset(it, 0, sizeof(*it));
            it->id = e->id;
            snprintf(it->vault_uuid, sizeof(it->vault_uuid), "%s", m->vault_uuid);
            snprintf(it->vault_name, sizeof(it->vault_name), "%s", m->vault_name);
            snprintf(it->namespace_id, sizeof(it->namespace_id), "%s", m->namespace_id);
            it->archived = bm.archived;
            if (bm.archived) archived_cnt++;
            snprintf(it->item_type, sizeof(it->item_type), "%s", bm.item_type);
            it->has_password = (e->password[0] != '\0');
            it->password_len = strlen(e->password);
            it->has_totp = (e->totp[0] != '\0');
            it->has_passkey = e->passkey.present;
            it->has_notes = (e->notes[0] != '\0');
            it->insecure_http = url_is_insecure_http(e->url);
            it->missing_2fa = (it->has_password && e->url[0] != '\0' && !it->has_totp && !it->has_passkey &&
                               (strcmp(it->item_type, "login") == 0 || strcmp(it->item_type, "bank") == 0));

            int64_t ref_ms = bm.updated_at;
            if (ref_ms <= 0) {
                sqlite3_stmt *cs = NULL;
                if (sqlite3_prepare_v2(m->slot->s.db, "SELECT unixepoch(created_at) FROM entries WHERE id = ?;", -1, &cs, NULL) == SQLITE_OK) {
                    if (sqlite3_bind_int64(cs, 1, (sqlite3_int64)e->id) == SQLITE_OK &&
                        sqlite3_step(cs) == SQLITE_ROW) {
                        int64_t sec = (int64_t)sqlite3_column_int64(cs, 0);
                        if (sec > 0 && sec < INT64_C(4102444800)) ref_ms = sec * INT64_C(1000);
                    }
                    sqlite3_finalize(cs);
                }
            }
            if (ref_ms > 0 && now_ms > ref_ms) {
                it->age_days = (now_ms - ref_ms) / INT64_C(86400000);
                it->is_stale = (it->has_password && it->age_days > INT64_C(365));
            }
            if (it->has_password) {
                model_eval_password_strength(e->password, &it->entropy_bits, &it->strength_score, &it->strength_tier);
                uint8_t tag[8];
                if (crypto_generichash(tag, sizeof(tag),
                                       (const unsigned char *)e->password,
                                       it->password_len,
                                       eph_key, 32U) == 0) {
                    static const char hex[] = "0123456789abcdef";
                    for (size_t b = 0; b < sizeof(tag); b++) {
                        it->reuse_tag[b * 2U] = hex[(tag[b] >> 4) & 0x0FU];
                        it->reuse_tag[b * 2U + 1U] = hex[tag[b] & 0x0FU];
                    }
                    it->reuse_tag[16] = '\0';
                    crypto_wipe(tag, sizeof(tag));
                }
            } else {
                it->entropy_bits = 0U;
                it->strength_score = 0U;
                it->strength_tier = "empty";
            }
            crypto_wipe(e, sizeof(*e));
        }

        db_ext_meta_list_free(ext_items, ext_count);
        if (list) { crypto_wipe(list, count * sizeof(VaultSummary)); free(list); }
        session_set_passive_read(&m->slot->s, false);
        if (!serve_mode) slot_lock(m->slot);
    }

    crypto_wipe(eph_key, 32U);
    lockfast_secret_free(eph_key);
    lockfast_secret_free(e);

    AuditSortRow *sort_rows = valid_count > 0U ? calloc(valid_count, sizeof(AuditSortRow)) : NULL;
    size_t sort_cnt = 0U;
    if (sort_rows) {
        for (size_t i = 0; i < valid_count; i++) {
            if (items[i].has_password && items[i].reuse_tag[0] != '\0') {
                sort_rows[sort_cnt].idx = i;
                snprintf(sort_rows[sort_cnt].tag, sizeof(sort_rows[sort_cnt].tag), "%s", items[i].reuse_tag);
                sort_cnt++;
            }
        }
        if (sort_cnt > 1U) {
            qsort(sort_rows, sort_cnt, sizeof(AuditSortRow), cmp_audit_sort_row);
        }
    }

    size_t weak_cnt = 0, reused_entries = 0, reused_groups = 0, totp_cnt = 0, pk_cnt = 0, http_cnt = 0, miss2fa_cnt = 0, stale_cnt = 0;
    size_t pw_total = 0, active_total = 0;

    size_t s = 0U;
    while (s < sort_cnt) {
        size_t end = s + 1U;
        while (end < sort_cnt && strcmp(sort_rows[s].tag, sort_rows[end].tag) == 0) end++;
        if (end - s > 1U) {
            bool any_active = false;
            for (size_t k = s; k < end; k++) {
                size_t idx = sort_rows[k].idx;
                items[idx].reused = true;
                if (!items[idx].archived) { reused_entries++; any_active = true; }
            }
            if (any_active) reused_groups++;
        }
        s = end;
    }
    free(sort_rows);

    for (size_t i = 0; i < valid_count; i++) {
        if (!items[i].archived) {
            active_total++;
            if (items[i].has_password) {
                pw_total++;
                if (items[i].strength_score < 60U) weak_cnt++;
                if (items[i].is_stale) stale_cnt++;
            }
            if (items[i].insecure_http) http_cnt++;
            if (items[i].missing_2fa) miss2fa_cnt++;
        }
        if (items[i].has_totp) totp_cnt++;
        if (items[i].has_passkey) pk_cnt++;
    }

    int32_t health = 100;
    if (pw_total > 0) {
        int32_t weak_pen = (int32_t)((weak_cnt * 40U) / pw_total);
        int32_t reuse_pen = (int32_t)((reused_entries * 40U) / pw_total);
        int32_t http_pen = (int32_t)(http_cnt > 0 ? (http_cnt * 10U) / (active_total ? active_total : 1U) + 4U : 0U);
        int32_t mfa_pen = (int32_t)((miss2fa_cnt * 12U) / (active_total ? active_total : 1U));
        int32_t stale_pen = (int32_t)((stale_cnt * 8U) / pw_total);
        health -= (weak_pen + reuse_pen + http_pen + mfa_pen + stale_pen);
        if (health < 0) health = 0;
    }

    printf("{\"ok\":true,\"summary\":{\"total\":%zu,\"activeTotal\":%zu,\"archivedCount\":%zu,\"trashedCount\":%zu"
           ",\"passwordTotal\":%zu,\"healthScore\":%" PRId32
           ",\"weakCount\":%zu,\"reusedEntryCount\":%zu,\"reusedGroupCount\":%zu,\"staleCount\":%zu"
           ",\"totpCount\":%zu,\"passkeyCount\":%zu,\"insecureUrlCount\":%zu,\"missing2faCount\":%zu}",
           valid_count, active_total, archived_cnt, trashed_cnt, pw_total, health, weak_cnt,
           reused_entries, reused_groups, stale_cnt, totp_cnt, pk_cnt, http_cnt, miss2fa_cnt);
    print_scope_summary_json(&sum);
    fputs(",\"items\":[", stdout);
    for (size_t i = 0; i < valid_count; i++) {
        if (i > 0) putchar(',');
        printf("{\"id\":%" PRId64 ",\"vaultUuid\":", items[i].id);
        print_json_str(items[i].vault_uuid);
        fputs(",\"vaultName\":", stdout);
        print_json_str(items[i].vault_name);
        fputs(",\"namespaceId\":", stdout);
        print_json_str(items[i].namespace_id);
        fputs(",\"itemType\":", stdout);
        print_json_str(items[i].item_type);
        printf(",\"archived\":%s,\"hasPassword\":%s,\"passwordLen\":%zu,\"entropyBits\":%u"
               ",\"strengthScore\":%u,\"strengthTier\":",
               items[i].archived ? "true" : "false",
               items[i].has_password ? "true" : "false",
               items[i].password_len,
               items[i].entropy_bits,
               items[i].strength_score);
        print_json_str(items[i].strength_tier);
        fputs(",\"reuseTag\":", stdout);
        print_json_str(items[i].reused ? items[i].reuse_tag : "");
        printf(",\"reused\":%s,\"isStale\":%s,\"ageDays\":%" PRId64
               ",\"hasTotp\":%s,\"hasPasskey\":%s,\"hasNotes\":%s"
               ",\"insecureHttp\":%s,\"missingTwoFactor\":%s}",
               items[i].reused ? "true" : "false",
               items[i].is_stale ? "true" : "false",
               items[i].age_days,
               items[i].has_totp ? "true" : "false",
               items[i].has_passkey ? "true" : "false",
               items[i].has_notes ? "true" : "false",
               items[i].insecure_http ? "true" : "false",
               items[i].missing_2fa ? "true" : "false");
    }
    printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
    fflush(stdout);
    free(items);
    return 0;
}

static int cmd_handle_totp_all_multi(BridgeCtx *ctx,
                                     bool serve_mode,
                                     const char *opt_vault_uuid,
                                     uint64_t t0) {
    ScopeSlotMatch matches[BRIDGE_MAX_SLOTS];
    ScopeSummary sum;
    char err_buf[256] = {0};
    if (!ctx_collect_scope_slots(ctx, opt_vault_uuid, NULL, false,
                                 matches, BRIDGE_MAX_SLOTS, &sum, err_buf, sizeof(err_buf))) {
        return json_err_us(err_buf[0] ? err_buf : "Vault is locked (unlock first)", elapsed_us_since(t0));
    }

    VaultEntry *e = sodium_malloc(sizeof(*e));
    if (!e) return json_err_us("Out of locked memory", elapsed_us_since(t0));

    fputs("{\"ok\":true,\"items\":[", stdout);
    bool first = true;
    time_t now = time(NULL);

    for (size_t vi = 0U; vi < sum.unlocked_count; vi++) {
        ScopeSlotMatch *m = &matches[vi];
        session_set_passive_read(&m->slot->s, true);
        VaultSummary *list = NULL;
        size_t count = 0U;
        if (!session_list_entries(&m->slot->s, NULL, &list, &count)) {
            session_set_passive_read(&m->slot->s, false);
            continue;
        }
        DbExtMetaItem *ext_items = NULL;
        size_t ext_count = 0U;
        if (!session_ext_list_meta(&m->slot->s, &ext_items, &ext_count)) {
            if (list) { crypto_wipe(list, count * sizeof(VaultSummary)); free(list); }
            session_set_passive_read(&m->slot->s, false);
            continue;
        }
        for (size_t i = 0; i < count; i++) {
            const char *mjson = bridge_bsearch_meta(ext_items, ext_count, list[i].id);
            BridgeExtMeta bm;
            bridge_parse_ext_meta(mjson, &bm);
            if (bm.trashed_at > 0) continue;

            memset(e, 0, sizeof(*e));
            if (!session_get_entry(&m->slot->s, list[i].id, e)) continue;
            if (e->totp[0] != '\0') {
                char code[16] = {0};
                uint32_t rem = 0U, period = 30U, digits = 6U;
                if (now >= 0 && totp_generate_ex(e->totp, (int64_t)now, code, sizeof(code), &rem, &period, &digits)) {
                    if (!first) putchar(',');
                    first = false;
                    printf("{\"id\":%" PRId64 ",\"vaultUuid\":", e->id);
                    print_json_str(m->vault_uuid);
                    fputs(",\"vaultName\":", stdout);
                    print_json_str(m->vault_name);
                    fputs(",\"namespaceId\":", stdout);
                    print_json_str(m->namespace_id);
                    fputs(",\"title\":", stdout);
                    print_json_str(e->title);
                    fputs(",\"username\":", stdout);
                    print_json_str(e->username);
                    fputs(",\"url\":", stdout);
                    print_json_str(e->url);
                    fputs(",\"folder\":", stdout);
                    print_json_str(e->folder);
                    fputs(",\"collection\":", stdout);
                    print_json_str(e->collection);
                    printf(",\"favorite\":%s,\"archived\":%s,\"totpCode\":",
                           bm.favorite ? "true" : "false",
                           bm.archived ? "true" : "false");
                    print_json_str(code);
                    printf(",\"totpRemainingSec\":%u,\"totpPeriodSec\":%u,\"totpDigits\":%u}",
                           rem, period, digits);
                }
                crypto_wipe(code, sizeof(code));
            }
            crypto_wipe(e, sizeof(*e));
        }
        db_ext_meta_list_free(ext_items, ext_count);
        if (list) { crypto_wipe(list, count * sizeof(VaultSummary)); free(list); }
        session_set_passive_read(&m->slot->s, false);
        if (!serve_mode) slot_lock(m->slot);
    }
    putchar(']');
    print_scope_summary_json(&sum);
    printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
    fflush(stdout);
    lockfast_secret_free(e);
    return 0;
}

static int dispatch_command_ex(BridgeCtx *ctx,
                               bool serve_mode,
                               const char *cmd,
                               int argc,
                               char **argv,
                               int line_count,
                               char **lines,
                               const uint8_t *blob_buf,
                               size_t blob_len) {
    uint64_t t0 = monotonic_us();
    /* Another client may have changed enrollment or scope since this worker started. */
    if (ctx->reg_status == REGISTRY_STATUS_OK && strcmp(cmd, "schema") != 0 &&
        strcmp(cmd, "lock") != 0 && strcmp(cmd, "quit") != 0 && strcmp(cmd, "registry-reset") != 0) {
        RegistryState *latest = calloc(1, sizeof(*latest));
        if (!latest) return json_err_us("Out of memory checking registry", elapsed_us_since(t0));
        RegistryStatus read_status = registry_load(ctx->reg_path, latest, ctx->reg_err, sizeof(ctx->reg_err));
        bool changed = read_status != REGISTRY_STATUS_OK ||
                       sodium_memcmp(latest->fingerprint, ctx->reg.fingerprint, 32) != 0;
        if (read_status == REGISTRY_STATUS_OK || strcmp(cmd, "status") == 0) {
            if (changed) ctx_lock_all(ctx, true);
            registry_free(&ctx->reg);
            ctx->reg = *latest;
            memset(latest, 0, sizeof(*latest));
            ctx->reg_status = read_status;
            ctx_sync_active_paths(ctx);
        }
        registry_free(latest);
        free(latest);
        if (changed && strcmp(cmd, "status") != 0) {
            fputs("{\"ok\":false,\"contextChanged\":true,\"error\":\"Registry changed; refresh vault state\"}\n", stdout);
            fflush(stdout);
            return 1;
        }
    }

    char target_vault_uuid[REGISTRY_UUID_CAP] = {0};
    if (!bridge_extract_vault_flag(&argc, argv, target_vault_uuid, sizeof(target_vault_uuid))) {
        return json_err_us("Invalid --vault selector", elapsed_us_since(t0));
    }

    if (strcmp(cmd, "status") == 0) {
        cmd_handle_status(ctx, serve_mode, t0);
        return 0;
    }

    if (strcmp(cmd, "schema") == 0) {
        fputs("{\"ok\":true,\"schema\":", stdout);
        if (!model_emit_schema_json(stdout)) {
            return json_err_us("Failed emitting canonical schema", elapsed_us_since(t0));
        }
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "lock") == 0) {
        ctx_lock_all(ctx, false);
        bool ok = agent_lock_all(ctx->sock_path);
        printf("{\"ok\":%s,\"elapsedUs\":%" PRIu64 "}\n", ok ? "true" : "false", elapsed_us_since(t0));
        fflush(stdout);
        return ok ? 0 : 1;
    }

    if (strcmp(cmd, "clear-clipboard") == 0) {
        clipboard_reap_cleaner(true);
        (void)clipboard_copy_secret("");
        clipboard_reap_cleaner(true);
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "gen") == 0) {
        int len = 24;
        if (argc >= 1 && !vault_parse_nonneg_int(argv[0], 128, &len)) {
            return json_err_us("Invalid length (8..128)", elapsed_us_since(t0));
        }
        if (len < 8 || len > 128) {
            return json_err_us("Length must be 8..128", elapsed_us_since(t0));
        }
        bool do_copy = (argc >= 2 && strcmp(argv[1], "copy") == 0);
        char *pw = sodium_malloc((size_t)len + 1U);
        if (!pw) return json_err_us("Out of locked memory", elapsed_us_since(t0));
        ModelGenOptions opt;
        model_gen_options_default(&opt);
        opt.length = len;
        uint32_t ent = 0, score = 0;
        const char *tier = "strong";
        if (!model_generate_secret(&opt, pw, (size_t)len + 1U, &ent)) {
            crypto_wipe(pw, (size_t)len + 1U);
            lockfast_secret_free(pw);
            return json_err_us("Failed generating password", elapsed_us_since(t0));
        }
        uint32_t eval_ent = 0U;
        model_eval_password_strength(pw, &eval_ent, &score, &tier);
        if (ent == 0U) ent = eval_ent;

        if (do_copy) {
            bool copied = clipboard_copy_secret(pw);
            crypto_wipe(pw, (size_t)len + 1U);
            lockfast_secret_free(pw);
            if (!copied) return json_err_us("Clipboard unavailable", elapsed_us_since(t0));
            printf("{\"ok\":true,\"entropyBits\":%u,\"elapsedUs\":%" PRIu64 "}\n",
                   ent, elapsed_us_since(t0));
            fflush(stdout);
            return 0;
        }
        fputs("{\"ok\":true,\"password\":", stdout);
        print_json_str(pw);
        printf(",\"entropyBits\":%u,\"strengthScore\":%u,\"strengthTier\":", ent, score);
        print_json_str(tier);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        crypto_wipe(pw, (size_t)len + 1U);
        lockfast_secret_free(pw);
        return 0;
    }

    if (strcmp(cmd, "gen-rich") == 0) {
        /* gen-rich <mode:password|passphrase|pin> <num> <flags> <sep> [copy] */
        if (argc < 4) {
            return json_err_us("Invalid gen-rich arguments", elapsed_us_since(t0));
        }
        const char *mode = argv[0];
        int num = 24;
        if (!vault_parse_nonneg_int(argv[1], 128, &num)) {
            return json_err_us("Invalid generator length/count", elapsed_us_since(t0));
        }
        const char *flags = argv[2];
        const char *sep_str = argv[3];
        bool do_copy = (argc >= 5 && strcmp(argv[4], "copy") == 0);

        size_t buf_cap = 512U;
        char *out = sodium_malloc(buf_cap);
        if (!out) return json_err_us("Out of locked memory", elapsed_us_since(t0));
        memset(out, 0, buf_cap);

        ModelGenOptions opt;
        model_gen_options_default(&opt);
        if (strcmp(mode, "passphrase") == 0) {
            if (num < 3 || num > 10) {
                lockfast_secret_free(out);
                return json_err_us("Word count must be 3..10", elapsed_us_since(t0));
            }
            char sep = (sep_str[0] != '\0') ? sep_str[0] : '-';
            if (sep != '-' && sep != '_' && sep != '.' && sep != ' ') sep = '-';
            opt.mode = MODEL_GEN_PASSPHRASE;
            opt.word_count = num;
            opt.separator = sep;
            opt.capitalize = (strchr(flags, 'c') != NULL);
            opt.include_number = (strchr(flags, 'n') != NULL);
        } else if (strcmp(mode, "pin") == 0) {
            if (num < 4 || num > 16) {
                lockfast_secret_free(out);
                return json_err_us("PIN length must be 4..16", elapsed_us_since(t0));
            }
            opt.mode = MODEL_GEN_PIN;
            opt.length = num;
        } else {
            if (num < 8 || num > 128) {
                lockfast_secret_free(out);
                return json_err_us("Length must be 8..128", elapsed_us_since(t0));
            }
            opt.mode = MODEL_GEN_RANDOM;
            opt.length = num;
            opt.use_lower = (strchr(flags, 'l') != NULL);
            opt.use_upper = (strchr(flags, 'u') != NULL);
            opt.use_digits = (strchr(flags, 'd') != NULL);
            opt.use_symbols = (strchr(flags, 's') != NULL);
            opt.exclude_ambiguous = (strchr(flags, 'a') != NULL);
            if (!opt.use_lower && !opt.use_upper && !opt.use_digits && !opt.use_symbols) {
                opt.use_lower = opt.use_upper = opt.use_digits = opt.use_symbols = true;
            }
        }

        uint32_t ent = 0U;
        if (!model_generate_secret(&opt, out, buf_cap, &ent)) {
            crypto_wipe(out, buf_cap);
            lockfast_secret_free(out);
            return json_err_us("Failed to generate secret", elapsed_us_since(t0));
        }

        uint32_t eval_ent = 0, score = 0;
        const char *tier = "strong";
        model_eval_password_strength(out, &eval_ent, &score, &tier);
        if (ent == 0U) ent = eval_ent;

        if (do_copy) {
            bool copied = clipboard_copy_secret(out);
            crypto_wipe(out, buf_cap);
            lockfast_secret_free(out);
            if (!copied) return json_err_us("Clipboard unavailable", elapsed_us_since(t0));
            printf("{\"ok\":true,\"entropyBits\":%u,\"mode\":", ent);
            print_json_str(mode);
            printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
            fflush(stdout);
            return 0;
        }

        fputs("{\"ok\":true,\"password\":", stdout);
        print_json_str(out);
        printf(",\"entropyBits\":%u,\"strengthScore\":%u,\"strengthTier\":", ent, score);
        print_json_str(tier);
        fputs(",\"mode\":", stdout);
        print_json_str(mode);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        crypto_wipe(out, buf_cap);
        lockfast_secret_free(out);
        return 0;
    }

    if (strcmp(cmd, "totp-preview") == 0) {
        if (line_count < 1 || !lines[0] || lines[0][0] == '\0' || strlen(lines[0]) >= MAX_TOTP_LEN) {
            return json_err_us("TOTP secret or otpauth:// URI required", elapsed_us_since(t0));
        }
        char code[16] = {0};
        uint32_t rem = 0U, period = 30U, digits = 6U;
        time_t now = time(NULL);
        if (now < 0 || !totp_generate_ex(lines[0], (int64_t)now, code, sizeof(code), &rem, &period, &digits)) {
            crypto_wipe(code, sizeof(code));
            return json_err_us("Invalid TOTP secret or otpauth:// URI", elapsed_us_since(t0));
        }
        fputs("{\"ok\":true,\"totpCode\":", stdout);
        print_json_str(code);
        printf(",\"totpRemainingSec\":%u,\"totpPeriodSec\":%u,\"totpDigits\":%u,\"elapsedUs\":%" PRIu64 "}\n",
               rem, period, digits, elapsed_us_since(t0));
        fflush(stdout);
        crypto_wipe(code, sizeof(code));
        return 0;
    }

    if (strcmp(cmd, "unlock") == 0 || strcmp(cmd, "create") == 0 || strcmp(cmd, "vaults-unlock") == 0) {
        bool is_create = (strcmp(cmd, "create") == 0);
        const char *req_uuid = target_vault_uuid;
        if (strcmp(cmd, "vaults-unlock") == 0) {
            if (argc >= 1 && argv[0][0] != '\0') {
                req_uuid = argv[0];
            } else if (req_uuid[0] == '\0') {
                return json_err_us("Vault UUID required", elapsed_us_since(t0));
            }
        }

        char *pw = sodium_malloc(MAX_PASS_LEN);
        if (!pw) return json_err_us("Out of locked memory", elapsed_us_since(t0));
        memset(pw, 0, MAX_PASS_LEN);
        if (line_count < 1 || !lines[0] || lines[0][0] == '\0' || strlen(lines[0]) >= MAX_PASS_LEN) {
            lockfast_secret_free(pw);
            return json_err_us("Master password required", elapsed_us_since(t0));
        }
        snprintf(pw, MAX_PASS_LEN, "%s", lines[0]);

        if (is_create && strlen(pw) < 8U) {
            crypto_wipe(pw, MAX_PASS_LEN);
            lockfast_secret_free(pw);
            return json_err_us("Master password must be at least 8 characters", elapsed_us_since(t0));
        }

        const char *resolve_err = "Failed to open vault";
        BridgeVaultSlot *slot = ctx_resolve_target_slot(ctx, req_uuid, &resolve_err);
        if (!slot) {
            crypto_wipe(pw, MAX_PASS_LEN);
            lockfast_secret_free(pw);
            return json_err_us(resolve_err, elapsed_us_since(t0));
        }

        slot_lock(slot);
        bool initialized = false;
        if (!slot_open_db(slot, &initialized)) {
            crypto_wipe(pw, MAX_PASS_LEN);
            lockfast_secret_free(pw);
            return json_err_us("Failed to open vault", elapsed_us_since(t0));
        }

        bool ok = false;
        if (is_create) {
            if (initialized) {
                slot_lock(slot);
                crypto_wipe(pw, MAX_PASS_LEN);
                lockfast_secret_free(pw);
                return json_err_us("Vault already exists", elapsed_us_since(t0));
            }
            ok = session_create(&slot->s, pw);
        } else {
            if (!initialized) {
                slot_lock(slot);
                crypto_wipe(pw, MAX_PASS_LEN);
                lockfast_secret_free(pw);
                return json_err_us("Vault not initialized yet", elapsed_us_since(t0));
            }
            ok = session_unlock(&slot->s, pw);
        }
        crypto_wipe(pw, MAX_PASS_LEN);
        lockfast_secret_free(pw);

        if (!ok) {
            slot_lock(slot);
            return json_err_us(is_create ? "Failed to create vault" : "Wrong master password",
                               elapsed_us_since(t0));
        }
        ctx_ensure_active_enrolled_uuid(ctx, slot);
        if (is_create) {
            (void)slot_write_display_meta(slot, slot->vault_uuid, NULL, NULL, NULL);
        }
        slot_sync_prefs_timeout_from_db(ctx, slot);
        if (slot_can_use_agent(ctx, slot)) {
            if (!session_cache_in_agent(&slot->s, slot->vault_path, ctx->sock_path)) {
                slot_lock(slot);
                return json_err_us("Unlocked vault, but failed to cache key in lockfast-agent",
                                   elapsed_us_since(t0));
            }
            slot->agent_cached = true;
        } else {
            (void)session_lock_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
            slot->agent_cached = false;
        }
        slot_checkpoint_passive(slot);
        if (!serve_mode) {
            slot_lock(slot);
        }
        fputs("{\"ok\":true,\"vaultUuid\":", stdout);
        print_json_str(slot->vault_uuid);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "emergency-recover") == 0) {
        /* lines[0]: shareCount ("1".."16"), lines[1..shareCount]: shares/key, lines[shareCount+1]: newMasterPw */
        if (line_count < 3) {
            return json_err_us("Recovery key/shares and new master password required", elapsed_us_since(t0));
        }
        int scount = 0;
        if (!vault_parse_nonneg_int(lines[0], (int)SSS_MAX_SHARES, &scount) || scount < 1 ||
            line_count < scount + 2) {
            return json_err_us("Invalid recovery share count", elapsed_us_since(t0));
        }
        const char *new_pw = lines[scount + 1];
        if (!new_pw || strlen(new_pw) < 8U || strlen(new_pw) >= MAX_PASS_LEN) {
            return json_err_us("New master password must be 8..255 characters", elapsed_us_since(t0));
        }

        const char *resolve_err = "Failed to open vault";
        BridgeVaultSlot *slot = ctx_resolve_target_slot(ctx, target_vault_uuid, &resolve_err);
        if (!slot) {
            return json_err_us(resolve_err, elapsed_us_since(t0));
        }

        slot_lock(slot);
        bool initialized = false;
        if (!slot_open_db(slot, &initialized) || !initialized) {
            slot_lock(slot);
            return json_err_us("Vault is not initialized yet", elapsed_us_since(t0));
        }

        SssShare *shares = sodium_malloc(SSS_MAX_SHARES * sizeof(SssShare));
        uint8_t *rec_key = sodium_malloc(SSS_SECRET_LEN);
        uint8_t *dek = sodium_malloc(VAULT_KEY_LEN);
        if (!shares || !rec_key || !dek) {
            lockfast_secret_free(shares);
            lockfast_secret_free(rec_key);
            lockfast_secret_free(dek);
            slot_lock(slot);
            return json_err_us("Out of locked memory", elapsed_us_since(t0));
        }
        memset(shares, 0, SSS_MAX_SHARES * sizeof(SssShare));
        memset(rec_key, 0, SSS_SECRET_LEN);
        memset(dek, 0, VAULT_KEY_LEN);

        bool key_ok = false;
        if (scount == 1 && sss_recovery_key_decode(lines[1], rec_key)) {
            key_ok = true;
        } else {
            uint8_t need_m = 0U, total_n = 0U;
            uint32_t seen = 0U;
            bool parse_ok = true;
            for (int i = 0; i < scount; i++) {
                if (!sss_share_decode(lines[1 + i], &shares[i])) {
                    parse_ok = false;
                    break;
                }
                if (i == 0) {
                    need_m = shares[0].threshold;
                    total_n = shares[0].total;
                } else if (shares[i].threshold != need_m || shares[i].total != total_n) {
                    parse_ok = false;
                    break;
                }
                uint32_t bit = UINT32_C(1) << (unsigned)(shares[i].index - 1U);
                if ((seen & bit) != 0U) {
                    parse_ok = false;
                    break;
                }
                seen |= bit;
            }
            if (parse_ok && need_m > 0U && scount >= (int)need_m) {
                key_ok = sss_combine(shares, (size_t)need_m, rec_key);
            }
        }
        crypto_wipe(shares, SSS_MAX_SHARES * sizeof(SssShare));
        lockfast_secret_free(shares);

        if (!key_ok) {
            crypto_wipe(rec_key, SSS_SECRET_LEN);
            lockfast_secret_free(rec_key);
            lockfast_secret_free(dek);
            slot_lock(slot);
            return json_err_us("Invalid or insufficient recovery shares / key checksum",
                               elapsed_us_since(t0));
        }

        KeyslotInfo matched;
        memset(&matched, 0, sizeof(matched));
        bool unlocked_ks = db_unlock_with_keyslot(slot->s.db, rec_key, dek, &matched);
        crypto_wipe(rec_key, SSS_SECRET_LEN);
        lockfast_secret_free(rec_key);

        if (!unlocked_ks) {
            crypto_wipe(dek, VAULT_KEY_LEN);
            lockfast_secret_free(dek);
            slot_lock(slot);
            return json_err_us("Recovery key/shares do not match any active keyslot",
                               elapsed_us_since(t0));
        }

        (void)session_lock_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
        bool reset_ok = db_reset_master_password_with_dek(slot->s.db, dek, new_pw);
        if (reset_ok) {
            slot_checkpoint_passive(slot);
            if (session_unlock_with_dek(&slot->s, dek)) {
                ctx_ensure_active_enrolled_uuid(ctx, slot);
                slot_sync_prefs_timeout_from_db(ctx, slot);
                if (slot_can_use_agent(ctx, slot)) {
                    slot->agent_cached = session_cache_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
                } else {
                    (void)session_lock_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
                    slot->agent_cached = false;
                }
            }
        }
        crypto_wipe(dek, VAULT_KEY_LEN);
        lockfast_secret_free(dek);
        if (!serve_mode || !reset_ok) {
            slot_lock(slot);
        }
        if (!reset_ok) {
            return json_err_us("Failed to reset master password", elapsed_us_since(t0));
        }

        fputs("{\"ok\":true,\"matchedSlotLabel\":", stdout);
        print_json_str(matched.label);
        fputs(",\"vaultUuid\":", stdout);
        print_json_str(slot->vault_uuid);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "registry-reset") == 0) {
        ctx_lock_all(ctx, true);
        (void)agent_lock_all(ctx->sock_path);
        char err_buf[256] = {0};
        if (!registry_reset_corrupt(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            ctx->reg_status = REGISTRY_STATUS_IO_ERR;
            snprintf(ctx->reg_err, sizeof(ctx->reg_err), "%s", err_buf[0] ? err_buf : "Failed resetting registry");
            return json_err_us(ctx->reg_err, elapsed_us_since(t0));
        }
        ctx->reg_status = REGISTRY_STATUS_OK;
        ctx->reg_err[0] = '\0';
        if (ctx->startup_vault_path[0] != '\0') {
            char existing_uuid[REGISTRY_UUID_CAP] = {0};
            const char *hdr_err = NULL;
            int64_t fsz = 0;
            if (probe_sqlite_header(ctx->startup_vault_path, &fsz, &hdr_err)) {
                sqlite3 *db_chk = NULL;
                if (db_open(ctx->startup_vault_path, &db_chk)) {
                    uint8_t u16[16];
                    bool has_u = false;
                    if (db_ext_get_schema_version(db_chk, NULL, u16, &has_u) && has_u) {
                        model_uuid_format(u16, existing_uuid);
                    }
                    crypto_wipe(u16, sizeof(u16));
                    db_close(db_chk);
                }
            }
            char assigned_uuid[REGISTRY_UUID_CAP] = {0};
            bool added = false;
            if (registry_enroll_vault(&ctx->reg, ctx->startup_vault_path,
                                      existing_uuid[0] ? existing_uuid : NULL,
                                      NULL, assigned_uuid, &added, NULL, 0U)) {
                (void)registry_set_selection(&ctx->reg, "vault", assigned_uuid, assigned_uuid, NULL, 0U);
            }
        }
        (void)registry_save(ctx->reg_path, &ctx->reg, NULL, 0U);
        ctx_sync_active_paths(ctx);
        cmd_handle_status(ctx, serve_mode, t0);
        return 0;
    }

    if (strcmp(cmd, "namespaces-list") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        fputs("{\"ok\":true", stdout);
        emit_registry_collections_and_ns(ctx);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "namespaces-create") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        const char *ns_name = (argc >= 1 && argv[0][0] != '\0') ? argv[0]
                              : (line_count >= 1 ? lines[0] : "");
        const char *ns_kind = (argc >= 2 && argv[1][0] != '\0') ? argv[1]
                              : (line_count >= 2 && lines[1][0] != '\0' ? lines[1] : "local");
        char out_id[REGISTRY_UUID_CAP] = {0};
        char err_buf[256] = {0};
        if (!registry_create_namespace(&ctx->reg, ns_name, ns_kind, out_id, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed to create namespace", elapsed_us_since(t0));
        }
        if (!registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed saving registry", elapsed_us_since(t0));
        }
        fputs("{\"ok\":true,\"id\":", stdout);
        print_json_str(out_id);
        emit_registry_collections_and_ns(ctx);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "namespaces-rename") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || argv[0][0] == '\0') {
            return json_err_us("Namespace ID required", elapsed_us_since(t0));
        }
        const char *new_name = (argc >= 2 && argv[1][0] != '\0') ? argv[1]
                               : (line_count >= 1 ? lines[0] : "");
        const char *new_kind = (argc >= 3 && argv[2][0] != '\0') ? argv[2]
                               : (line_count >= 2 && lines[1][0] != '\0' ? lines[1] : NULL);
        char err_buf[256] = {0};
        if (!registry_rename_namespace(&ctx->reg, argv[0], new_name, new_kind, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed renaming namespace", elapsed_us_since(t0));
        }
        if (!registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed saving registry", elapsed_us_since(t0));
        }
        fputs("{\"ok\":true", stdout);
        emit_registry_collections_and_ns(ctx);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "namespaces-delete") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || argv[0][0] == '\0') {
            return json_err_us("Namespace ID required", elapsed_us_since(t0));
        }
        const char *re_id = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : NULL;
        char err_buf[256] = {0};
        if (!registry_delete_namespace(&ctx->reg, argv[0], re_id, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed deleting namespace", elapsed_us_since(t0));
        }
        if (!registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed saving registry", elapsed_us_since(t0));
        }
        ctx_sync_active_paths(ctx);
        fputs("{\"ok\":true", stdout);
        emit_registry_collections_and_ns(ctx);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "collections-list") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        fputs("{\"ok\":true", stdout);
        emit_registry_collections_and_ns(ctx);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "collections-save") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (line_count < 1 || !lines[0] || lines[0][0] != '{' || !bjson_is_valid(lines[0])) {
            return json_err_us("Collection JSON object required", elapsed_us_since(t0));
        }
        char cid[REGISTRY_UUID_CAP] = {0};
        char cname[REGISTRY_NAME_MAX] = {0};
        char cicon[REGISTRY_ICON_MAX] = {0};
        (void)bjson_get_str_buf(lines[0], "id", cid, sizeof(cid));
        (void)bjson_get_str_buf(lines[0], "name", cname, sizeof(cname));
        (void)bjson_get_str_buf(lines[0], "icon", cicon, sizeof(cicon));

        char *vuuids_buf = calloc(REGISTRY_MAX_COLL_VAULTS, REGISTRY_UUID_CAP);
        const char *vptrs[REGISTRY_MAX_COLL_VAULTS];
        if (!vuuids_buf) return json_err_us("Out of memory", elapsed_us_since(t0));
        size_t vcnt = 0U;
        const char *va = NULL;
        size_t valen = 0U;
        if (bjson_member(lines[0], strlen(lines[0]), "vaultUuids", &va, &valen) &&
            valen >= 2U && va[0] == '[') {
            for (size_t k = 0U; k < REGISTRY_MAX_COLL_VAULTS; k++) {
                const char *el = NULL;
                size_t el_len = 0U;
                if (!bjson_arr_get(va, valen, k, &el, &el_len)) break;
                char *u_str = bjson_unquote_alloc(el, el_len);
                if (!u_str) { free(vuuids_buf); return json_err_us("Invalid vaultUuids element", elapsed_us_since(t0)); }
                char *dst_u = vuuids_buf + vcnt * REGISTRY_UUID_CAP;
                snprintf(dst_u, REGISTRY_UUID_CAP, "%s", u_str);
                free(u_str);
                vptrs[vcnt++] = dst_u;
            }
        }

        char out_id[REGISTRY_UUID_CAP] = {0};
        char err_buf[256] = {0};
        bool ok = registry_upsert_collection(&ctx->reg, cid[0] ? cid : NULL, cname, cicon,
                                             vptrs, vcnt, out_id, err_buf, sizeof(err_buf));
        free(vuuids_buf);
        if (!ok) {
            return json_err_us(err_buf[0] ? err_buf : "Failed saving collection", elapsed_us_since(t0));
        }
        if (!registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed saving registry", elapsed_us_since(t0));
        }
        fputs("{\"ok\":true,\"id\":", stdout);
        print_json_str(out_id);
        emit_registry_collections_and_ns(ctx);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "collections-delete") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || argv[0][0] == '\0') {
            return json_err_us("Collection ID required", elapsed_us_since(t0));
        }
        char err_buf[256] = {0};
        if (!registry_delete_collection(&ctx->reg, argv[0], err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed deleting collection", elapsed_us_since(t0));
        }
        if (!registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed saving registry", elapsed_us_since(t0));
        }
        ctx_sync_active_paths(ctx);
        fputs("{\"ok\":true", stdout);
        emit_registry_collections_and_ns(ctx);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "scope-select") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || argv[0][0] == '\0') {
            return json_err_us("Scope type required (vault|collection|all)", elapsed_us_since(t0));
        }
        const char *st_type = argv[0];
        const char *st_target = (argc >= 2) ? argv[1] : "";
        const char *st_active = (argc >= 3) ? argv[2] : "";
        char err_buf[256] = {0};
        if (!registry_set_selection(&ctx->reg, st_type, st_target, st_active, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Invalid scope selection", elapsed_us_since(t0));
        }
        if (!registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed saving registry", elapsed_us_since(t0));
        }
        ctx_sync_active_paths(ctx);
        cmd_handle_status(ctx, serve_mode, t0);
        return 0;
    }

    if (strcmp(cmd, "vaults-list") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            fputs("{\"ok\":false,\"registryStatus\":", stdout);
            print_json_str(registry_status_str(ctx->reg_status));
            fputs(",\"registryError\":", stdout);
            print_json_str(ctx->reg_err);
            fputs(",\"error\":", stdout);
            print_json_str(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is unreadable");
            printf(",\"vaults\":[],\"namespaces\":[],\"collections\":[],\"elapsedUs\":%" PRIu64 "}\n",
                   elapsed_us_since(t0));
            fflush(stdout);
            return 1;
        }
        ctx_sync_active_paths(ctx);
        size_t unlocked_slots = serve_mode ? ctx_count_unlocked_slots(ctx) : 0U;
        fputs("{\"ok\":true,\"vaultDir\":", stdout);
        print_json_str(ctx->default_vault_dir);
        fputs(",\"activeVault\":", stdout);
        print_json_str(path_basename_c(ctx->vault_path));
        fputs(",\"activeVaultUuid\":", stdout);
        print_json_str(ctx->active_vault_uuid);
        fputs(",\"registryStatus\":", stdout);
        print_json_str(registry_status_str(ctx->reg_status));
        printf(",\"slotCapacity\":%zu,\"slotsUsed\":%zu,\"vaults\":[",
               ctx->slot_capacity, unlocked_slots);
        for (size_t i = 0U; i < ctx->reg.vault_count; i++) {
            if (i > 0U) putchar(',');
            emit_vault_descriptor_json(ctx, &ctx->reg.vaults[i], true, serve_mode);
        }
        putchar(']');
        emit_registry_collections_and_ns(ctx);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "vaults-switch") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || argv[0][0] == '\0') {
            return json_err_us("Target vault identifier required", elapsed_us_since(t0));
        }
        const RegistryVault *rv = registry_find_vault_by_uuid(&ctx->reg, argv[0]);
        if (!rv && valid_vault_filename(argv[0])) {
            for (size_t i = 0U; i < ctx->reg.vault_count; i++) {
                if (strcmp(path_basename_c(ctx->reg.vaults[i].path), argv[0]) == 0) {
                    rv = &ctx->reg.vaults[i];
                    break;
                }
            }
        }
        if (!rv) {
            return json_err_us("Selected vault is not enrolled", elapsed_us_since(t0));
        }
        struct stat lst;
        if (lstat(rv->path, &lst) != 0 || !S_ISREG(lst.st_mode)) {
            return json_err_us("Selected vault does not exist", elapsed_us_since(t0));
        }
        char err_buf[256] = {0};
        if (!registry_set_selection(&ctx->reg, "vault", rv->uuid, rv->uuid, err_buf, sizeof(err_buf)) ||
            !registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed persisting vault selection", elapsed_us_since(t0));
        }
        ctx_sync_active_paths(ctx);
        cmd_handle_status(ctx, serve_mode, t0);
        return 0;
    }

    if (strcmp(cmd, "vaults-create") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || line_count < 1 || !lines[0] || strlen(lines[0]) < 8U || strlen(lines[0]) >= MAX_PASS_LEN) {
            return json_err_us("Vault name and master password (>= 8 chars) required", elapsed_us_since(t0));
        }
        const char *ns_arg = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : NULL;
        const char *icon_arg = (line_count >= 2 && lines[1] && lines[1][0] != '\0') ? lines[1] : NULL;
        const char *color_arg = (line_count >= 3 && lines[2] && lines[2][0] != '\0') ? lines[2] : NULL;

        char dname[REGISTRY_NAME_MAX] = {0};
        char fname[72] = {0};
        size_t alen = strlen(argv[0]);
        if (valid_vault_filename(argv[0])) {
            snprintf(fname, sizeof(fname), "%s", argv[0]);
            derive_fallback_display_name(fname, dname, sizeof(dname));
        } else {
            char try_fn[72] = {0};
            if (alen <= 60U) {
                snprintf(try_fn, sizeof(try_fn), "%s.db", argv[0]);
            }
            if (try_fn[0] != '\0' && valid_vault_filename(try_fn)) {
                snprintf(fname, sizeof(fname), "%s", try_fn);
                snprintf(dname, sizeof(dname), "%s", argv[0]);
            } else {
                char err_buf[256] = {0};
                if (!model_validate_single_line(argv[0], "Vault name", REGISTRY_NAME_MAX - 1U, false, err_buf, sizeof(err_buf))) {
                    return json_err_us(err_buf, elapsed_us_since(t0));
                }
                snprintf(dname, sizeof(dname), "%s", argv[0]);
                for (int tries = 0; tries < 8; tries++) {
                    uint32_t rnd = randombytes_random();
                    snprintf(fname, sizeof(fname), "vault-%08" PRIx32 ".db", rnd);
                    char chk_p[1400];
                    int cn = snprintf(chk_p, sizeof(chk_p), "%s/%s", ctx->default_vault_dir, fname);
                    struct stat cst;
                    if (cn > 0 && (size_t)cn < sizeof(chk_p) && lstat(chk_p, &cst) != 0) break;
                }
            }
        }

        char target_path[1400];
        int n = snprintf(target_path, sizeof(target_path), "%s/%s", ctx->default_vault_dir, fname);
        if (n < 0 || (size_t)n >= sizeof(target_path) || strlen(target_path) >= REGISTRY_PATH_MAX) {
            return json_err_us("Vault path too long", elapsed_us_since(t0));
        }
        struct stat lst;
        if (lstat(target_path, &lst) == 0) {
            return json_err_us("A vault with that name already exists", elapsed_us_since(t0));
        }

        BridgeVaultSlot *slot = ctx_acquire_slot(ctx, NULL, target_path);
        if (!slot) {
            return json_err_us("Failed allocating vault slot", elapsed_us_since(t0));
        }
        slot_lock(slot);
        bool init_flag = false;
        if (!slot_open_db(slot, &init_flag) || init_flag || !session_create(&slot->s, lines[0])) {
            slot_lock(slot);
            return json_err_us("Failed to initialize new vault", elapsed_us_since(t0));
        }

        char assigned_uuid[REGISTRY_UUID_CAP] = {0};
        bool added = false;
        char err_buf[256] = {0};
        if (!registry_enroll_vault(&ctx->reg, target_path, NULL, ns_arg, assigned_uuid, &added,
                                   err_buf, sizeof(err_buf))) {
            slot_lock(slot);
            (void)unlink(target_path);
            return json_err_us(err_buf[0] ? err_buf : "Failed enrolling newly created vault", elapsed_us_since(t0));
        }
        snprintf(slot->vault_uuid, sizeof(slot->vault_uuid), "%s", assigned_uuid);
        (void)slot_write_display_meta(slot, assigned_uuid, dname, icon_arg, color_arg);
        (void)registry_set_selection(&ctx->reg, "vault", assigned_uuid, assigned_uuid, NULL, 0U);
        (void)registry_save(ctx->reg_path, &ctx->reg, NULL, 0U);
        ctx_sync_active_paths(ctx);

        slot_sync_prefs_timeout_from_db(ctx, slot);
        if (slot_can_use_agent(ctx, slot)) {
            slot->agent_cached = session_cache_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
        } else {
            slot->agent_cached = false;
        }
        slot_checkpoint_passive(slot);
        if (!serve_mode) {
            slot_lock(slot);
        }

        const RegistryVault *rv_saved = registry_find_vault_by_uuid(&ctx->reg, assigned_uuid);
        fputs("{\"ok\":true,\"uuid\":", stdout);
        print_json_str(assigned_uuid);
        fputs(",\"namespaceId\":", stdout);
        print_json_str(rv_saved ? rv_saved->namespace_id : "");
        fputs(",\"filename\":", stdout);
        print_json_str(fname);
        fputs(",\"vaultPath\":", stdout);
        print_json_str(slot->vault_path);
        fputs(",\"displayName\":", stdout);
        print_json_str(dname);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "vaults-enroll") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        const char *in_path = (argc >= 1 && argv[0][0] != '\0') ? argv[0]
                              : (line_count >= 1 ? lines[0] : "");
        const char *ns_arg = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : NULL;
        if (!in_path || in_path[0] == '\0') {
            return json_err_us("Vault file path required", elapsed_us_since(t0));
        }
        char canon[REGISTRY_PATH_MAX];
        char err_buf[256] = {0};
        if (!registry_canonical_path(in_path, canon, sizeof(canon), err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Invalid vault path", elapsed_us_since(t0));
        }
        int64_t fsz = 0;
        const char *hdr_err = NULL;
        if (!probe_sqlite_header(canon, &fsz, &hdr_err)) {
            return json_err_us(hdr_err ? hdr_err : "Target is not a valid Lockfast vault file", elapsed_us_since(t0));
        }
        sqlite3 *chk_db = NULL;
        bool chk_init = false;
        char existing_uuid[REGISTRY_UUID_CAP] = {0};
        if (!db_open(canon, &chk_db) || !db_is_initialized(chk_db, &chk_init) || !chk_init) {
            if (chk_db) db_close(chk_db);
            return json_err_us("Target is not an initialized Lockfast vault", elapsed_us_since(t0));
        }
        uint8_t u16[16];
        bool has_u = false;
        if (db_ext_get_schema_version(chk_db, NULL, u16, &has_u) && has_u) {
            model_uuid_format(u16, existing_uuid);
        }
        crypto_wipe(u16, sizeof(u16));
        db_close(chk_db);

        char assigned_uuid[REGISTRY_UUID_CAP] = {0};
        bool added = false;
        if (!registry_enroll_vault(&ctx->reg, canon, existing_uuid[0] ? existing_uuid : NULL,
                                   ns_arg, assigned_uuid, &added, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed enrolling vault", elapsed_us_since(t0));
        }
        if (!registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed saving registry", elapsed_us_since(t0));
        }
        ctx_sync_active_paths(ctx);
        fputs("{\"ok\":true,\"uuid\":", stdout);
        print_json_str(assigned_uuid);
        printf(",\"added\":%s,\"elapsedUs\":%" PRIu64 "}\n", added ? "true" : "false", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "vaults-lock") == 0) {
        const char *lock_uuid = (argc >= 1 && argv[0][0] != '\0') ? argv[0]
                                : (target_vault_uuid[0] ? target_vault_uuid : ctx->active_vault_uuid);
        const RegistryVault *rv = (lock_uuid[0] != '\0') ? registry_find_vault_by_uuid(&ctx->reg, lock_uuid) : NULL;
        BridgeVaultSlot *sl = ctx_find_slot(ctx, lock_uuid, rv ? rv->path : ctx->vault_path);
        if (sl) {
            (void)session_lock_in_agent(&sl->s, sl->vault_path, ctx->sock_path);
            slot_lock(sl);
        }
        cmd_handle_status(ctx, serve_mode, t0);
        return 0;
    }

    if (strcmp(cmd, "vaults-rename") == 0) {
        const char *open_err = "Vault is locked (unlock first)";
        const char *req_u = (argc >= 1 && argv[0][0] != '\0') ? argv[0] : target_vault_uuid;
        BridgeVaultSlot *slot = ctx_resolve_target_slot(ctx, req_u, &open_err);
        if (!slot || !slot_verify_or_unlock_via_agent(ctx, slot, true, &open_err)) {
            return json_err_us(open_err, elapsed_us_since(t0));
        }
        if (line_count < 1 || !lines[0] || lines[0][0] == '\0') {
            if (!serve_mode) slot_lock(slot);
            return json_err_us("New vault display name required", elapsed_us_since(t0));
        }
        const char *icon_in = (line_count >= 2 && lines[1]) ? lines[1] : NULL;
        const char *color_in = (line_count >= 3 && lines[2]) ? lines[2] : NULL;
        if (!slot_write_display_meta(slot, slot->vault_uuid, lines[0], icon_in, color_in)) {
            if (!serve_mode) slot_lock(slot);
            return json_err_us("Invalid vault display name or write error", elapsed_us_since(t0));
        }
        slot_checkpoint_passive(slot);
        if (!serve_mode) slot_lock(slot);
        fputs("{\"ok\":true,\"uuid\":", stdout);
        print_json_str(slot->vault_uuid);
        fputs(",\"displayName\":", stdout);
        print_json_str(lines[0]);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "vaults-assign-namespace") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 2 || argv[0][0] == '\0' || argv[1][0] == '\0') {
            return json_err_us("Vault UUID and namespace ID required", elapsed_us_since(t0));
        }
        char err_buf[256] = {0};
        if (!registry_assign_vault_namespace(&ctx->reg, argv[0], argv[1], err_buf, sizeof(err_buf)) ||
            !registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed assigning namespace", elapsed_us_since(t0));
        }
        fputs("{\"ok\":true", stdout);
        emit_registry_collections_and_ns(ctx);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "vaults-remove") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || argv[0][0] == '\0') {
            return json_err_us("Vault UUID required", elapsed_us_since(t0));
        }
        for (size_t j = 0U; j < ctx->reg.journal_count; j++) {
            if (strcmp(ctx->reg.journal[j].src_vault_uuid, argv[0]) == 0 ||
                strcmp(ctx->reg.journal[j].dst_vault_uuid, argv[0]) == 0) {
                return json_err_us("Cannot remove vault referenced by pending transfer journal", elapsed_us_since(t0));
            }
        }
        const RegistryVault *rv = registry_find_vault_by_uuid(&ctx->reg, argv[0]);
        if (!rv) {
            return json_err_us("Vault not found in registry", elapsed_us_since(t0));
        }
        char del_path[REGISTRY_PATH_MAX];
        snprintf(del_path, sizeof(del_path), "%s", rv->path);
        bool delete_file = (argc >= 2 && strcmp(argv[1], "delete-file") == 0);

        BridgeVaultSlot *sl = ctx_find_slot(ctx, argv[0], del_path);
        if (sl) {
            (void)session_lock_in_agent(&sl->s, sl->vault_path, ctx->sock_path);
            slot_lock(sl);
            memset(sl, 0, sizeof(*sl));
        }
        char err_buf[256] = {0};
        if (!registry_remove_vault(&ctx->reg, argv[0], err_buf, sizeof(err_buf)) ||
            !registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed removing vault from registry", elapsed_us_since(t0));
        }
        if (delete_file) {
            struct stat lst;
            if (lstat(del_path, &lst) == 0 && S_ISREG(lst.st_mode)) {
                (void)unlink(del_path);
                char aux[REGISTRY_PATH_MAX + 8];
                if (snprintf(aux, sizeof(aux), "%s-wal", del_path) < (int)sizeof(aux)) (void)unlink(aux);
                if (snprintf(aux, sizeof(aux), "%s-shm", del_path) < (int)sizeof(aux)) (void)unlink(aux);
            }
        }
        ctx_sync_active_paths(ctx);
        cmd_handle_status(ctx, serve_mode, t0);
        return 0;
    }

    if (strcmp(cmd, "journal-list") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        fputs("{\"ok\":true,\"journal\":[", stdout);
        for (size_t j = 0U; j < ctx->reg.journal_count; j++) {
            const RegistryJournalOp *op = &ctx->reg.journal[j];
            size_t comp = 0U, copied = 0U, verified = 0U;
            for (size_t k = 0U; k < op->item_count; k++) {
                if (op->items[k].step >= REGISTRY_XFER_STEP_COMPLETED) comp++;
                if (op->items[k].step >= REGISTRY_XFER_STEP_COPIED) copied++;
                if (op->items[k].step >= REGISTRY_XFER_STEP_VERIFIED) verified++;
            }
            if (j > 0U) putchar(',');
            fputs("{\"opId\":", stdout);
            print_json_str(op->op_id);
            fputs(",\"kind\":", stdout);
            print_json_str(op->kind);
            fputs(",\"srcVaultUuid\":", stdout);
            print_json_str(op->src_vault_uuid);
            fputs(",\"dstVaultUuid\":", stdout);
            print_json_str(op->dst_vault_uuid);
            printf(",\"createdAt\":%" PRId64 ",\"totalItems\":%zu,\"completedItems\":%zu,"
                   "\"copiedItems\":%zu,\"verifiedItems\":%zu}",
                   op->created_at, op->item_count, comp, copied, verified);
        }
        printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "journal-discard") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || argv[0][0] == '\0') {
            return json_err_us("Operation ID required", elapsed_us_since(t0));
        }
        if (!registry_journal_remove(&ctx->reg, argv[0])) {
            return json_err_us("Pending journal operation not found", elapsed_us_since(t0));
        }
        char err_buf[256] = {0};
        if (!registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            return json_err_us(err_buf[0] ? err_buf : "Failed saving registry", elapsed_us_since(t0));
        }
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "journal-resume") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || argv[0][0] == '\0') {
            return json_err_us("Operation ID required", elapsed_us_since(t0));
        }
        const RegistryJournalOp *op = registry_journal_find(&ctx->reg, argv[0]);
        if (!op) {
            return json_err_us("Pending journal operation not found", elapsed_us_since(t0));
        }
        int fault_step = 0;
        if (argc >= 2 && argv[1][0] != '\0') {
            (void)vault_parse_nonneg_int(argv[1], 3, &fault_step);
        }
        const char *open_err = "Both source and destination vaults must be unlocked";
        BridgeVaultSlot *src_sl = ctx_resolve_target_slot(ctx, op->src_vault_uuid, &open_err);
        if (!src_sl || !slot_verify_or_unlock_via_agent(ctx, src_sl, true, &open_err)) {
            return json_err_us(open_err, elapsed_us_since(t0));
        }
        BridgeVaultSlot *dst_sl = ctx_resolve_target_slot(ctx, op->dst_vault_uuid, &open_err);
        if (!dst_sl || !slot_verify_or_unlock_via_agent(ctx, dst_sl, true, &open_err)) {
            if (!serve_mode) slot_lock(src_sl);
            return json_err_us(open_err, elapsed_us_since(t0));
        }
        RegistryTransferResult xres;
        ServiceStatus xst = SVC_OK;
        char err_buf[256] = {0};
        bool ok = registry_execute_transfer(&ctx->reg, ctx->reg_path, argv[0],
                                            &src_sl->s, &dst_sl->s, fault_step,
                                            &xres, &xst, err_buf, sizeof(err_buf));
        slot_checkpoint_passive(src_sl);
        slot_checkpoint_passive(dst_sl);
        if (!serve_mode) {
            slot_lock(src_sl);
            slot_lock(dst_sl);
        }
        if (!ok) {
            if (xres.interrupted_by_fault) {
                fputs("{\"ok\":false,\"interruptedByFault\":true,\"opId\":", stdout);
                print_json_str(xres.op_id);
                printf(",\"totalItems\":%zu,\"completedItems\":%zu,\"copiedItems\":%zu,"
                       "\"deletedSourceItems\":%zu,\"error\":",
                       xres.total_items, xres.completed_items, xres.copied_items, xres.deleted_source_items);
                print_json_str(err_buf[0] ? err_buf : "Transfer interrupted by simulated fault");
                printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
                fflush(stdout);
                return 1;
            }
            return json_err_us(err_buf[0] ? err_buf : "Transfer resume failed", elapsed_us_since(t0));
        }
        fputs("{\"ok\":true,\"opId\":", stdout);
        print_json_str(xres.op_id);
        printf(",\"totalItems\":%zu,\"completedItems\":%zu,\"copiedItems\":%zu,"
               "\"deletedSourceItems\":%zu,\"interruptedByFault\":false,\"elapsedUs\":%" PRIu64 "}\n",
               xres.total_items, xres.completed_items, xres.copied_items,
               xres.deleted_source_items, elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "items-transfer") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 3 || line_count < 1 || !lines[0] || lines[0][0] == '\0') {
            return json_err_us("Transfer kind, source vault, destination vault, and item IDs required",
                               elapsed_us_since(t0));
        }
        const char *kind = argv[0];
        const char *src_u = argv[1];
        const char *dst_u = argv[2];
        int fault_step = 0;
        if (argc >= 4 && argv[3][0] != '\0') {
            (void)vault_parse_nonneg_int(argv[3], 3, &fault_step);
        }
        if (strcmp(src_u, dst_u) == 0) {
            return json_err_us("Source and destination vaults must differ", elapsed_us_since(t0));
        }

        const char *open_err = "Both source and destination vaults must be unlocked";
        BridgeVaultSlot *src_sl = ctx_resolve_target_slot(ctx, src_u, &open_err);
        if (!src_sl || !slot_verify_or_unlock_via_agent(ctx, src_sl, true, &open_err)) {
            return json_err_us(open_err, elapsed_us_since(t0));
        }
        BridgeVaultSlot *dst_sl = ctx_resolve_target_slot(ctx, dst_u, &open_err);
        if (!dst_sl || !slot_verify_or_unlock_via_agent(ctx, dst_sl, true, &open_err)) {
            if (!serve_mode) slot_lock(src_sl);
            return json_err_us(open_err, elapsed_us_since(t0));
        }

        int64_t ids[REGISTRY_MAX_JOURNAL_ITEMS];
        char uuids_buf[REGISTRY_MAX_JOURNAL_ITEMS][REGISTRY_UUID_CAP];
        const char *uuid_ptrs[REGISTRY_MAX_JOURNAL_ITEMS];
        size_t id_cnt = 0U;
        const char *p = lines[0];
        while (*p != '\0') {
            while (*p == ',' || *p == ' ') p++;
            if (*p == '\0') break;
            if (id_cnt >= REGISTRY_MAX_JOURNAL_ITEMS) {
                if (!serve_mode) { slot_lock(src_sl); slot_lock(dst_sl); }
                return json_err_us("Too many items in single transfer", elapsed_us_since(t0));
            }
            char tok[32];
            size_t tl = 0U;
            while (*p != '\0' && *p != ',' && tl + 1U < sizeof(tok)) {
                tok[tl++] = *p++;
            }
            tok[tl] = '\0';
            if (!vault_parse_entry_id(tok, &ids[id_cnt])) {
                if (!serve_mode) { slot_lock(src_sl); slot_lock(dst_sl); }
                return json_err_us("Invalid entry ID in transfer list", elapsed_us_since(t0));
            }
            ServiceItemDetail det;
            memset(&det, 0, sizeof(det));
            ServiceStatus dst_s = SVC_OK;
            char derr[256] = {0};
            if (!service_get_item(&src_sl->s, ids[id_cnt], &det, &dst_s, derr, sizeof(derr))) {
                if (!serve_mode) { slot_lock(src_sl); slot_lock(dst_sl); }
                return json_err_us(derr[0] ? derr : "Source entry not found", elapsed_us_since(t0));
            }
            snprintf(uuids_buf[id_cnt], REGISTRY_UUID_CAP, "%s", det.uuid_hex);
            uuid_ptrs[id_cnt] = uuids_buf[id_cnt];
            service_detail_free(&det);
            id_cnt++;
        }
        if (id_cnt == 0U) {
            if (!serve_mode) { slot_lock(src_sl); slot_lock(dst_sl); }
            return json_err_us("At least one item ID required", elapsed_us_since(t0));
        }

        char op_id[REGISTRY_UUID_CAP] = {0};
        char err_buf[256] = {0};
        if (!registry_journal_begin(&ctx->reg, kind, src_u, dst_u, ids, uuid_ptrs, id_cnt,
                                    op_id, err_buf, sizeof(err_buf)) ||
            !registry_save(ctx->reg_path, &ctx->reg, err_buf, sizeof(err_buf))) {
            if (!serve_mode) { slot_lock(src_sl); slot_lock(dst_sl); }
            return json_err_us(err_buf[0] ? err_buf : "Failed persisting transfer journal", elapsed_us_since(t0));
        }

        RegistryTransferResult xres;
        ServiceStatus xst = SVC_OK;
        bool ok = registry_execute_transfer(&ctx->reg, ctx->reg_path, op_id,
                                            &src_sl->s, &dst_sl->s, fault_step,
                                            &xres, &xst, err_buf, sizeof(err_buf));
        slot_checkpoint_passive(src_sl);
        slot_checkpoint_passive(dst_sl);
        if (!serve_mode) {
            slot_lock(src_sl);
            slot_lock(dst_sl);
        }
        if (!ok) {
            if (xres.interrupted_by_fault) {
                fputs("{\"ok\":false,\"interruptedByFault\":true,\"opId\":", stdout);
                print_json_str(xres.op_id);
                printf(",\"totalItems\":%zu,\"completedItems\":%zu,\"copiedItems\":%zu,"
                       "\"deletedSourceItems\":%zu,\"error\":",
                       xres.total_items, xres.completed_items, xres.copied_items, xres.deleted_source_items);
                print_json_str(err_buf[0] ? err_buf : "Transfer interrupted by simulated fault");
                printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
                fflush(stdout);
                return 1;
            }
            return json_err_us(err_buf[0] ? err_buf : "Transfer failed", elapsed_us_since(t0));
        }
        fputs("{\"ok\":true,\"opId\":", stdout);
        print_json_str(xres.op_id);
        printf(",\"totalItems\":%zu,\"completedItems\":%zu,\"copiedItems\":%zu,"
               "\"deletedSourceItems\":%zu,\"interruptedByFault\":false,\"elapsedUs\":%" PRIu64 "}\n",
               xres.total_items, xres.completed_items, xres.copied_items,
               xres.deleted_source_items, elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "bulk-multi") == 0) {
        if (ctx->reg_status != REGISTRY_STATUS_OK) {
            return json_err_us(ctx->reg_err[0] ? ctx->reg_err : "Vault registry is corrupt or unsafe",
                               elapsed_us_since(t0));
        }
        if (argc < 1 || line_count < 1 || !lines[0] || lines[0][0] != '[' || !bjson_is_valid(lines[0])) {
            return json_err_us("Invalid multi-vault bulk action arguments", elapsed_us_since(t0));
        }
        const char *action = argv[0];
        const char *folder_arg = (line_count >= 2 && lines[1]) ? lines[1] : "";
        size_t tcap = REGISTRY_MAX_JOURNAL_ITEMS;
        struct { BridgeVaultSlot *slot; int64_t id; } *targets = calloc(tcap, sizeof(*targets));
        if (!targets) return json_err_us("Out of memory", elapsed_us_since(t0));

        BridgeVaultSlot *tx_slots[BRIDGE_MAX_SLOTS];
        bool tx_nested[BRIDGE_MAX_SLOTS];
        size_t tx_cnt = 0U;
        size_t tcnt = 0U;
        size_t arr_len = strlen(lines[0]);
        bool parse_ok = true;
        const char *open_err = "Target vault is locked (unlock first)";

        for (size_t idx = 0U; idx < tcap; idx++) {
            const char *el = NULL;
            size_t el_len = 0U;
            if (!bjson_arr_get(lines[0], arr_len, idx, &el, &el_len)) break;
            if (!el || el_len < 2U || el[0] != '{') { parse_ok = false; break; }
            char *tobj = malloc(el_len + 1U);
            if (!tobj) { parse_ok = false; break; }
            memcpy(tobj, el, el_len);
            tobj[el_len] = '\0';
            char vuuid[REGISTRY_UUID_CAP] = {0};
            (void)bjson_get_str_buf(tobj, "vaultUuid", vuuid, sizeof(vuuid));
            int64_t eid = bjson_get_i64(tobj, "id", 0);
            free(tobj);
            if (vuuid[0] == '\0' || eid <= 0) { parse_ok = false; break; }
            BridgeVaultSlot *tsl = ctx_resolve_target_slot(ctx, vuuid, &open_err);
            if (!tsl || !slot_verify_or_unlock_via_agent(ctx, tsl, true, &open_err)) {
                parse_ok = false;
                break;
            }
            targets[tcnt].slot = tsl;
            targets[tcnt].id = eid;
            tcnt++;
            bool seen_tx = false;
            for (size_t q = 0U; q < tx_cnt; q++) {
                if (tx_slots[q] == tsl) { seen_tx = true; break; }
            }
            if (!seen_tx && tx_cnt < BRIDGE_MAX_SLOTS) {
                tx_slots[tx_cnt++] = tsl;
            }
        }
        if (!parse_ok || tcnt == 0U) {
            free(targets);
            return json_err_us(open_err, elapsed_us_since(t0));
        }

        size_t started_tx = 0U;
        bool tx_ok = true;
        for (size_t q = 0U; q < tx_cnt; q++) {
            tx_nested[q] = (sqlite3_get_autocommit(tx_slots[q]->s.db) == 0);
            if (sqlite3_exec(tx_slots[q]->s.db, tx_nested[q] ? "SAVEPOINT lf_bm;" : "BEGIN IMMEDIATE;",
                             NULL, NULL, NULL) != SQLITE_OK) {
                tx_ok = false;
                break;
            }
            started_tx++;
        }

        size_t affected = 0U;
        int64_t now_ms = wall_now_ms();
        VaultEntry *be = sodium_malloc(sizeof(*be));
        if (!be) tx_ok = false;

        for (size_t idx = 0U; tx_ok && idx < tcnt; idx++) {
            BridgeVaultSlot *tsl = targets[idx].slot;
            int64_t eid = targets[idx].id;
            if (strcmp(action, "delete") == 0) {
                bool del = false;
                tx_ok = db_delete_entry(tsl->s.db, eid, &del) && del;
                if (tx_ok) affected++;
                continue;
            }
            if (strcmp(action, "move") == 0) {
                memset(be, 0, sizeof(*be));
                tx_ok = db_get_entry(tsl->s.db, tsl->s.dek, eid, be);
                if (tx_ok) {
                    snprintf(be->folder, sizeof(be->folder), "%s", folder_arg);
                    bool upd = false;
                    tx_ok = strlen(folder_arg) < sizeof(be->folder) && vault_entry_is_valid(be) &&
                            db_update_entry(tsl->s.db, tsl->s.dek, be, &upd) && upd;
                    if (tx_ok) affected++;
                    crypto_wipe(be, sizeof(*be));
                }
                continue;
            }
            char *om = NULL, *os = NULL;
            bool hp = false;
            if (!db_ext_get_entry(tsl->s.db, tsl->s.dek, eid, &om, &os, &hp)) {
                tx_ok = false;
                break;
            }
            BridgeExtMeta bm;
            bridge_parse_ext_meta(hp ? om : NULL, &bm);
            if (strcmp(action, "trash") == 0) { bm.trashed_at = now_ms; bm.favorite = false; }
            else if (strcmp(action, "restore") == 0) { bm.trashed_at = 0; }
            else if (strcmp(action, "archive") == 0) { bm.archived = true; }
            else if (strcmp(action, "unarchive") == 0) { bm.archived = false; }
            else if (strcmp(action, "favorite") == 0) { bm.favorite = true; }
            else if (strcmp(action, "unfavorite") == 0) { bm.favorite = false; }
            else {
                if (om) { crypto_wipe(om, strlen(om)); lockfast_secret_free(om); }
                if (os) { crypto_wipe(os, strlen(os)); lockfast_secret_free(os); }
                tx_ok = false;
                break;
            }
            char *nm = bridge_rebuild_ext_meta_json(&bm, hp ? om : NULL, NULL, NULL);
            tx_ok = nm && db_ext_set_entry(tsl->s.db, tsl->s.dek, eid, nm, (hp && os) ? os : "{}");
            if (tx_ok) affected++;
            if (om) { crypto_wipe(om, strlen(om)); lockfast_secret_free(om); }
            if (os) { crypto_wipe(os, strlen(os)); lockfast_secret_free(os); }
            if (nm) { crypto_wipe(nm, strlen(nm)); free(nm); }
        }
        lockfast_secret_free(be);

        if (tx_ok) {
            for (size_t q = 0U; q < started_tx; q++) {
                if (sqlite3_exec(tx_slots[q]->s.db, tx_nested[q] ? "RELEASE SAVEPOINT lf_bm;" : "COMMIT;",
                                 NULL, NULL, NULL) != SQLITE_OK) {
                    tx_ok = false;
                }
            }
        }
        if (!tx_ok) {
            for (size_t q = 0U; q < started_tx; q++) {
                (void)sqlite3_exec(tx_slots[q]->s.db,
                                   tx_nested[q] ? "ROLLBACK TO SAVEPOINT lf_bm; RELEASE SAVEPOINT lf_bm;" : "ROLLBACK;",
                                   NULL, NULL, NULL);
            }
            if (!serve_mode) {
                for (size_t q = 0U; q < tx_cnt; q++) slot_lock(tx_slots[q]);
            }
            free(targets);
            return json_err_us("Multi-vault bulk operation failed", elapsed_us_since(t0));
        }

        for (size_t q = 0U; q < tx_cnt; q++) {
            slot_checkpoint_passive(tx_slots[q]);
            if (!serve_mode) slot_lock(tx_slots[q]);
        }
        free(targets);
        printf("{\"ok\":true,\"affected\":%zu,\"elapsedUs\":%" PRIu64 "}\n", affected, elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    if (strcmp(cmd, "list") == 0) {
        return cmd_handle_list_multi(ctx, serve_mode, target_vault_uuid, argc, argv, t0);
    }
    if (strcmp(cmd, "audit") == 0) {
        return cmd_handle_audit_multi(ctx, serve_mode, target_vault_uuid, t0);
    }
    if (strcmp(cmd, "totp-all") == 0) {
        return cmd_handle_totp_all_multi(ctx, serve_mode, target_vault_uuid, t0);
    }

    bool is_passive_cmd = (strcmp(cmd, "totp") == 0 && argc >= 2 && strcmp(argv[1], "passive") == 0);

    const char *open_err = "Failed";
    BridgeVaultSlot *slot = ctx_resolve_target_slot(ctx, target_vault_uuid, &open_err);
    if (!slot || !slot_verify_or_unlock_via_agent(ctx, slot, !is_passive_cmd, &open_err)) {
        return json_err_us(open_err, elapsed_us_since(t0));
    }
    session_set_passive_read(&slot->s, is_passive_cmd);

    int rc = 0;
    bool item_transaction = (strcmp(cmd, "duplicate") == 0);
    if (item_transaction && sqlite3_exec(slot->s.db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
        return json_err_us("Could not start item transaction", elapsed_us_since(t0));

    bool inspect_snapshot = strcmp(cmd, "inspect") == 0;
    if (inspect_snapshot && sqlite3_exec(slot->s.db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK)
        return json_err_us("Could not open item snapshot", elapsed_us_since(t0));

    if (strcmp(cmd, "inspect") == 0 || strcmp(cmd, "reveal") == 0 || strcmp(cmd, "totp") == 0) {
        int64_t id = 0;
        if (argc < 1 || !vault_parse_entry_id(argv[0], &id)) {
            rc = json_err_us("Invalid entry ID", elapsed_us_since(t0));
            goto done;
        }
        ServiceItemDetail detail;
        ServiceStatus st = SVC_OK;
        char err_buf[256] = {0};
        if (!service_get_item(&slot->s, id, &detail, &st, err_buf, sizeof(err_buf))) {
            rc = json_err_us(err_buf[0] != '\0' ? err_buf : "Entry not found or decryption failed",
                             elapsed_us_since(t0));
            goto done;
        }
        VaultEntry *e = &detail.entry;
        const char *ext_meta = detail.ext_meta_json;
        const char *ext_sec = detail.ext_sec_json;

        char code[16] = {0};
        uint32_t rem_sec = 0U, period_sec = 30U, digits = 6U;
        bool has_totp = (e->totp[0] != '\0');
        if (has_totp) {
            time_t now = time(NULL);
            if (now < 0 || !totp_generate_ex(e->totp, (int64_t)now, code, sizeof(code),
                                             &rem_sec, &period_sec, &digits)) {
                code[0] = '\0';
            }
        }

        if (strcmp(cmd, "totp") == 0) {
            printf("{\"ok\":true,\"hasTotp\":%s,\"totpCode\":", has_totp ? "true" : "false");
            print_json_str(code);
            printf(",\"totpRemainingSec\":%u,\"totpPeriodSec\":%u,\"totpDigits\":%u,\"elapsedUs\":%" PRIu64 "}\n",
                   rem_sec, period_sec, digits, elapsed_us_since(t0));
            fflush(stdout);
            crypto_wipe(code, sizeof(code));
            service_detail_free(&detail);
            goto done;
        }

        if (strcmp(cmd, "reveal") == 0) {
            const char *field = (argc >= 2) ? argv[1] : "password";
            if (strcmp(field, "all-edit") == 0) {
                char *ln = ext_sec ? bjson_get_str_alloc(ext_sec, "longNotes") : NULL;
                const char *notes_out = (ln && ln[0] != '\0') ? ln : e->notes;
                const char *secs = NULL;
                size_t secs_len = 0U;
                bool has_secs = (ext_sec &&
                                 bjson_member(ext_sec, strlen(ext_sec), "sections", &secs, &secs_len) &&
                                 secs_len >= 2U && secs[0] == '[');
                fputs("{\"ok\":true,\"password\":", stdout);
                print_json_str(e->password);
                fputs(",\"notes\":", stdout);
                print_json_str(notes_out);
                fputs(",\"totpSpec\":", stdout);
                print_json_str(e->totp);
                fputs(",\"sections\":", stdout);
                if (has_secs) fwrite(secs, 1U, secs_len, stdout);
                else fputs("[]", stdout);
                printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
                fflush(stdout);
                if (ln) { crypto_wipe(ln, strlen(ln)); free(ln); }
            } else if (strcmp(field, "notes") == 0) {
                char *ln = ext_sec ? bjson_get_str_alloc(ext_sec, "longNotes") : NULL;
                fputs("{\"ok\":true,\"value\":", stdout);
                print_json_str((ln && ln[0] != '\0') ? ln : e->notes);
                printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
                fflush(stdout);
                if (ln) { crypto_wipe(ln, strlen(ln)); free(ln); }
            } else if (strcmp(field, "totpSpec") == 0) {
                fputs("{\"ok\":true,\"value\":", stdout);
                print_json_str(e->totp);
                printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
                fflush(stdout);
            } else if (strcmp(field, "totpUri") == 0) {
                char *uri = bridge_build_otpauth_uri(e);
                fputs("{\"ok\":true,\"value\":", stdout);
                print_json_str(uri ? uri : "");
                printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
                fflush(stdout);
                if (uri) { crypto_wipe(uri, strlen(uri)); free(uri); }
            } else if (strncmp(field, "sec:", 4) == 0) {
                char *val = ext_sec ? bridge_find_sec_field_value(ext_sec, field + 4) : NULL;
                fputs("{\"ok\":true,\"value\":", stdout);
                print_json_str(val ? val : "");
                printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
                fflush(stdout);
                if (val) { crypto_wipe(val, strlen(val)); free(val); }
            } else if (strncmp(field, "hist:", 5) == 0) {
                unsigned long hi = 0;
                char *val = NULL;
                if (sscanf(field + 5, "%lu", &hi) == 1 && ext_sec) {
                    const char *pwh = NULL, *hel = NULL, *vp = NULL;
                    size_t pl = 0U, hell = 0U, vl = 0U;
                    if (bjson_member(ext_sec, strlen(ext_sec), "pwHistory", &pwh, &pl) &&
                        bjson_arr_get(pwh, pl, (size_t)hi, &hel, &hell) &&
                        bjson_member(hel, hell, "value", &vp, &vl)) {
                        val = bjson_unquote_alloc(vp, vl);
                    }
                }
                fputs("{\"ok\":true,\"value\":", stdout);
                print_json_str(val ? val : "");
                printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
                fflush(stdout);
                if (val) { crypto_wipe(val, strlen(val)); free(val); }
            } else {
                fputs("{\"ok\":true,\"value\":", stdout);
                print_json_str(e->password);
                printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
                fflush(stdout);
            }
            crypto_wipe(code, sizeof(code));
            service_detail_free(&detail);
            goto done;
        }

        char pk_summary[512] = {0};
        vault_passkey_format_summary(&e->passkey, pk_summary, sizeof(pk_summary));
        uint32_t ent = 0, score = 0;
        const char *tier = "empty";
        model_eval_password_strength(e->password, &ent, &score, &tier);

        printf("{\"ok\":true,\"entry\":{\"id\":%" PRId64 ",\"uuid\":", e->id);
        print_json_str(detail.uuid_hex);
        fputs(",\"vaultUuid\":", stdout);
        print_json_str(slot->vault_uuid);
        fputs(",\"title\":", stdout);
        print_json_str(e->title);
        fputs(",\"username\":", stdout);
        print_json_str(e->username);
        fputs(",\"url\":", stdout);
        print_json_str(e->url);
        fputs(",\"folder\":", stdout);
        print_json_str(e->folder);
        fputs(",\"collection\":", stdout);
        print_json_str(e->collection);
        fputs(",\"revision\":", stdout);
        print_json_str(detail.revision);
        fputs(",\"createdAt\":", stdout);
        print_json_str(detail.created_at);
        printf(",\"hasPassword\":%s,\"passwordLen\":%zu,\"entropyBits\":%u,\"strengthScore\":%u,\"strengthTier\":",
               e->password[0] != '\0' ? "true" : "false",
               strlen(e->password),
               ent,
               score);
        print_json_str(tier);
        printf(",\"hasNotes\":%s,\"hasTotp\":%s,\"totpCode\":",
               e->notes[0] != '\0' ? "true" : "false",
               has_totp ? "true" : "false");
        print_json_str(code);
        printf(",\"totpRemainingSec\":%u,\"totpPeriodSec\":%u,\"totpDigits\":%u,\"hasPasskey\":%s,\"passkeySummary\":",
               rem_sec,
               period_sec,
               digits,
               e->passkey.present ? "true" : "false");
        print_json_str(pk_summary);
        fputs(",\"passkey\":", stdout);
        print_passkey_json(&e->passkey);
        bridge_emit_ext_meta_members(ext_meta);
        bridge_emit_inspect_sec(ext_sec);
        printf("},\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);

        crypto_wipe(code, sizeof(code));
        service_detail_free(&detail);
        goto done;
    }

    if (strcmp(cmd, "copy") == 0) {
        int64_t id = 0;
        if (argc < 2 || !vault_parse_entry_id(argv[0], &id)) {
            rc = json_err_us("Invalid arguments", elapsed_us_since(t0));
            goto done;
        }
        const char *field = argv[1];
        VaultEntry *e = sodium_malloc(sizeof(*e));
        if (!e) {
            rc = json_err_us("Out of locked memory", elapsed_us_since(t0));
            goto done;
        }
        memset(e, 0, sizeof(*e));
        if (!session_get_entry(&slot->s, id, e)) {
            lockfast_secret_free(e);
            rc = json_err_us("Entry not found", elapsed_us_since(t0));
            goto done;
        }
        char *ext_sec = NULL;
        bool has_ext = false;
        if ((strcmp(field, "notes") == 0 || strncmp(field, "sec:", 4) == 0 || strncmp(field, "hist:", 5) == 0) &&
            !session_ext_get_entry(&slot->s, id, NULL, &ext_sec, &has_ext)) {
            crypto_wipe(e, sizeof(*e));
            lockfast_secret_free(e);
            rc = json_err_us("Failed reading extended entry fields", elapsed_us_since(t0));
            goto done;
        }

        bool copied = false;
        uint32_t rem_sec = 0;
        if (strcmp(field, "username") == 0) {
            if (e->username[0] == '\0') {
                if (ext_sec) { crypto_wipe(ext_sec, strlen(ext_sec)); lockfast_secret_free(ext_sec); }
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Entry has no username", elapsed_us_since(t0));
                goto done;
            }
            copied = clipboard_copy_secret(e->username);
        } else if (strcmp(field, "totp") == 0) {
            if (e->totp[0] == '\0') {
                if (ext_sec) { crypto_wipe(ext_sec, strlen(ext_sec)); lockfast_secret_free(ext_sec); }
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Entry has no TOTP configured", elapsed_us_since(t0));
                goto done;
            }
            char code[16] = {0};
            time_t now = time(NULL);
            if (now >= 0 && totp_generate(e->totp, (int64_t)now, code, sizeof(code), &rem_sec)) {
                copied = clipboard_copy_secret(code);
            }
            crypto_wipe(code, sizeof(code));
        } else if (strcmp(field, "notes") == 0) {
            char *ln = (has_ext && ext_sec) ? bjson_get_str_alloc(ext_sec, "longNotes") : NULL;
            const char *src = (ln && ln[0] != '\0') ? ln : e->notes;
            if (src[0] == '\0') {
                if (ln) { crypto_wipe(ln, strlen(ln)); free(ln); }
                if (ext_sec) { crypto_wipe(ext_sec, strlen(ext_sec)); lockfast_secret_free(ext_sec); }
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Entry has no notes", elapsed_us_since(t0));
                goto done;
            }
            copied = clipboard_copy_secret(src);
            if (ln) { crypto_wipe(ln, strlen(ln)); free(ln); }
        } else if (strncmp(field, "sec:", 4) == 0) {
            char *val = (has_ext && ext_sec) ? bridge_find_sec_field_value(ext_sec, field + 4) : NULL;
            if (!val || val[0] == '\0') {
                if (val) { crypto_wipe(val, strlen(val)); free(val); }
                if (ext_sec) { crypto_wipe(ext_sec, strlen(ext_sec)); lockfast_secret_free(ext_sec); }
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Field is empty or missing", elapsed_us_since(t0));
                goto done;
            }
            copied = clipboard_copy_secret(val);
            crypto_wipe(val, strlen(val));
            free(val);
        } else if (strncmp(field, "hist:", 5) == 0) {
            unsigned long hi = 0;
            char *val = NULL;
            if (sscanf(field + 5, "%lu", &hi) == 1 && has_ext && ext_sec) {
                const char *pwh = NULL, *hel = NULL, *vp = NULL;
                size_t pl = 0U, hell = 0U, vl = 0U;
                if (bjson_member(ext_sec, strlen(ext_sec), "pwHistory", &pwh, &pl) &&
                    bjson_arr_get(pwh, pl, (size_t)hi, &hel, &hell) &&
                    bjson_member(hel, hell, "value", &vp, &vl)) {
                    val = bjson_unquote_alloc(vp, vl);
                }
            }
            if (!val || val[0] == '\0') {
                if (val) { crypto_wipe(val, strlen(val)); free(val); }
                if (ext_sec) { crypto_wipe(ext_sec, strlen(ext_sec)); lockfast_secret_free(ext_sec); }
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Historical password missing", elapsed_us_since(t0));
                goto done;
            }
            copied = clipboard_copy_secret(val);
            crypto_wipe(val, strlen(val));
            free(val);
        } else {
            if (e->password[0] == '\0') {
                if (ext_sec) { crypto_wipe(ext_sec, strlen(ext_sec)); lockfast_secret_free(ext_sec); }
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Entry has no password", elapsed_us_since(t0));
                goto done;
            }
            copied = clipboard_copy_secret(e->password);
        }
        if (ext_sec) { crypto_wipe(ext_sec, strlen(ext_sec)); lockfast_secret_free(ext_sec); }
        crypto_wipe(e, sizeof(*e));
        lockfast_secret_free(e);
        if (!copied) {
            rc = json_err_us("Clipboard unavailable (install wl-copy or xclip)", elapsed_us_since(t0));
            goto done;
        }
        printf("{\"ok\":true,\"remainingSec\":%u,\"elapsedUs\":%" PRIu64 "}\n",
               rem_sec, elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "add") == 0) {
        if (line_count < 8) {
            rc = json_err_us("Missing entry fields", elapsed_us_since(t0));
            goto done;
        }
        const char *ext_meta_in = (line_count >= 9 && lines[8] && lines[8][0] != '\0') ? lines[8] : NULL;
        const char *ext_sec_in = (line_count >= 10 && lines[9] && lines[9][0] != '\0') ? lines[9] : NULL;
        if ((ext_meta_in && (ext_meta_in[0] != '{' || !bjson_is_valid(ext_meta_in))) ||
            (ext_sec_in && (ext_sec_in[0] != '{' || !bjson_is_valid(ext_sec_in)))) {
            rc = json_err_us("Invalid extended JSON metadata", elapsed_us_since(t0));
            goto done;
        }

        ServiceItemInput in;
        memset(&in, 0, sizeof(in));
        in.has_title = true;
        in.title = lines[0];
        in.has_username = true;
        in.username = lines[1];
        in.has_url = true;
        in.url = lines[2];
        in.has_folder = true;
        in.folder = lines[3];
        in.has_collection = true;
        in.collection = lines[4];
        in.has_password = true;
        in.password = lines[5];
        in.has_totp = true;
        in.totp = lines[7];
        in.ext_meta_patch = ext_meta_in;
        in.ext_sec_patch = ext_sec_in;

        const char *ln_p = NULL;
        size_t ln_pl = 0U;
        if (!ext_sec_in || bjson_member_ex(ext_sec_in, strlen(ext_sec_in), "longNotes", &ln_p, &ln_pl) <= 0) {
            in.has_notes = true;
            in.notes = lines[6];
        }

        int64_t new_id = 0;
        char rev_out[DB_REVISION_CAP] = {0};
        ServiceStatus st = SVC_OK;
        char err_buf[256] = {0};
        if (!service_save_item(&slot->s, 0, NULL, &in, &new_id, rev_out, sizeof(rev_out),
                               &st, err_buf, sizeof(err_buf))) {
            rc = json_err_us(err_buf[0] != '\0' ? err_buf : "Failed saving item", elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        printf("{\"ok\":true,\"id\":%" PRId64 ",\"vaultUuid\":", new_id);
        print_json_str(slot->vault_uuid);
        fputs(",\"revision\":", stdout);
        print_json_str(rev_out);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "update") == 0) {
        int64_t id = 0;
        if (argc < 1 || !vault_parse_entry_id(argv[0], &id) || line_count < 10) {
            rc = json_err_us("Invalid update arguments", elapsed_us_since(t0));
            goto done;
        }
        if (argc != 2 || argv[1][0] == '\0') {
            rc = json_err_us("Item changed. Reopen the item before saving.", elapsed_us_since(t0));
            goto done;
        }

        const char *ext_meta_in = (line_count >= 11 && lines[10] && strcmp(lines[10], "keep") != 0 && lines[10][0] != '\0')
                                      ? lines[10]
                                      : NULL;
        const char *ext_sec_in = (line_count >= 12 && lines[11] && strcmp(lines[11], "keep") != 0 && lines[11][0] != '\0')
                                     ? lines[11]
                                     : NULL;
        if ((ext_meta_in && (ext_meta_in[0] != '{' || !bjson_is_valid(ext_meta_in))) ||
            (ext_sec_in && (ext_sec_in[0] != '{' || !bjson_is_valid(ext_sec_in)))) {
            rc = json_err_us("Invalid extended JSON metadata", elapsed_us_since(t0));
            goto done;
        }

        ServiceItemInput in;
        memset(&in, 0, sizeof(in));
        in.has_title = true;
        in.title = lines[0];
        in.has_username = true;
        in.username = lines[1];
        in.has_url = true;
        in.url = lines[2];
        in.has_folder = true;
        in.folder = lines[3];
        in.has_collection = true;
        in.collection = lines[4];

        if (strcmp(lines[5], "clear") == 0) {
            in.has_password = true;
            in.password = "";
        } else if (strcmp(lines[5], "set") == 0) {
            in.has_password = true;
            in.password = lines[6];
        }

        if (strcmp(lines[8], "clear") == 0) {
            in.has_totp = true;
            in.totp = "";
        } else if (strcmp(lines[8], "set") == 0) {
            in.has_totp = true;
            in.totp = lines[9];
        }

        bool keep_notes = (line_count >= 13 && lines[12] && strcmp(lines[12], "keep-notes") == 0);
        const char *ln_p = NULL;
        size_t ln_pl = 0U;
        if (!keep_notes &&
            (!ext_sec_in || bjson_member_ex(ext_sec_in, strlen(ext_sec_in), "longNotes", &ln_p, &ln_pl) <= 0)) {
            in.has_notes = true;
            in.notes = lines[7];
        }
        in.ext_meta_patch = ext_meta_in;
        in.ext_sec_patch = ext_sec_in;

        char rev_out[DB_REVISION_CAP] = {0};
        ServiceStatus st = SVC_OK;
        char err_buf[256] = {0};
        if (!service_save_item(&slot->s, id, argv[1], &in, NULL, rev_out, sizeof(rev_out),
                               &st, err_buf, sizeof(err_buf))) {
            rc = json_err_us(err_buf[0] != '\0' ? err_buf : "Failed updating item", elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        fputs("{\"ok\":true,\"vaultUuid\":", stdout);
        print_json_str(slot->vault_uuid);
        fputs(",\"revision\":", stdout);
        print_json_str(rev_out);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "set-meta") == 0) {
        /* set-meta <id> ; lines[0..10]: favMode, archMode, trashMode, folderMode, folderVal, collMode, collVal, tagsMode, tagsJson, typeMode, typeVal */
        int64_t id = 0;
        if (argc < 1 || !vault_parse_entry_id(argv[0], &id) || line_count < 3) {
            rc = json_err_us("Invalid set-meta arguments", elapsed_us_since(t0));
            goto done;
        }

        BjBuf mb = {0};
        bool patch_ok = bj_buf_ch(&mb, '{');
        bool first = true;

        if (patch_ok && (strcmp(lines[0], "true") == 0 || strcmp(lines[0], "false") == 0)) {
            patch_ok = bj_buf_cstr(&mb, "\"favorite\":") && bj_buf_cstr(&mb, lines[0]);
            first = false;
        }
        if (patch_ok && (strcmp(lines[1], "true") == 0 || strcmp(lines[1], "false") == 0)) {
            patch_ok = (first || bj_buf_ch(&mb, ',')) &&
                       bj_buf_cstr(&mb, "\"archived\":") &&
                       bj_buf_cstr(&mb, lines[1]);
            first = false;
        }
        if (patch_ok && (strcmp(lines[2], "trash") == 0 || strcmp(lines[2], "restore") == 0)) {
            int64_t tv = (strcmp(lines[2], "trash") == 0) ? wall_now_ms() : 0;
            patch_ok = (first || bj_buf_ch(&mb, ',')) &&
                       bj_buf_cstr(&mb, "\"trashedAt\":") &&
                       bj_buf_fmt(&mb, "%" PRId64, tv);
            first = false;
        }
        if (patch_ok && line_count >= 9 && strcmp(lines[7], "set") == 0) {
            if (!lines[8] || lines[8][0] != '[' || !bjson_is_valid(lines[8])) {
                bj_buf_free(&mb);
                rc = json_err_us("Invalid tags array", elapsed_us_since(t0));
                goto done;
            }
            patch_ok = (first || bj_buf_ch(&mb, ',')) &&
                       bj_buf_cstr(&mb, "\"tags\":") &&
                       bj_buf_cstr(&mb, lines[8]);
            first = false;
        }
        if (patch_ok && line_count >= 11 && strcmp(lines[9], "set") == 0 && lines[10][0] != '\0') {
            patch_ok = (first || bj_buf_ch(&mb, ',')) &&
                       bj_buf_cstr(&mb, "\"itemType\":") &&
                       bj_buf_json_str(&mb, lines[10]);
            first = false;
        }
        if (patch_ok) patch_ok = bj_buf_ch(&mb, '}');
        if (!patch_ok || !mb.data) {
            bj_buf_free(&mb);
            rc = json_err_us("Out of memory serializing item metadata", elapsed_us_since(t0));
            goto done;
        }

        ServiceItemInput in;
        memset(&in, 0, sizeof(in));
        if (line_count >= 5 && strcmp(lines[3], "set") == 0) {
            in.has_folder = true;
            in.folder = lines[4];
        }
        if (line_count >= 7 && strcmp(lines[5], "set") == 0) {
            in.has_collection = true;
            in.collection = lines[6];
        }
        in.ext_meta_patch = mb.data;

        char rev_out[DB_REVISION_CAP] = {0};
        ServiceStatus st = SVC_OK;
        char err_buf[256] = {0};
        bool ok = service_save_item(&slot->s, id, NULL, &in, NULL, rev_out, sizeof(rev_out),
                                    &st, err_buf, sizeof(err_buf));
        bj_buf_free(&mb);
        if (!ok) {
            rc = json_err_us(err_buf[0] != '\0' ? err_buf : "Failed updating item metadata",
                             elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        fputs("{\"ok\":true,\"revision\":", stdout);
        print_json_str(rev_out);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "migrate-v4") == 0) {
        if (line_count < 1 || !lines[0] || lines[0][0] == '\0') {
            rc = json_err_us("Master password required", elapsed_us_since(t0));
            goto done;
        }
        char bk_path[1200] = {0};
        uint32_t rnd = randombytes_random();
        int bn = snprintf(bk_path, sizeof(bk_path), "%s.pre-v4-%" PRId64 "-%08" PRIx32 ".bk4",
                          slot->vault_path, wall_now_ms() / INT64_C(1000), rnd);
        const char *use_bk = (bn > 0 && (size_t)bn < sizeof(bk_path)) ? bk_path : NULL;
        size_t backfilled = 0U;
        ServiceStatus st = SVC_OK;
        char err_buf[256] = {0};
        if (!service_migrate_v4(&slot->s, lines[0], use_bk, &backfilled, &st, err_buf, sizeof(err_buf))) {
            rc = json_err_us(err_buf[0] != '\0' ? err_buf : "Vault v4 migration failed",
                             elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        printf("{\"ok\":true,\"extSchemaVersion\":4,\"backfilled\":%zu,\"backupPath\":", backfilled);
        print_json_str(use_bk ? use_bk : "");
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "duplicate") == 0) {
        int64_t id = 0;
        if (argc < 1 || !vault_parse_entry_id(argv[0], &id)) {
            rc = json_err_us("Invalid entry ID", elapsed_us_since(t0));
            goto done;
        }
        VaultEntry *e = sodium_malloc(sizeof(*e));
        if (!e) { rc = json_err_us("Out of locked memory", elapsed_us_since(t0)); goto done; }
        memset(e, 0, sizeof(*e));
        if (!session_get_entry(&slot->s, id, e)) {
            lockfast_secret_free(e);
            rc = json_err_us("Entry not found", elapsed_us_since(t0));
            goto done;
        }
        char orig_title[MAX_TITLE_LEN];
        snprintf(orig_title, sizeof(orig_title), "%s", e->title);
        size_t o_len = strlen(orig_title);
        static const char suffix[] = " (Copy)";
        size_t max_base = (sizeof(e->title) - 1U) - (sizeof(suffix) - 1U);
        if (o_len > max_base) orig_title[max_base] = '\0';
        snprintf(e->title, sizeof(e->title), "%s%s", orig_title, suffix);
        memset(&e->passkey, 0, sizeof(e->passkey)); /* Passkeys stay bound to original item */

        char *orig_meta = NULL, *orig_sec = NULL;
        bool has_orig = false;
        if (!session_ext_get_entry(&slot->s, id, &orig_meta, &orig_sec, &has_orig)) {
            crypto_wipe(e, sizeof(*e));
            lockfast_secret_free(e);
            rc = json_err_us("Failed reading extended fields", elapsed_us_since(t0));
            goto done;
        }

        int64_t new_id = 0;
        BridgeExtMeta bm;
        bridge_parse_ext_meta(has_orig ? orig_meta : NULL, &bm);
        bm.favorite = false;
        bm.archived = false;
        bm.trashed_at = 0;
        bm.updated_at = wall_now_ms();
        char *dup_meta = bridge_rebuild_ext_meta_json(&bm, has_orig ? orig_meta : NULL, NULL, NULL);
        /* Use the source fields as new content without carrying over its password history. */
        char *dup_sec = has_orig ? bjson_merge_objects(orig_sec, "{\"pwHistory\":[]}") : NULL;
        e->id = 0;
        bool saved = session_save_item(&slot->s, e, dup_meta, has_orig ? dup_sec : "{}", &new_id);
        crypto_wipe(e, sizeof(*e));
        lockfast_secret_free(e);
        if (orig_meta) { crypto_wipe(orig_meta, strlen(orig_meta)); lockfast_secret_free(orig_meta); }
        if (orig_sec) { crypto_wipe(orig_sec, strlen(orig_sec)); lockfast_secret_free(orig_sec); }
        if (dup_meta) { crypto_wipe(dup_meta, strlen(dup_meta)); free(dup_meta); }
        if (dup_sec) { crypto_wipe(dup_sec, strlen(dup_sec)); free(dup_sec); }

        if (!saved || sqlite3_exec(slot->s.db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
            rc = json_err_us("Failed committing complete item", elapsed_us_since(t0));
            goto done;
        }
        item_transaction = false;
        slot_checkpoint_passive(slot);
        printf("{\"ok\":true,\"id\":%" PRId64 ",\"vaultUuid\":", new_id);
        print_json_str(slot->vault_uuid);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "bulk") == 0) {
        /* bulk <action> ; lines[0]: comma-separated IDs ; optional lines[1]: folder target */
        if (argc < 1 || line_count < 1 || lines[0][0] == '\0') {
            rc = json_err_us("Invalid bulk action arguments", elapsed_us_since(t0));
            goto done;
        }
        const char *action = argv[0];
        const char *folder_arg = (line_count >= 2) ? lines[1] : "";
        bool nested = (sqlite3_get_autocommit(slot->s.db) == 0);
        char *err_sql = NULL;
        if (sqlite3_exec(slot->s.db, nested ? "SAVEPOINT lf_bulk;" : "BEGIN IMMEDIATE;", NULL, NULL, &err_sql) != SQLITE_OK) {
            sqlite3_free(err_sql);
            rc = json_err_us("Failed starting bulk transaction", elapsed_us_since(t0));
            goto done;
        }

        size_t affected = 0U;
        bool bulk_ok = true;
        int64_t now_ms = wall_now_ms();
        const char *p = lines[0];
        VaultEntry *e = sodium_malloc(sizeof(*e));
        if (!e) bulk_ok = false;

        while (bulk_ok && *p != '\0') {
            while (*p == ',' || *p == ' ') p++;
            if (*p == '\0') break;
            char id_tok[32];
            size_t t = 0U;
            while (*p != '\0' && *p != ',' && t + 1U < sizeof(id_tok)) {
                id_tok[t++] = *p++;
            }
            id_tok[t] = '\0';
            int64_t eid = 0;
            if (!vault_parse_entry_id(id_tok, &eid)) {
                bulk_ok = false;
                break;
            }

            if (strcmp(action, "delete") == 0) {
                bool del = false;
                bulk_ok = db_delete_entry(slot->s.db, eid, &del) && del;
                if (bulk_ok) affected++;
                continue;
            }
            if (strcmp(action, "move") == 0) {
                memset(e, 0, sizeof(*e));
                bulk_ok = db_get_entry(slot->s.db, slot->s.dek, eid, e);
                if (bulk_ok) {
                    snprintf(e->folder, sizeof(e->folder), "%s", folder_arg);
                    bool upd = false;
                    bulk_ok = strlen(folder_arg) < sizeof(e->folder) && vault_entry_is_valid(e) &&
                              db_update_entry(slot->s.db, slot->s.dek, e, &upd) && upd;
                    if (bulk_ok) affected++;
                    crypto_wipe(e, sizeof(*e));
                }
                continue;
            }

            char *om = NULL, *os = NULL;
            bool hp = false;
            if (!db_ext_get_entry(slot->s.db, slot->s.dek, eid, &om, &os, &hp)) {
                bulk_ok = false;
                break;
            }
            BridgeExtMeta bm;
            bridge_parse_ext_meta(hp ? om : NULL, &bm);
            if (strcmp(action, "trash") == 0) { bm.trashed_at = now_ms; bm.favorite = false; }
            else if (strcmp(action, "restore") == 0) { bm.trashed_at = 0; }
            else if (strcmp(action, "archive") == 0) { bm.archived = true; }
            else if (strcmp(action, "unarchive") == 0) { bm.archived = false; }
            else if (strcmp(action, "favorite") == 0) { bm.favorite = true; }
            else if (strcmp(action, "unfavorite") == 0) { bm.favorite = false; }
            else {
                if (om) { crypto_wipe(om, strlen(om)); lockfast_secret_free(om); }
                if (os) { crypto_wipe(os, strlen(os)); lockfast_secret_free(os); }
                bulk_ok = false;
                break;
            }
            char *nm = bridge_rebuild_ext_meta_json(&bm, hp ? om : NULL, NULL, NULL);
            bulk_ok = nm && db_ext_set_entry(slot->s.db, slot->s.dek, eid, nm, (hp && os) ? os : "{}");
            if (bulk_ok) affected++;
            if (om) { crypto_wipe(om, strlen(om)); lockfast_secret_free(om); }
            if (os) { crypto_wipe(os, strlen(os)); lockfast_secret_free(os); }
            if (nm) { crypto_wipe(nm, strlen(nm)); free(nm); }
        }
        lockfast_secret_free(e);

        if (bulk_ok) {
            if (sqlite3_exec(slot->s.db, nested ? "RELEASE SAVEPOINT lf_bulk;" : "COMMIT;", NULL, NULL, &err_sql) != SQLITE_OK) {
                sqlite3_free(err_sql);
                bulk_ok = false;
            }
        }
        if (!bulk_ok) {
            (void)sqlite3_exec(slot->s.db,
                               nested ? "ROLLBACK TO SAVEPOINT lf_bulk; RELEASE SAVEPOINT lf_bulk;" : "ROLLBACK;",
                               NULL, NULL, &err_sql);
            sqlite3_free(err_sql);
            rc = json_err_us("Bulk operation failed", elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        printf("{\"ok\":true,\"affected\":%zu,\"elapsedUs\":%" PRIu64 "}\n",
               affected, elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "empty-trash") == 0) {
        DbExtMetaItem *ext_items = NULL;
        size_t ext_count = 0U;
        if (!session_ext_list_meta(&slot->s, &ext_items, &ext_count)) {
            rc = json_err_us("Failed to inspect trashed entries", elapsed_us_since(t0));
            goto done;
        }
        bool nested = (sqlite3_get_autocommit(slot->s.db) == 0);
        char *err_sql = NULL;
        if (sqlite3_exec(slot->s.db, nested ? "SAVEPOINT lf_empty;" : "BEGIN IMMEDIATE;", NULL, NULL, &err_sql) != SQLITE_OK) {
            sqlite3_free(err_sql);
            db_ext_meta_list_free(ext_items, ext_count);
            rc = json_err_us("Failed starting transaction", elapsed_us_since(t0));
            goto done;
        }
        size_t deleted_cnt = 0U;
        bool ok = true;
        for (size_t i = 0U; i < ext_count; i++) {
            BridgeExtMeta bm;
            bridge_parse_ext_meta(ext_items[i].ext_meta_json, &bm);
            if (bm.trashed_at > 0) {
                bool del = false;
                if (!db_delete_entry(slot->s.db, ext_items[i].entry_id, &del)) {
                    ok = false;
                    break;
                }
                if (del) deleted_cnt++;
            }
        }
        db_ext_meta_list_free(ext_items, ext_count);
        if (ok && sqlite3_exec(slot->s.db, nested ? "RELEASE SAVEPOINT lf_empty;" : "COMMIT;", NULL, NULL, &err_sql) != SQLITE_OK) {
            sqlite3_free(err_sql);
            ok = false;
        }
        if (!ok) {
            (void)sqlite3_exec(slot->s.db,
                               nested ? "ROLLBACK TO SAVEPOINT lf_empty; RELEASE SAVEPOINT lf_empty;" : "ROLLBACK;",
                               NULL, NULL, &err_sql);
            sqlite3_free(err_sql);
            rc = json_err_us("Failed to empty trash", elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        printf("{\"ok\":true,\"deleted\":%zu,\"elapsedUs\":%" PRIu64 "}\n",
               deleted_cnt, elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "prefs-get") == 0) {
        char *prefs = NULL;
        bool present = false;
        if (!session_ext_get_prefs(&slot->s, &prefs, &present)) {
            rc = json_err_us("Failed to read vault preferences", elapsed_us_since(t0));
            goto done;
        }
        fputs("{\"ok\":true,\"prefs\":", stdout);
        if (present && prefs && bjson_is_valid(prefs) && prefs[0] == '{') {
            fputs(prefs, stdout);
        } else {
            fputs("{}", stdout);
        }
        if (prefs) {
            crypto_wipe(prefs, strlen(prefs));
            lockfast_secret_free(prefs);
        }
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "prefs-set") == 0) {
        if (line_count < 1 || !lines[0] || lines[0][0] != '{' || !bjson_is_valid(lines[0])) {
            rc = json_err_us("Preferences JSON object required", elapsed_us_since(t0));
            goto done;
        }
        if (!session_ext_set_prefs(&slot->s, lines[0])) {
            rc = json_err_us("Failed to save vault preferences", elapsed_us_since(t0));
            goto done;
        }
        slot_sync_prefs_timeout(ctx, slot, lines[0]);
        if (!slot_can_use_agent(ctx, slot)) {
            if (slot->agent_cached) {
                (void)session_lock_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
                slot->agent_cached = false;
            }
        } else if (!slot->agent_cached && serve_mode) {
            slot->agent_cached = session_cache_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
        }
        slot_checkpoint_passive(slot);
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "delete") == 0) {
        int64_t id = 0;
        if (argc < 1 || !vault_parse_entry_id(argv[0], &id)) {
            rc = json_err_us("Invalid entry ID", elapsed_us_since(t0));
            goto done;
        }
        bool deleted = false;
        bool ok = session_delete_entry(&slot->s, id, &deleted);
        if (!ok || !deleted) {
            rc = json_err_us("Failed to delete entry", elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "change-master") == 0) {
        if (line_count < 2 || strlen(lines[1]) < 8U ||
            strlen(lines[0]) >= MAX_PASS_LEN || strlen(lines[1]) >= MAX_PASS_LEN) {
            rc = json_err_us("New master password must be 8..255 characters", elapsed_us_since(t0));
            goto done;
        }
        bool ok = session_change_master_password(&slot->s, lines[0], lines[1]);
        if (ok) {
            slot_checkpoint_passive(slot);
            if (slot_can_use_agent(ctx, slot)) {
                slot->agent_cached = session_cache_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
            } else {
                (void)session_lock_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
                slot->agent_cached = false;
            }
        }
        if (!ok) {
            rc = json_err_us("Current master password incorrect or update failed", elapsed_us_since(t0));
            goto done;
        }
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "keyslots") == 0) {
        KeyslotInfo *kslots = NULL;
        size_t count = 0;
        bool ok = session_list_keyslots(&slot->s, &kslots, &count);
        if (!ok) {
            rc = json_err_us("Failed to list emergency keyslots", elapsed_us_since(t0));
            goto done;
        }
        fputs("{\"ok\":true,\"keyslots\":[", stdout);
        for (size_t i = 0; i < count; i++) {
            if (i > 0) putchar(',');
            printf("{\"id\":%" PRId64 ",\"label\":", kslots[i].slot_id);
            print_json_str(kslots[i].label);
            printf(",\"type\":%u,\"threshold\":%u,\"shares\":%u,\"createdAt\":%" PRId64 "}",
                   kslots[i].slot_type, kslots[i].threshold, kslots[i].total_shares, kslots[i].created_at);
        }
        printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        free(kslots);
        goto done;
    }

    if (strcmp(cmd, "emergency-setup") == 0) {
        /* emergency-setup <threshold> <shares> ; line[0]: label */
        if (argc < 2) {
            rc = json_err_us("Invalid emergency-setup arguments", elapsed_us_since(t0));
            goto done;
        }
        int thresh = 0, total = 0;
        if (!vault_parse_nonneg_int(argv[0], (int)SSS_MAX_SHARES, &thresh) ||
            !vault_parse_nonneg_int(argv[1], (int)SSS_MAX_SHARES, &total)) {
            rc = json_err_us("Invalid threshold or shares count", elapsed_us_since(t0));
            goto done;
        }
        bool valid_scheme =
            (thresh == 1 && total == 1) ||
            (thresh >= (int)SSS_MIN_THRESHOLD && thresh <= total && total <= (int)SSS_MAX_SHARES);
        if (!valid_scheme) {
            rc = json_err_us("Scheme must be 1-of-1 or M-of-N (2 <= M <= N <= 16)", elapsed_us_since(t0));
            goto done;
        }

        char label[DB_KEYSLOT_LABEL_MAX];
        if (line_count >= 1 && lines[0][0] != '\0') {
            if (strlen(lines[0]) >= sizeof(label) || vault_str_has_ctrl(lines[0])) {
                rc = json_err_us("Invalid keyslot label", elapsed_us_since(t0));
                goto done;
            }
            snprintf(label, sizeof(label), "%s", lines[0]);
        } else {
            snprintf(label, sizeof(label), "Emergency %d-of-%d", thresh, total);
        }

        uint8_t *rec_key = sodium_malloc(SSS_SECRET_LEN);
        char *str_buf = sodium_malloc(SSS_SHARE_STR_MAX);
        SssShare *shares = sodium_malloc(SSS_MAX_SHARES * sizeof(SssShare));
        if (!rec_key || !str_buf || !shares) {
            lockfast_secret_free(rec_key);
            lockfast_secret_free(str_buf);
            lockfast_secret_free(shares);
            rc = json_err_us("Out of locked memory", elapsed_us_since(t0));
            goto done;
        }
        memset(rec_key, 0, SSS_SECRET_LEN);
        memset(str_buf, 0, SSS_SHARE_STR_MAX);
        memset(shares, 0, SSS_MAX_SHARES * sizeof(SssShare));
        randombytes_buf(rec_key, SSS_SECRET_LEN);

        int64_t slot_id = 0;
        if (thresh == 1 && total == 1) {
            if (!sss_recovery_key_encode(rec_key, str_buf, SSS_SHARE_STR_MAX) ||
                !session_add_keyslot(&slot->s, rec_key, KEYSLOT_TYPE_RECOVERY, 1U, 1U, label, &slot_id)) {
                crypto_wipe(rec_key, SSS_SECRET_LEN);
                crypto_wipe(str_buf, SSS_SHARE_STR_MAX);
                lockfast_secret_free(rec_key);
                lockfast_secret_free(str_buf);
                lockfast_secret_free(shares);
                rc = json_err_us("Failed to add recovery keyslot (max 16 slots)", elapsed_us_since(t0));
                goto done;
            }
            slot_checkpoint_passive(slot);
            printf("{\"ok\":true,\"slotId\":%" PRId64 ",\"label\":", slot_id);
            print_json_str(label);
            fputs(",\"type\":1,\"threshold\":1,\"shares\":1,\"secrets\":[", stdout);
            print_json_str(str_buf);
            printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
            fflush(stdout);
        } else {
            if (!sss_split(rec_key, (uint8_t)thresh, (uint8_t)total, shares) ||
                !session_add_keyslot(&slot->s, rec_key, KEYSLOT_TYPE_SHAMIR,
                                     (uint32_t)thresh, (uint32_t)total, label, &slot_id)) {
                crypto_wipe(rec_key, SSS_SECRET_LEN);
                crypto_wipe(shares, SSS_MAX_SHARES * sizeof(SssShare));
                lockfast_secret_free(rec_key);
                lockfast_secret_free(str_buf);
                lockfast_secret_free(shares);
                rc = json_err_us("Failed to add Shamir keyslot (max 16 slots)", elapsed_us_since(t0));
                goto done;
            }
            slot_checkpoint_passive(slot);
            printf("{\"ok\":true,\"slotId\":%" PRId64 ",\"label\":", slot_id);
            print_json_str(label);
            printf(",\"type\":2,\"threshold\":%d,\"shares\":%d,\"secrets\":[", thresh, total);
            for (int i = 0; i < total; i++) {
                if (i > 0) putchar(',');
                memset(str_buf, 0, SSS_SHARE_STR_MAX);
                if (!sss_share_encode(&shares[i], str_buf, SSS_SHARE_STR_MAX)) {
                    print_json_str("");
                } else {
                    print_json_str(str_buf);
                }
                crypto_wipe(str_buf, SSS_SHARE_STR_MAX);
            }
            printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
            fflush(stdout);
        }
        crypto_wipe(rec_key, SSS_SECRET_LEN);
        crypto_wipe(str_buf, SSS_SHARE_STR_MAX);
        crypto_wipe(shares, SSS_MAX_SHARES * sizeof(SssShare));
        lockfast_secret_free(rec_key);
        lockfast_secret_free(str_buf);
        lockfast_secret_free(shares);
        goto done;
    }

    if (strcmp(cmd, "emergency-revoke") == 0) {
        int64_t slot_id = 0;
        if (argc < 1 || !vault_parse_entry_id(argv[0], &slot_id)) {
            rc = json_err_us("Invalid keyslot ID", elapsed_us_since(t0));
            goto done;
        }
        if (!session_revoke_keyslot(&slot->s, slot_id)) {
            rc = json_err_us("Emergency keyslot not found", elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "emergency-rotate-dek") == 0) {
        if (line_count < 1 || lines[0][0] == '\0' || strlen(lines[0]) >= MAX_PASS_LEN) {
            rc = json_err_us("Current master password required", elapsed_us_since(t0));
            goto done;
        }
        bool ok = session_rotate_dek(&slot->s, lines[0], slot->vault_path, ctx->sock_path);
        if (!ok) {
            rc = json_err_us("DEK rotation failed (incorrect current master password)", elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        if (slot_can_use_agent(ctx, slot)) {
            slot->agent_cached = session_cache_in_agent(&slot->s, slot->vault_path, ctx->sock_path);
        } else {
            slot->agent_cached = false;
        }
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "import") == 0 || strcmp(cmd, "import-buf") == 0) {
        bool is_buf_mode = (strcmp(cmd, "import-buf") == 0);
        if (argc < 2 || argv[1][0] == '\0' || (is_buf_mode && (!blob_buf || blob_len == 0U))) {
            rc = json_err_us("Invalid import arguments", elapsed_us_since(t0));
            goto done;
        }
        const char *fmt = argv[0];
        const char *in_name = argv[1];
        const char *pw = (line_count >= 1 && lines[0][0] != '\0') ? lines[0] : NULL;
        char err_buf[256] = {0};
        TransferStats stats = {0, 0};
        bool ok = false;

        if (strcmp(fmt, "auto") == 0) {
            if (ascii_ends_with_ci(in_name, ".1pux")) {
                fmt = "1pux";
            } else if (ascii_ends_with_ci(in_name, ".csv")) {
                fmt = "csv";
            } else if (ascii_ends_with_ci(in_name, ".json")) {
                JsonExportFormat jfmt = is_buf_mode
                                            ? transfer_probe_json_buf(blob_buf, blob_len, err_buf, sizeof(err_buf))
                                            : transfer_probe_json_file(in_name, err_buf, sizeof(err_buf));
                if (jfmt == JSON_FMT_BITWARDEN_PLAINTEXT) fmt = "bitwarden-json";
                else if (jfmt == JSON_FMT_BITWARDEN_ENCRYPTED) fmt = "bitwarden-enc-json";
                else if (jfmt == JSON_FMT_PROTON_PASS) fmt = "proton-json";
                else if (jfmt == JSON_FMT_BITWARDEN_ACCOUNT_RESTRICTED) {
                    rc = json_err_us("Account-restricted Bitwarden JSON cannot be decrypted offline; export password-protected or plaintext JSON", elapsed_us_since(t0));
                    goto done;
                } else {
                    rc = json_err_us(err_buf[0] ? err_buf : "Unrecognized JSON vault export format", elapsed_us_since(t0));
                    goto done;
                }
            } else if (ascii_ends_with_ci(in_name, ".zip")) {
                ProtonZipKind zkind = is_buf_mode
                                          ? transfer_probe_proton_zip_buf(blob_buf, blob_len, err_buf, sizeof(err_buf))
                                          : transfer_probe_proton_zip_file(in_name, err_buf, sizeof(err_buf));
                if (zkind == PROTON_ZIP_PLAINTEXT) fmt = "proton-zip";
                else if (zkind == PROTON_ZIP_PGP) fmt = "proton-pgp-zip";
                else {
                    rc = json_err_us(err_buf[0] ? err_buf : "Unrecognized ZIP archive (expected Proton Pass export)", elapsed_us_since(t0));
                    goto done;
                }
            } else if (ascii_ends_with_ci(in_name, ".pgp") || ascii_ends_with_ci(in_name, ".asc")) {
                fmt = "proton-pgp";
            } else {
                fmt = "lockfast";
            }
        }

        bool needs_pw = (strcmp(fmt, "lockfast") == 0 ||
                         strcmp(fmt, "bitwarden-enc-json") == 0 ||
                         strcmp(fmt, "proton-pgp") == 0 ||
                         strcmp(fmt, "proton-pgp-zip") == 0);
        if (needs_pw && !pw) {
            fputs("{\"ok\":false,\"needsPassword\":true,\"detectedFormat\":", stdout);
            print_json_str(fmt);
            fputs(",\"error\":\"Passphrase required to decrypt ", stdout);
            fputs(fmt, stdout);
            printf("\",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
            fflush(stdout);
            rc = 1;
            goto done;
        }

        if (is_buf_mode) {
            if (strcmp(fmt, "csv") == 0) {
                ok = transfer_import_csv_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "1p-csv") == 0) {
                ok = transfer_import_1p_csv_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "1pux") == 0) {
                ok = transfer_import_1pux_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "bitwarden-json") == 0) {
                ok = transfer_import_bitwarden_json_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "bitwarden-enc-json") == 0) {
                ok = transfer_import_bitwarden_json_encrypted_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, pw, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "proton-json") == 0) {
                ok = transfer_import_proton_json_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "proton-zip") == 0) {
                ok = transfer_import_proton_zip_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "proton-pgp") == 0) {
                ok = transfer_import_proton_pgp_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, pw, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "proton-pgp-zip") == 0) {
                ok = transfer_import_proton_pgp_zip_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, pw, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "lockfast") == 0) {
                ok = transfer_import_lockfast_buf(slot->s.db, slot->s.dek, blob_buf, blob_len, pw, &stats, err_buf, sizeof(err_buf));
            } else {
                rc = json_err_us("Unsupported import format", elapsed_us_since(t0));
                goto done;
            }
            if (ok) session_touch(&slot->s);
        } else {
            if (strcmp(fmt, "csv") == 0) {
                ok = session_import_csv(&slot->s, in_name, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "1p-csv") == 0) {
                ok = session_import_1p_csv(&slot->s, in_name, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "1pux") == 0) {
                ok = session_import_1pux(&slot->s, in_name, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "bitwarden-json") == 0) {
                ok = session_import_bitwarden_json(&slot->s, in_name, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "bitwarden-enc-json") == 0) {
                ok = session_import_bitwarden_json_encrypted(&slot->s, in_name, pw, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "proton-json") == 0) {
                ok = session_import_proton_json(&slot->s, in_name, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "proton-zip") == 0) {
                ok = session_import_proton_zip(&slot->s, in_name, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "proton-pgp") == 0) {
                ok = session_import_proton_pgp(&slot->s, in_name, pw, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "proton-pgp-zip") == 0) {
                ok = session_import_proton_pgp_zip(&slot->s, in_name, pw, &stats, err_buf, sizeof(err_buf));
            } else if (strcmp(fmt, "lockfast") == 0) {
                ok = session_import_lockfast(&slot->s, in_name, pw, &stats, err_buf, sizeof(err_buf));
            } else {
                rc = json_err_us("Unsupported import format", elapsed_us_since(t0));
                goto done;
            }
        }

        if (!ok) {
            rc = json_err_us(err_buf[0] ? err_buf : "Import failed", elapsed_us_since(t0));
            goto done;
        }
        slot_checkpoint_passive(slot);
        printf("{\"ok\":true,\"imported\":%zu,\"skipped\":%zu,\"format\":",
               stats.imported, stats.skipped);
        print_json_str(fmt);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "export-buf") == 0) {
        if (!serve_mode || argc < 1 || argv[0][0] == '\0') {
            rc = json_err_us("Invalid export arguments", elapsed_us_since(t0));
            goto done;
        }
        const char *fmt = argv[0];
        const char *pw = (line_count >= 1 && lines[0][0] != '\0') ? lines[0] : NULL;
        char err_buf[256] = {0};
        size_t exported = 0U;
        uint8_t *out_buf = NULL;
        size_t out_len = 0U;
        bool ok = false;

        bool needs_pw = (strcmp(fmt, "lockfast") == 0 ||
                         strcmp(fmt, "bitwarden-enc-json") == 0 ||
                         strcmp(fmt, "bitwarden-org-enc-json") == 0 ||
                         strcmp(fmt, "proton-pgp") == 0 ||
                         strcmp(fmt, "proton-pgp-zip") == 0);
        if (needs_pw && (!pw || strlen(pw) < 8U)) {
            rc = json_err_us("Encrypted exports require a passphrase of at least 8 characters", elapsed_us_since(t0));
            goto done;
        }

        if (strcmp(fmt, "lockfast") == 0) {
            ok = transfer_export_lockfast_buf(slot->s.db, slot->s.dek, pw, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "1pux") == 0) {
            ok = transfer_export_1pux_buf(slot->s.db, slot->s.dek, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "1p-csv") == 0) {
            ok = transfer_export_1p_csv_buf(slot->s.db, slot->s.dek, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-json") == 0) {
            ok = transfer_export_bitwarden_json_buf(slot->s.db, slot->s.dek, false, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-org-json") == 0) {
            ok = transfer_export_bitwarden_json_buf(slot->s.db, slot->s.dek, true, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-enc-json") == 0) {
            ok = transfer_export_bitwarden_json_encrypted_buf(slot->s.db, slot->s.dek, pw, false, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-org-enc-json") == 0) {
            ok = transfer_export_bitwarden_json_encrypted_buf(slot->s.db, slot->s.dek, pw, true, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-json") == 0) {
            ok = transfer_export_proton_json_buf(slot->s.db, slot->s.dek, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-zip") == 0) {
            ok = transfer_export_proton_zip_buf(slot->s.db, slot->s.dek, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-pgp") == 0) {
            ok = transfer_export_proton_pgp_buf(slot->s.db, slot->s.dek, pw, false, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-pgp-zip") == 0) {
            ok = transfer_export_proton_pgp_buf(slot->s.db, slot->s.dek, pw, true, &out_buf, &out_len, &exported, err_buf, sizeof(err_buf));
        } else {
            rc = json_err_us("Unsupported export format", elapsed_us_since(t0));
            goto done;
        }

        if (!ok) {
            if (out_buf) {
                crypto_wipe(out_buf, out_len);
                lockfast_secret_free(out_buf);
            }
            rc = json_err_us(err_buf[0] ? err_buf : "Export failed", elapsed_us_since(t0));
            goto done;
        }

        session_touch(&slot->s);
        printf("{\"ok\":true,\"exported\":%zu,\"format\":", exported);
        print_json_str(fmt);
        fputs(",\"dataB64\":\"", stdout);
        if (out_buf && out_len > 0U) {
            print_json_b64_stream(out_buf, out_len);
        }
        printf("\",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        if (out_buf) {
            crypto_wipe(out_buf, out_len);
            lockfast_secret_free(out_buf);
        }
        goto done;
    }

    if (strcmp(cmd, "export") == 0) {
        /* export <format> <path> ; optional line[0]: passphrase */
        if (argc < 2 || argv[1][0] == '\0') {
            rc = json_err_us("Invalid export arguments", elapsed_us_since(t0));
            goto done;
        }
        const char *fmt = argv[0];
        const char *out_path = argv[1];
        const char *pw = (line_count >= 1 && lines[0][0] != '\0') ? lines[0] : NULL;
        char err_buf[256] = {0};
        size_t exported = 0U;
        bool ok = false;

        bool needs_pw = (strcmp(fmt, "lockfast") == 0 ||
                         strcmp(fmt, "bitwarden-enc-json") == 0 ||
                         strcmp(fmt, "bitwarden-org-enc-json") == 0 ||
                         strcmp(fmt, "proton-pgp") == 0 ||
                         strcmp(fmt, "proton-pgp-zip") == 0);
        if (needs_pw && (!pw || strlen(pw) < 8U)) {
            rc = json_err_us("Encrypted exports require a passphrase of at least 8 characters", elapsed_us_since(t0));
            goto done;
        }

        if (strcmp(fmt, "lockfast") == 0) {
            ok = session_export_lockfast(&slot->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "1pux") == 0) {
            ok = session_export_1pux(&slot->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "1p-csv") == 0) {
            ok = session_export_1p_csv(&slot->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-json") == 0) {
            ok = session_export_bitwarden_json(&slot->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-org-json") == 0) {
            ok = session_export_bitwarden_org_json(&slot->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-enc-json") == 0) {
            ok = session_export_bitwarden_json_encrypted(&slot->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-org-enc-json") == 0) {
            ok = session_export_bitwarden_org_json_encrypted(&slot->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-json") == 0) {
            ok = session_export_proton_json(&slot->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-zip") == 0) {
            ok = session_export_proton_zip(&slot->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-pgp") == 0) {
            ok = session_export_proton_pgp(&slot->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-pgp-zip") == 0) {
            ok = session_export_proton_pgp_zip(&slot->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
        } else {
            rc = json_err_us("Unsupported export format", elapsed_us_since(t0));
            goto done;
        }

        if (!ok) {
            rc = json_err_us(err_buf[0] ? err_buf : "Export failed", elapsed_us_since(t0));
            goto done;
        }
        printf("{\"ok\":true,\"exported\":%zu,\"format\":", exported);
        print_json_str(fmt);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    rc = json_err_us("Unknown command", elapsed_us_since(t0));

done:
    session_set_passive_read(&slot->s, false);
    if ((inspect_snapshot || item_transaction) && slot->s.db)
        (void)sqlite3_exec(slot->s.db, "ROLLBACK", NULL, NULL, NULL);
    if (!serve_mode) {
        slot_lock(slot);
    }
    return rc;
}

static int dispatch_command(BridgeCtx *ctx,
                            bool serve_mode,
                            const char *cmd,
                            int argc,
                            char **argv,
                            int line_count,
                            char **lines) {
    return dispatch_command_ex(ctx, serve_mode, cmd, argc, argv, line_count, lines, NULL, 0U);
}

static bool parse_b64_stream_len(const char *s, size_t *out_len) {
    if (!s || s[0] == '\0' || !out_len) return false;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || val == 0ULL ||
        val > (unsigned long long)(48U * 1024U * 1024U) || (val % 4ULL) != 0ULL) {
        return false;
    }
    *out_len = (size_t)val;
    return true;
}

static bool read_serve_b64_blob(size_t b64_len,
                                uint8_t **out_bin,
                                size_t *out_bin_len,
                                bool *out_fatal) {
    *out_bin = NULL;
    *out_bin_len = 0U;
    *out_fatal = false;

    size_t max_bin = (b64_len / 4U) * 3U;
    if (max_bin == 0U || max_bin > (size_t)(34U * 1024U * 1024U)) {
        return false;
    }
    uint8_t *bin = sodium_malloc(max_bin + 1U);
    if (!bin) {
        return false;
    }

    char chunk[4096];
    size_t rem = b64_len;
    size_t bin_off = 0U;
    bool ok = true;
    while (rem > 0U) {
        size_t want = rem > sizeof(chunk) ? sizeof(chunk) : rem;
        size_t got = fread(chunk, 1U, want, stdin);
        if (got != want) {
            *out_fatal = true;
            ok = false;
            break;
        }
        for (size_t i = 0U; i < got; i++) {
            if (chunk[i] == '\n' || chunk[i] == '\r') {
                *out_fatal = true;
                ok = false;
                break;
            }
        }
        if (!ok) break;

        size_t dec_len = 0U;
        if (sodium_base642bin(bin + bin_off,
                              max_bin - bin_off,
                              chunk,
                              got,
                              NULL,
                              &dec_len,
                              NULL,
                              sodium_base64_VARIANT_ORIGINAL) != 0) {
            ok = false;
            break;
        }
        rem -= got;
        if (rem > 0U && dec_len != (got / 4U) * 3U) {
            ok = false;
            break;
        }
        bin_off += dec_len;
    }
    crypto_wipe(chunk, sizeof(chunk));

    if (!ok && !*out_fatal) {
        while (rem > 0U) {
            int ch = getchar();
            if (ch == EOF || ch == '\n') {
                if (ch == EOF) *out_fatal = true;
                crypto_wipe(bin, max_bin + 1U);
                lockfast_secret_free(bin);
                return false;
            }
            rem--;
        }
    }

    if (ok) {
        int tail = getchar();
        if (tail == '\r') tail = getchar();
        if (tail != '\n') {
            *out_fatal = true;
            ok = false;
        }
    } else if (!*out_fatal) {
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {
        }
        if (ch == EOF) *out_fatal = true;
    }

    if (!ok) {
        crypto_wipe(bin, max_bin + 1U);
        lockfast_secret_free(bin);
        return false;
    }
    bin[bin_off] = 0U;
    *out_bin = bin;
    *out_bin_len = bin_off;
    return true;
}

static int run_serve_loop(BridgeCtx *ctx) {
    char *header = sodium_malloc(256U);
    char *arg_buf = sodium_malloc((size_t)SERVE_MAX_ARGS * SERVE_ARG_CAP);
    if (!header || !arg_buf) {
        lockfast_secret_free(header);
        lockfast_secret_free(arg_buf);
        return json_err("Out of locked memory");
    }

    char *argv_ptrs[SERVE_MAX_ARGS];
    char *line_ptrs[SERVE_MAX_LINES];
    memset(line_ptrs, 0, sizeof(line_ptrs));
    for (int i = 0; i < SERVE_MAX_ARGS; i++) {
        argv_ptrs[i] = arg_buf + (size_t)i * SERVE_ARG_CAP;
    }

    while (read_line_buf(header, 256U)) {
        if (header[0] == '\0') continue;

        char *t1 = strchr(header, '\t');
        char *t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
        if (!t1 || !t2) {
            (void)json_err("Malformed worker frame");
            continue;
        }
        *t1 = '\0';
        *t2 = '\0';
        const char *cmd = header;
        int argc = 0;
        int line_count = 0;
        if (!vault_parse_nonneg_int(t1 + 1, SERVE_MAX_ARGS, &argc) ||
            !vault_parse_nonneg_int(t2 + 1, SERVE_MAX_LINES, &line_count)) {
            (void)json_err("Invalid worker frame counts");
            continue;
        }

        bool frame_ok = true;
        int read_lines = 0;
        for (int i = 0; i < argc; i++) {
            if (!read_line_buf(argv_ptrs[i], SERVE_ARG_CAP)) {
                frame_ok = false;
                break;
            }
        }
        for (int i = 0; frame_ok && i < line_count; i++) {
            if (!read_dyn_line_buf(&line_ptrs[i])) {
                frame_ok = false;
                break;
            }
            read_lines++;
        }
        if (!frame_ok) {
            free_dyn_lines(line_ptrs, (size_t)read_lines);
            (void)json_err("Unexpected EOF or oversized line in worker frame");
            break;
        }

        if (strcmp(cmd, "quit") == 0) {
            ctx_lock_all(ctx, false);
            free_dyn_lines(line_ptrs, (size_t)read_lines);
            fputs("{\"ok\":true}\n", stdout);
            fflush(stdout);
            break;
        }

        uint8_t *blob_buf = NULL;
        size_t blob_len = 0U;
        if (strcmp(cmd, "import-buf") == 0) {
            const char *b64_arg = NULL;
            int pos = 0;
            for (int a = 0; a < argc; a++) {
                if (strncmp(argv_ptrs[a], "--vault=", 8) == 0) continue;
                if (pos == 2) {
                    b64_arg = argv_ptrs[a];
                    break;
                }
                pos++;
            }
            size_t b64_len = 0U;
            if (!b64_arg || !parse_b64_stream_len(b64_arg, &b64_len)) {
                free_dyn_lines(line_ptrs, (size_t)read_lines);
                crypto_wipe(arg_buf, (size_t)argc * SERVE_ARG_CAP);
                crypto_wipe(header, 256U);
                (void)json_err("Malformed import-buf frame");
                break;
            }
            bool fatal_eof = false;
            if (!read_serve_b64_blob(b64_len, &blob_buf, &blob_len, &fatal_eof)) {
                free_dyn_lines(line_ptrs, (size_t)read_lines);
                crypto_wipe(arg_buf, (size_t)argc * SERVE_ARG_CAP);
                crypto_wipe(header, 256U);
                (void)json_err("Invalid or oversized base64 transfer payload");
                if (fatal_eof) break;
                continue;
            }
        }

        (void)dispatch_command_ex(ctx, true, cmd, argc, argv_ptrs, line_count, line_ptrs,
                                  blob_buf, blob_len);

        if (blob_buf) {
            crypto_wipe(blob_buf, blob_len);
            lockfast_secret_free(blob_buf);
        }
        free_dyn_lines(line_ptrs, (size_t)read_lines);
        crypto_wipe(arg_buf, (size_t)argc * SERVE_ARG_CAP);
        crypto_wipe(header, 256U);
    }

    ctx_lock_all(ctx, false);
    free_dyn_lines(line_ptrs, SERVE_MAX_LINES);
    crypto_wipe(arg_buf, (size_t)SERVE_MAX_ARGS * SERVE_ARG_CAP);
    crypto_wipe(header, 256U);
    lockfast_secret_free(header);
    lockfast_secret_free(arg_buf);
    return 0;
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return json_err("libsodium init failed");
    if (!lockfast_harden_process(false)) return json_err("Process hardening failed");
    if (argc < 2) return json_err("Missing bridge command");

    char vault_path[1024];
    char sock_path[128];
    if (!resolve_vault_and_agent(vault_path, sizeof(vault_path), sock_path, sizeof(sock_path))) {
        return json_err("Cannot resolve vault or agent path");
    }

    BridgeCtx ctx;
    ctx_init(&ctx, vault_path, sock_path);

    if (strcmp(argv[1], "--serve") == 0) {
        int rc = run_serve_loop(&ctx);
        ctx_destroy(&ctx);
        clipboard_reap_cleaner(false);
        return rc;
    }

    const char *cmd = argv[1];
    int cmd_argc = argc - 2;
    char **cmd_argv = (cmd_argc > 0) ? (argv + 2) : NULL;

    /* One-shot CLI compatibility: read optional stdin lines into dynamic wiped buffers */
    char *line_ptrs[SERVE_MAX_LINES];
    memset(line_ptrs, 0, sizeof(line_ptrs));
    int line_count = 0;

    int expected_lines = 0;
    if (strcmp(cmd, "unlock") == 0 || strcmp(cmd, "create") == 0 ||
        strcmp(cmd, "vaults-unlock") == 0 || strcmp(cmd, "collections-save") == 0 ||
        strcmp(cmd, "items-transfer") == 0 || strcmp(cmd, "vaults-enroll") == 0 ||
        strcmp(cmd, "emergency-rotate-dek") == 0 || strcmp(cmd, "emergency-setup") == 0 ||
        strcmp(cmd, "totp-preview") == 0 ||
        strcmp(cmd, "prefs-set") == 0 || strcmp(cmd, "migrate-v4") == 0) {
        expected_lines = 1;
    } else if (strcmp(cmd, "change-master") == 0 || strcmp(cmd, "bulk") == 0 ||
               strcmp(cmd, "bulk-multi") == 0 || strcmp(cmd, "namespaces-create") == 0 ||
               strcmp(cmd, "namespaces-rename") == 0) {
        expected_lines = 2;
    } else if (strcmp(cmd, "vaults-create") == 0 || strcmp(cmd, "vaults-rename") == 0) {
        expected_lines = 3;
    } else if (strcmp(cmd, "add") == 0 || strcmp(cmd, "set-meta") == 0) {
        expected_lines = 11;
    } else if (strcmp(cmd, "update") == 0) {
        expected_lines = 13;
    } else if (strcmp(cmd, "import") == 0 || strcmp(cmd, "export") == 0 || strcmp(cmd, "emergency-recover") == 0) {
        expected_lines = SERVE_MAX_LINES;
    }

    for (int i = 0; i < expected_lines; i++) {
        if (!read_dyn_line_buf(&line_ptrs[i])) {
            break;
        }
        line_count++;
    }

    int rc = dispatch_command(&ctx, false, cmd, cmd_argc, cmd_argv, line_count, line_ptrs);
    ctx_destroy(&ctx);
    free_dyn_lines(line_ptrs, (size_t)line_count);
    clipboard_reap_cleaner(false);
    return rc;
}
