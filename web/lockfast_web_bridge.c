#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE

#include "agent.h"
#include "clipboard.h"
#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "session.h"
#include "sss.h"
#include "totp.h"
#include "transfer.h"
#include "vault.h"
#include <ctype.h>
#include <inttypes.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define SERVE_MAX_ARGS  16
#define SERVE_MAX_LINES 32
#define SERVE_LINE_CAP  2048U

/* 256 distinct memorable diceware-style words (8 bits of entropy per word) */
static const char *const PASSPHRASE_WORDS[256] = {
    "acorn", "amber", "anchor", "angel", "anvil", "apple", "apron", "arbor",
    "arrow", "aspen", "atlas", "attic", "audio", "aurora", "autumn", "badge",
    "bagel", "bamboo", "banjo", "barrel", "basil", "beacon", "beaver", "berry",
    "bison", "blade", "blaze", "bloom", "board", "boulder", "branch", "brass",
    "breeze", "brick", "bridge", "bright", "brook", "brush", "bucket", "bugle",
    "cabin", "cable", "cactus", "camera", "canary", "candle", "cannon", "canyon",
    "canvas", "caper", "carbon", "cargo", "carpet", "castle", "cedar", "cello",
    "chalk", "charm", "chase", "cherry", "chess", "chime", "cipher", "circle",
    "citrus", "clamor", "clever", "cliff", "clock", "cloud", "clover", "cobalt",
    "coffee", "copper", "coral", "corner", "cosmos", "cotton", "cougar", "cradle",
    "craft", "crater", "creek", "crest", "crimson", "crocus", "crown", "crystal",
    "curtain", "cyclone", "cypress", "dagger", "dahlia", "daisy", "dancer", "dawn",
    "delta", "desert", "diamond", "diesel", "dinner", "dolphin", "domain", "donkey",
    "dragon", "drawer", "drift", "drum", "dune", "eagle", "earth", "echo",
    "eclipse", "eddy", "ember", "emerald", "empire", "encore", "engine", "enigma",
    "epoch", "equinox", "ermine", "estate", "falcon", "feather", "fender", "fern",
    "ferry", "fiddle", "filter", "finch", "fjord", "flame", "flash", "flint",
    "flora", "flute", "focus", "forest", "forge", "fossil", "fountain", "foxglove",
    "frame", "frost", "fusion", "galaxy", "garden", "garnet", "gazelle", "geyser",
    "ginger", "glacier", "glider", "globe", "granite", "grape", "gravel", "gravity",
    "griffin", "groove", "grove", "guitar", "harbor", "harvest", "haven", "hazel",
    "hearth", "helium", "helmet", "heron", "hickory", "hollow", "horizon", "hornet",
    "humble", "hyena", "iceberg", "icicle", "iguana", "indigo", "inkwell", "iris",
    "iron", "island", "ivory", "jacket", "jade", "jaguar", "jasmine", "jasper",
    "javelin", "jigsaw", "jockey", "journey", "juniper", "kayak", "kestrel", "kettle",
    "keyhole", "kimono", "kinetic", "kinglet", "kitchen", "knight", "koala", "krypton",
    "ladder", "lagoon", "lantern", "larch", "laser", "lattice", "laurel", "lava",
    "legend", "lemon", "leopard", "lichen", "lilac", "linden", "lizard", "locket",
    "lotus", "lumber", "lunar", "lynx", "magnet", "magpie", "mammal", "mango",
    "mantis", "maple", "marble", "margin", "marina", "marmot", "meadow", "melody",
    "memory", "mercury", "meteor", "mineral", "mirage", "mitten", "monarch", "monkey",
    "nebula", "nectar", "needle", "nimbus", "nutmeg", "oasis", "obsidian", "olive"
};

_Static_assert(sizeof(PASSPHRASE_WORDS) / sizeof(PASSPHRASE_WORDS[0]) == 256U,
               "PASSPHRASE_WORDS must have exactly 256 words");

typedef struct {
    LockfastSession s;
    char            vault_path[1024];
    char            sock_path[128];
    bool            has_stat;
    dev_t           db_dev;
    ino_t           db_ino;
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

static void ctx_init(BridgeCtx *ctx, const char *vault_path, const char *sock_path) {
    memset(ctx, 0, sizeof(*ctx));
    session_init(&ctx->s, 0);
    snprintf(ctx->vault_path, sizeof(ctx->vault_path), "%s", vault_path);
    snprintf(ctx->sock_path, sizeof(ctx->sock_path), "%s", sock_path);
}

static void ctx_lock(BridgeCtx *ctx) {
    session_lock(&ctx->s);
    ctx->has_stat = false;
    ctx->db_dev = 0;
    ctx->db_ino = 0;
}

static bool ctx_open_db(BridgeCtx *ctx, bool *out_initialized) {
    struct stat st;
    if (stat(ctx->vault_path, &st) == 0) {
        if (ctx->s.db && ctx->has_stat &&
            (st.st_dev != ctx->db_dev || st.st_ino != ctx->db_ino)) {
            ctx_lock(ctx);
        }
    } else if (ctx->s.db) {
        ctx_lock(ctx);
    }

    if (!ctx->s.db) {
        if (!session_open(&ctx->s, ctx->vault_path, out_initialized)) {
            return false;
        }
        if (stat(ctx->vault_path, &st) == 0) {
            ctx->has_stat = true;
            ctx->db_dev = st.st_dev;
            ctx->db_ino = st.st_ino;
        }
        return true;
    }
    return db_is_initialized(ctx->s.db, out_initialized);
}

static void ctx_checkpoint_passive(BridgeCtx *ctx) {
    if (ctx && ctx->s.db) {
        (void)sqlite3_wal_checkpoint_v2(ctx->s.db, NULL, SQLITE_CHECKPOINT_PASSIVE, NULL, NULL);
    }
}

static bool ctx_verify_or_unlock_via_agent(BridgeCtx *ctx, const char **out_err) {
    bool initialized = false;
    if (!ctx_open_db(ctx, &initialized)) {
        *out_err = "Failed to open vault database";
        return false;
    }
    if (!initialized) {
        ctx_lock(ctx);
        *out_err = "Vault is not initialized yet";
        return false;
    }

    if (!ctx->s.unlocked) {
        if (!session_unlock_via_agent(&ctx->s, ctx->vault_path, ctx->sock_path)) {
            ctx_lock(ctx);
            *out_err = "Vault is locked (unlock first)";
            return false;
        }
        return true;
    }

    /* Re-verify against lockfast-agent so terminal `lockfast agent lock` or TTL expiry takes effect immediately */
    uint8_t salt[VAULT_SALT_LEN];
    if (!session_get_vault_salt(&ctx->s, salt)) {
        ctx_lock(ctx);
        *out_err = "Failed to inspect vault metadata";
        return false;
    }
    uint8_t vault_id[AGENT_VAULT_ID_LEN];
    bool vid_ok = agent_compute_vault_id(ctx->vault_path, salt, vault_id);
    crypto_wipe(salt, sizeof(salt));
    if (!vid_ok) {
        ctx_lock(ctx);
        *out_err = "Vault is locked (unlock first)";
        return false;
    }

    uint8_t *tmp_dek = sodium_malloc(VAULT_KEY_LEN);
    if (!tmp_dek) {
        crypto_wipe(vault_id, sizeof(vault_id));
        *out_err = "Out of locked memory";
        return false;
    }
    memset(tmp_dek, 0, VAULT_KEY_LEN);

    bool hit = agent_get_dek(ctx->sock_path, vault_id, tmp_dek, NULL);
    crypto_wipe(vault_id, sizeof(vault_id));
    if (!hit) {
        crypto_wipe(tmp_dek, VAULT_KEY_LEN);
        lockfast_secret_free(tmp_dek);
        ctx_lock(ctx);
        *out_err = "Vault is locked (unlock first)";
        return false;
    }

    if (sodium_memcmp(tmp_dek, ctx->s.dek, VAULT_KEY_LEN) != 0) {
        ctx_lock(ctx);
        bool init2 = false;
        if (!ctx_open_db(ctx, &init2) || !init2 || !session_unlock_with_dek(&ctx->s, tmp_dek)) {
            crypto_wipe(tmp_dek, VAULT_KEY_LEN);
            lockfast_secret_free(tmp_dek);
            ctx_lock(ctx);
            *out_err = "Vault key changed; please re-unlock";
            return false;
        }
    }

    crypto_wipe(tmp_dek, VAULT_KEY_LEN);
    lockfast_secret_free(tmp_dek);
    session_touch(&ctx->s);
    return true;
}

static uint32_t int_log2_floor(uint32_t v) {
    uint32_t r = 0U;
    while (v > 1U) {
        v >>= 1U;
        r++;
    }
    return r;
}

static void evaluate_password_strength(const char *pw,
                                       uint32_t *out_entropy_bits,
                                       uint32_t *out_score,
                                       const char **out_tier) {
    if (!pw || pw[0] == '\0') {
        *out_entropy_bits = 0U;
        *out_score = 0U;
        *out_tier = "empty";
        return;
    }

    size_t len = strlen(pw);
    bool has_lower = false;
    bool has_upper = false;
    bool has_digit = false;
    bool has_sym = false;
    bool has_nonascii = false;
    bool all_same = true;
    size_t seq_runs = 0U;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)pw[i];
        if (c >= 'a' && c <= 'z') has_lower = true;
        else if (c >= 'A' && c <= 'Z') has_upper = true;
        else if (c >= '0' && c <= '9') has_digit = true;
        else if (c >= 0x80U) has_nonascii = true;
        else has_sym = true;

        if (i > 0U) {
            if (c != (unsigned char)pw[i - 1U]) {
                all_same = false;
            }
            int diff = (int)c - (int)(unsigned char)pw[i - 1U];
            if (diff == 1 || diff == -1 || diff == 0) {
                seq_runs++;
            }
        }
    }

    uint32_t pool = 0U;
    if (has_lower) pool += 26U;
    if (has_upper) pool += 26U;
    if (has_digit) pool += 10U;
    if (has_sym) pool += 32U;
    if (has_nonascii) pool += 64U;
    if (pool < 2U) pool = 2U;

    /* Approximate log2(pool) * 100 in integer arithmetic to avoid -lm dependency */
    uint32_t l2 = int_log2_floor(pool);
    uint32_t base = UINT32_C(1) << l2;
    uint32_t frac = ((pool - base) * 100U) / base;
    uint32_t bits_x100 = (l2 * 100U + frac) * (uint32_t)len;
    uint32_t bits = bits_x100 / 100U;

    if (all_same) {
        bits = (bits > 4U) ? 4U : bits;
    } else if (len >= 6U && seq_runs * 2U >= len) {
        bits = (bits * 6U) / 10U;
    }

    uint32_t classes = (uint32_t)has_lower + (uint32_t)has_upper +
                       (uint32_t)has_digit + (uint32_t)has_sym + (uint32_t)has_nonascii;
    if (classes == 1U && len < 16U) {
        bits = (bits * 7U) / 10U;
    }

    uint32_t score;
    if (bits >= 110U) score = 100U;
    else score = (bits * 100U) / 110U;
    if (len < 8U && score > 30U) score = 30U;
    else if (len < 12U && score > 58U) score = 58U;

    *out_entropy_bits = bits;
    *out_score = score;
    if (score >= 80U) *out_tier = "strong";
    else if (score >= 60U) *out_tier = "good";
    else if (score >= 38U) *out_tier = "fair";
    else *out_tier = "weak";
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

static void query_entry_created_at(sqlite3 *db, int64_t id, char *out, size_t cap) {
    out[0] = '\0';
    if (!db || id <= 0 || cap == 0U) return;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT created_at FROM entries WHERE id = ?;", -1, &stmt, NULL) != SQLITE_OK) {
        return;
    }
    if (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)id) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *txt = sqlite3_column_text(stmt, 0);
        int len = sqlite3_column_bytes(stmt, 0);
        if (txt && len > 0 && (size_t)len < cap) {
            memcpy(out, txt, (size_t)len);
            out[len] = '\0';
        }
    }
    sqlite3_finalize(stmt);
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

static bool generate_custom_password(char *buf,
                                     size_t len,
                                     const char *flags,
                                     uint32_t *out_entropy_bits) {
    bool use_lower = strchr(flags, 'l') != NULL;
    bool use_upper = strchr(flags, 'u') != NULL;
    bool use_digit = strchr(flags, 'd') != NULL;
    bool use_sym   = strchr(flags, 's') != NULL;
    bool no_ambig  = strchr(flags, 'a') != NULL;

    if (!use_lower && !use_upper && !use_digit && !use_sym) {
        use_lower = use_upper = use_digit = use_sym = true;
    }

    char pool[128];
    size_t pool_len = 0U;
    const char *lowers = no_ambig ? "abcdefghijkmnopqrstuvwxyz" : "abcdefghijklmnopqrstuvwxyz";
    const char *uppers = no_ambig ? "ABCDEFGHJKLMNPQRSTUVWXYZ" : "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char *digits = no_ambig ? "23456789" : "0123456789";
    const char *syms   = "!@#$%^&*()-_=+[]{}";

    const char *groups[4];
    size_t group_count = 0U;
    if (use_lower) {
        size_t n = strlen(lowers);
        memcpy(pool + pool_len, lowers, n);
        pool_len += n;
        groups[group_count++] = lowers;
    }
    if (use_upper) {
        size_t n = strlen(uppers);
        memcpy(pool + pool_len, uppers, n);
        pool_len += n;
        groups[group_count++] = uppers;
    }
    if (use_digit) {
        size_t n = strlen(digits);
        memcpy(pool + pool_len, digits, n);
        pool_len += n;
        groups[group_count++] = digits;
    }
    if (use_sym) {
        size_t n = strlen(syms);
        memcpy(pool + pool_len, syms, n);
        pool_len += n;
        groups[group_count++] = syms;
    }

    if (pool_len == 0U || len == 0U) {
        return false;
    }

    for (size_t i = 0; i < len; i++) {
        buf[i] = pool[randombytes_uniform((uint32_t)pool_len)];
    }

    /* Guarantee at least one character from each enabled class when len permits */
    if (len >= group_count) {
        for (size_t g = 0; g < group_count; g++) {
            const char *grp = groups[g];
            size_t glen = strlen(grp);
            buf[g] = grp[randombytes_uniform((uint32_t)glen)];
        }
        /* Fisher-Yates shuffle inside locked memory */
        for (size_t i = len - 1U; i > 0U; i--) {
            size_t j = (size_t)randombytes_uniform((uint32_t)(i + 1U));
            char tmp = buf[i];
            buf[i] = buf[j];
            buf[j] = tmp;
        }
    }
    buf[len] = '\0';

    uint32_t l2 = int_log2_floor((uint32_t)pool_len);
    uint32_t base = UINT32_C(1) << l2;
    uint32_t frac = (((uint32_t)pool_len - base) * 100U) / base;
    *out_entropy_bits = ((l2 * 100U + frac) * (uint32_t)len) / 100U;
    return true;
}

static bool generate_passphrase(char *buf,
                                size_t cap,
                                int word_count,
                                char sep,
                                bool capitalize,
                                bool add_number,
                                uint32_t *out_entropy_bits) {
    if (!buf || cap < 64U || word_count < 3 || word_count > 10) {
        return false;
    }
    size_t off = 0U;
    int num_idx = add_number ? (int)randombytes_uniform((uint32_t)word_count) : -1;

    for (int i = 0; i < word_count; i++) {
        if (i > 0) {
            if (off + 1U >= cap) return false;
            buf[off++] = sep;
        }
        const char *w = PASSPHRASE_WORDS[randombytes_uniform(256U)];
        size_t wlen = strlen(w);
        if (off + wlen + 4U >= cap) return false;
        memcpy(buf + off, w, wlen);
        if (capitalize && wlen > 0U) {
            buf[off] = (char)toupper((unsigned char)buf[off]);
        }
        off += wlen;
        if (i == num_idx) {
            uint32_t d = randombytes_uniform(100U);
            int n = snprintf(buf + off, cap - off, "%02" PRIu32, d);
            if (n <= 0 || (size_t)n >= cap - off) return false;
            off += (size_t)n;
        }
    }
    buf[off] = '\0';
    *out_entropy_bits = (uint32_t)word_count * 8U + (add_number ? 6U : 0U);
    return true;
}

static bool generate_pin(char *buf, int len, uint32_t *out_entropy_bits) {
    if (!buf || len < 4 || len > 16) return false;
    for (int i = 0; i < len; i++) {
        buf[i] = (char)('0' + randombytes_uniform(10U));
    }
    buf[len] = '\0';
    *out_entropy_bits = ((uint32_t)len * 332U) / 100U;
    return true;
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
} AuditItem;

static bool cmd_handle_status(BridgeCtx *ctx, bool keep_open, uint64_t t0) {
    AgentStatusInfo info;
    memset(&info, 0, sizeof(info));
    bool agent_ok = agent_ping(ctx->sock_path, &info);

    bool initialized = false;
    bool opened = ctx_open_db(ctx, &initialized);
    bool unlocked = false;
    int64_t entry_count = 0;
    int64_t keyslot_count = 0;

    if (opened && initialized && agent_ok) {
        const char *dummy_err = NULL;
        unlocked = ctx_verify_or_unlock_via_agent(ctx, &dummy_err);
        if (unlocked) {
            (void)query_scalar_count(ctx->s.db, "SELECT COUNT(*) FROM entries;", &entry_count);
            (void)query_scalar_count(ctx->s.db, "SELECT COUNT(*) FROM keyslots;", &keyslot_count);
        }
    }

    if (!keep_open || !unlocked) {
        ctx_lock(ctx);
    }

    printf("{\"ok\":true,\"agentRunning\":%s,\"cachedVaults\":%u,"
           "\"agentIdleTimeoutSec\":%u,\"agentMaxTtlSec\":%u,\"agentPid\":%u,"
           "\"initialized\":%s,\"unlocked\":%s,\"entryCount\":%" PRId64 ","
           "\"keyslotCount\":%" PRId64 ",\"clipboardAvailable\":%s,\"version\":",
           agent_ok ? "true" : "false",
           agent_ok ? info.cached_count : 0U,
           agent_ok ? info.idle_timeout_sec : 0U,
           agent_ok ? info.max_ttl_sec : 0U,
           agent_ok ? info.daemon_pid : 0U,
           initialized ? "true" : "false",
           unlocked ? "true" : "false",
           unlocked ? entry_count : INT64_C(0),
           unlocked ? keyslot_count : INT64_C(0),
           clipboard_available() ? "true" : "false");
    print_json_str(LOCKFAST_VERSION);
    fputs(",\"vaultPath\":", stdout);
    print_json_str(ctx->vault_path);
    printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
    fflush(stdout);
    return true;
}

static int dispatch_command(BridgeCtx *ctx,
                            bool serve_mode,
                            const char *cmd,
                            int argc,
                            char **argv,
                            int line_count,
                            char **lines) {
    uint64_t t0 = monotonic_us();

    if (strcmp(cmd, "status") == 0) {
        cmd_handle_status(ctx, serve_mode, t0);
        return 0;
    }

    if (strcmp(cmd, "lock") == 0) {
        ctx_lock(ctx);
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
        crypto_generate_password(pw, (size_t)len);
        uint32_t ent = 0, score = 0;
        const char *tier = "strong";
        evaluate_password_strength(pw, &ent, &score, &tier);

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

        uint32_t ent = 0U;
        bool ok = false;
        if (strcmp(mode, "passphrase") == 0) {
            char sep = (sep_str[0] != '\0') ? sep_str[0] : '-';
            if (sep != '-' && sep != '_' && sep != '.' && sep != ' ') sep = '-';
            bool cap_words = strchr(flags, 'c') != NULL;
            bool add_num = strchr(flags, 'n') != NULL;
            ok = generate_passphrase(out, buf_cap, num, sep, cap_words, add_num, &ent);
        } else if (strcmp(mode, "pin") == 0) {
            ok = generate_pin(out, num, &ent);
        } else {
            if (num < 8 || num > 128) {
                lockfast_secret_free(out);
                return json_err_us("Length must be 8..128", elapsed_us_since(t0));
            }
            ok = generate_custom_password(out, (size_t)num, flags, &ent);
        }

        if (!ok) {
            crypto_wipe(out, buf_cap);
            lockfast_secret_free(out);
            return json_err_us("Failed to generate secret", elapsed_us_since(t0));
        }

        uint32_t eval_ent = 0, score = 0;
        const char *tier = "strong";
        evaluate_password_strength(out, &eval_ent, &score, &tier);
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

    if (strcmp(cmd, "unlock") == 0 || strcmp(cmd, "create") == 0) {
        char *pw = sodium_malloc(MAX_PASS_LEN);
        if (!pw) return json_err_us("Out of locked memory", elapsed_us_since(t0));
        memset(pw, 0, MAX_PASS_LEN);
        if (line_count < 1 || !lines[0] || lines[0][0] == '\0' || strlen(lines[0]) >= MAX_PASS_LEN) {
            lockfast_secret_free(pw);
            return json_err_us("Master password required", elapsed_us_since(t0));
        }
        snprintf(pw, MAX_PASS_LEN, "%s", lines[0]);

        bool is_create = (strcmp(cmd, "create") == 0);
        if (is_create && strlen(pw) < 8U) {
            crypto_wipe(pw, MAX_PASS_LEN);
            lockfast_secret_free(pw);
            return json_err_us("Master password must be at least 8 characters", elapsed_us_since(t0));
        }

        ctx_lock(ctx);
        bool initialized = false;
        if (!ctx_open_db(ctx, &initialized)) {
            crypto_wipe(pw, MAX_PASS_LEN);
            lockfast_secret_free(pw);
            return json_err_us("Failed to open vault", elapsed_us_since(t0));
        }

        bool ok = false;
        if (is_create) {
            if (initialized) {
                ctx_lock(ctx);
                crypto_wipe(pw, MAX_PASS_LEN);
                lockfast_secret_free(pw);
                return json_err_us("Vault already exists", elapsed_us_since(t0));
            }
            ok = session_create(&ctx->s, pw);
        } else {
            if (!initialized) {
                ctx_lock(ctx);
                crypto_wipe(pw, MAX_PASS_LEN);
                lockfast_secret_free(pw);
                return json_err_us("Vault not initialized yet", elapsed_us_since(t0));
            }
            ok = session_unlock(&ctx->s, pw);
        }
        crypto_wipe(pw, MAX_PASS_LEN);
        lockfast_secret_free(pw);

        if (!ok) {
            ctx_lock(ctx);
            return json_err_us(is_create ? "Failed to create vault" : "Wrong master password",
                               elapsed_us_since(t0));
        }
        if (!session_cache_in_agent(&ctx->s, ctx->vault_path, ctx->sock_path)) {
            ctx_lock(ctx);
            return json_err_us("Unlocked vault, but failed to cache key in lockfast-agent",
                               elapsed_us_since(t0));
        }
        if (!serve_mode) {
            ctx_lock(ctx);
        }
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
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

        ctx_lock(ctx);
        bool initialized = false;
        if (!ctx_open_db(ctx, &initialized) || !initialized) {
            ctx_lock(ctx);
            return json_err_us("Vault is not initialized yet", elapsed_us_since(t0));
        }

        SssShare *shares = sodium_malloc(SSS_MAX_SHARES * sizeof(SssShare));
        uint8_t *rec_key = sodium_malloc(SSS_SECRET_LEN);
        uint8_t *dek = sodium_malloc(VAULT_KEY_LEN);
        if (!shares || !rec_key || !dek) {
            lockfast_secret_free(shares);
            lockfast_secret_free(rec_key);
            lockfast_secret_free(dek);
            ctx_lock(ctx);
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
            ctx_lock(ctx);
            return json_err_us("Invalid or insufficient recovery shares / key checksum",
                               elapsed_us_since(t0));
        }

        KeyslotInfo matched;
        memset(&matched, 0, sizeof(matched));
        bool unlocked_ks = db_unlock_with_keyslot(ctx->s.db, rec_key, dek, &matched);
        crypto_wipe(rec_key, SSS_SECRET_LEN);
        lockfast_secret_free(rec_key);

        if (!unlocked_ks) {
            crypto_wipe(dek, VAULT_KEY_LEN);
            lockfast_secret_free(dek);
            ctx_lock(ctx);
            return json_err_us("Recovery key/shares do not match any active keyslot",
                               elapsed_us_since(t0));
        }

        bool reset_ok = db_reset_master_password_with_dek(ctx->s.db, dek, new_pw);
        if (reset_ok) {
            ctx_checkpoint_passive(ctx);
            (void)agent_lock_all(ctx->sock_path);
            if (session_unlock_with_dek(&ctx->s, dek)) {
                (void)session_cache_in_agent(&ctx->s, ctx->vault_path, ctx->sock_path);
            }
        }
        crypto_wipe(dek, VAULT_KEY_LEN);
        lockfast_secret_free(dek);
        if (!serve_mode || !reset_ok) {
            ctx_lock(ctx);
        }
        if (!reset_ok) {
            return json_err_us("Failed to reset master password", elapsed_us_since(t0));
        }

        fputs("{\"ok\":true,\"matchedSlotLabel\":", stdout);
        print_json_str(matched.label);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        return 0;
    }

    const char *open_err = "Failed";
    if (!ctx_verify_or_unlock_via_agent(ctx, &open_err)) {
        return json_err_us(open_err, elapsed_us_since(t0));
    }

    int rc = 0;

    if (strcmp(cmd, "list") == 0) {
        const char *query = (argc >= 1 && argv[0][0] != '\0') ? argv[0] : NULL;
        VaultSummary *list = NULL;
        size_t count = 0;
        if (!session_list_entries(&ctx->s, query, &list, &count)) {
            rc = json_err_us("Failed to list entries", elapsed_us_since(t0));
            goto done;
        }
        fputs("{\"ok\":true,\"entries\":[", stdout);
        for (size_t i = 0; i < count; i++) {
            if (i > 0) putchar(',');
            printf("{\"id\":%" PRId64 ",\"title\":", list[i].id);
            print_json_str(list[i].title);
            fputs(",\"username\":", stdout);
            print_json_str(list[i].username);
            fputs(",\"url\":", stdout);
            print_json_str(list[i].url);
            fputs(",\"folder\":", stdout);
            print_json_str(list[i].folder);
            fputs(",\"collection\":", stdout);
            print_json_str(list[i].collection);
            putchar('}');
        }
        printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        if (list) {
            crypto_wipe(list, count * sizeof(VaultSummary));
            free(list);
        }
        goto done;
    }

    if (strcmp(cmd, "audit") == 0) {
        VaultSummary *list = NULL;
        size_t count = 0;
        if (!session_list_entries(&ctx->s, NULL, &list, &count)) {
            rc = json_err_us("Failed to list entries for audit", elapsed_us_since(t0));
            goto done;
        }

        uint8_t *eph_key = sodium_malloc(32U);
        VaultEntry *e = sodium_malloc(sizeof(*e));
        AuditItem *items = count > 0U ? calloc(count, sizeof(AuditItem)) : NULL;
        if (!eph_key || !e || (count > 0U && !items)) {
            lockfast_secret_free(eph_key);
            lockfast_secret_free(e);
            free(items);
            if (list) {
                crypto_wipe(list, count * sizeof(VaultSummary));
                free(list);
            }
            rc = json_err_us("Out of locked memory", elapsed_us_since(t0));
            goto done;
        }
        randombytes_buf(eph_key, 32U);

        size_t valid_count = 0U;
        for (size_t i = 0; i < count; i++) {
            memset(e, 0, sizeof(*e));
            if (!session_get_entry(&ctx->s, list[i].id, e)) {
                continue;
            }
            AuditItem *it = &items[valid_count++];
            it->id = e->id;
            it->has_password = (e->password[0] != '\0');
            it->password_len = strlen(e->password);
            it->has_totp = (e->totp[0] != '\0');
            it->has_passkey = e->passkey.present;
            it->has_notes = (e->notes[0] != '\0');
            it->insecure_http = url_is_insecure_http(e->url);
            it->missing_2fa = (it->has_password && e->url[0] != '\0' && !it->has_totp && !it->has_passkey);

            if (it->has_password) {
                evaluate_password_strength(e->password, &it->entropy_bits, &it->strength_score, &it->strength_tier);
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
        crypto_wipe(eph_key, 32U);
        lockfast_secret_free(eph_key);
        lockfast_secret_free(e);
        if (list) {
            crypto_wipe(list, count * sizeof(VaultSummary));
            free(list);
        }

        size_t weak_cnt = 0, reused_entries = 0, reused_groups = 0, totp_cnt = 0, pk_cnt = 0, http_cnt = 0, miss2fa_cnt = 0;
        size_t pw_total = 0;
        for (size_t i = 0; i < valid_count; i++) {
            if (items[i].has_password) {
                pw_total++;
                if (items[i].strength_score < 60U) weak_cnt++;
                size_t match_cnt = 0;
                for (size_t j = 0; j < valid_count; j++) {
                    if (items[j].has_password && strcmp(items[i].reuse_tag, items[j].reuse_tag) == 0) {
                        match_cnt++;
                    }
                }
                if (match_cnt > 1U) {
                    items[i].reused = true;
                    reused_entries++;
                    bool first = true;
                    for (size_t j = 0; j < i; j++) {
                        if (items[j].has_password && strcmp(items[i].reuse_tag, items[j].reuse_tag) == 0) {
                            first = false;
                            break;
                        }
                    }
                    if (first) reused_groups++;
                }
            }
            if (items[i].has_totp) totp_cnt++;
            if (items[i].has_passkey) pk_cnt++;
            if (items[i].insecure_http) http_cnt++;
            if (items[i].missing_2fa) miss2fa_cnt++;
        }

        int32_t health = 100;
        if (pw_total > 0) {
            int32_t weak_pen = (int32_t)((weak_cnt * 42U) / pw_total);
            int32_t reuse_pen = (int32_t)((reused_entries * 42U) / pw_total);
            int32_t http_pen = (int32_t)(http_cnt > 0 ? (http_cnt * 12U) / valid_count + 4U : 0U);
            int32_t mfa_pen = (int32_t)((miss2fa_cnt * 14U) / (valid_count ? valid_count : 1U));
            health -= (weak_pen + reuse_pen + http_pen + mfa_pen);
            if (health < 0) health = 0;
        }

        printf("{\"ok\":true,\"summary\":{\"total\":%zu,\"passwordTotal\":%zu,\"healthScore\":%" PRId32
               ",\"weakCount\":%zu,\"reusedEntryCount\":%zu,\"reusedGroupCount\":%zu"
               ",\"totpCount\":%zu,\"passkeyCount\":%zu,\"insecureUrlCount\":%zu,\"missing2faCount\":%zu},\"items\":[",
               valid_count, pw_total, health, weak_cnt, reused_entries, reused_groups,
               totp_cnt, pk_cnt, http_cnt, miss2fa_cnt);

        for (size_t i = 0; i < valid_count; i++) {
            if (i > 0) putchar(',');
            printf("{\"id\":%" PRId64 ",\"hasPassword\":%s,\"passwordLen\":%zu,\"entropyBits\":%u"
                   ",\"strengthScore\":%u,\"strengthTier\":",
                   items[i].id,
                   items[i].has_password ? "true" : "false",
                   items[i].password_len,
                   items[i].entropy_bits,
                   items[i].strength_score);
            print_json_str(items[i].strength_tier);
            fputs(",\"reuseTag\":", stdout);
            print_json_str(items[i].reused ? items[i].reuse_tag : "");
            printf(",\"reused\":%s,\"hasTotp\":%s,\"hasPasskey\":%s,\"hasNotes\":%s"
                   ",\"insecureHttp\":%s,\"missingTwoFactor\":%s}",
                   items[i].reused ? "true" : "false",
                   items[i].has_totp ? "true" : "false",
                   items[i].has_passkey ? "true" : "false",
                   items[i].has_notes ? "true" : "false",
                   items[i].insecure_http ? "true" : "false",
                   items[i].missing_2fa ? "true" : "false");
        }
        printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        free(items);
        goto done;
    }

    if (strcmp(cmd, "totp-all") == 0) {
        VaultSummary *list = NULL;
        size_t count = 0;
        if (!session_list_entries(&ctx->s, NULL, &list, &count)) {
            rc = json_err_us("Failed to list entries", elapsed_us_since(t0));
            goto done;
        }
        VaultEntry *e = sodium_malloc(sizeof(*e));
        if (!e) {
            if (list) { crypto_wipe(list, count * sizeof(VaultSummary)); free(list); }
            rc = json_err_us("Out of locked memory", elapsed_us_since(t0));
            goto done;
        }

        fputs("{\"ok\":true,\"items\":[", stdout);
        bool first = true;
        time_t now = time(NULL);
        for (size_t i = 0; i < count; i++) {
            memset(e, 0, sizeof(*e));
            if (!session_get_entry(&ctx->s, list[i].id, e)) continue;
            if (e->totp[0] != '\0') {
                char code[16] = {0};
                uint32_t rem = 0;
                if (now >= 0 && totp_generate(e->totp, (int64_t)now, code, sizeof(code), &rem)) {
                    if (!first) putchar(',');
                    first = false;
                    printf("{\"id\":%" PRId64 ",\"title\":", e->id);
                    print_json_str(e->title);
                    fputs(",\"username\":", stdout);
                    print_json_str(e->username);
                    fputs(",\"url\":", stdout);
                    print_json_str(e->url);
                    fputs(",\"folder\":", stdout);
                    print_json_str(e->folder);
                    fputs(",\"totpCode\":", stdout);
                    print_json_str(code);
                    printf(",\"totpRemainingSec\":%u}", rem);
                }
                crypto_wipe(code, sizeof(code));
            }
            crypto_wipe(e, sizeof(*e));
        }
        printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        lockfast_secret_free(e);
        if (list) {
            crypto_wipe(list, count * sizeof(VaultSummary));
            free(list);
        }
        goto done;
    }

    if (strcmp(cmd, "inspect") == 0 || strcmp(cmd, "reveal") == 0 || strcmp(cmd, "totp") == 0) {
        int64_t id = 0;
        if (argc < 1 || !vault_parse_entry_id(argv[0], &id)) {
            rc = json_err_us("Invalid entry ID", elapsed_us_since(t0));
            goto done;
        }
        VaultEntry *e = sodium_malloc(sizeof(*e));
        if (!e) {
            rc = json_err_us("Out of locked memory", elapsed_us_since(t0));
            goto done;
        }
        memset(e, 0, sizeof(*e));
        if (!session_get_entry(&ctx->s, id, e)) {
            lockfast_secret_free(e);
            rc = json_err_us("Entry not found or decryption failed", elapsed_us_since(t0));
            goto done;
        }

        char code[16] = {0};
        uint32_t rem_sec = 0;
        bool has_totp = (e->totp[0] != '\0');
        if (has_totp) {
            time_t now = time(NULL);
            if (now < 0 || !totp_generate(e->totp, (int64_t)now, code, sizeof(code), &rem_sec)) {
                code[0] = '\0';
            }
        }

        if (strcmp(cmd, "totp") == 0) {
            printf("{\"ok\":true,\"hasTotp\":%s,\"totpCode\":", has_totp ? "true" : "false");
            print_json_str(code);
            printf(",\"totpRemainingSec\":%u,\"elapsedUs\":%" PRIu64 "}\n",
                   rem_sec, elapsed_us_since(t0));
            fflush(stdout);
            crypto_wipe(code, sizeof(code));
            crypto_wipe(e, sizeof(*e));
            lockfast_secret_free(e);
            goto done;
        }

        if (strcmp(cmd, "reveal") == 0) {
            const char *field = (argc >= 2) ? argv[1] : "password";
            fputs("{\"ok\":true,\"value\":", stdout);
            if (strcmp(field, "notes") == 0) print_json_str(e->notes);
            else if (strcmp(field, "totpSpec") == 0) print_json_str(e->totp);
            else print_json_str(e->password);
            printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
            fflush(stdout);
            crypto_wipe(code, sizeof(code));
            crypto_wipe(e, sizeof(*e));
            lockfast_secret_free(e);
            goto done;
        }

        char pk_summary[512] = {0};
        vault_passkey_format_summary(&e->passkey, pk_summary, sizeof(pk_summary));
        uint32_t ent = 0, score = 0;
        const char *tier = "empty";
        evaluate_password_strength(e->password, &ent, &score, &tier);
        char created_at[64] = {0};
        query_entry_created_at(ctx->s.db, e->id, created_at, sizeof(created_at));

        printf("{\"ok\":true,\"entry\":{\"id\":%" PRId64 ",\"title\":", e->id);
        print_json_str(e->title);
        fputs(",\"username\":", stdout);
        print_json_str(e->username);
        fputs(",\"url\":", stdout);
        print_json_str(e->url);
        fputs(",\"folder\":", stdout);
        print_json_str(e->folder);
        fputs(",\"collection\":", stdout);
        print_json_str(e->collection);
        fputs(",\"createdAt\":", stdout);
        print_json_str(created_at);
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
        printf(",\"totpRemainingSec\":%u,\"hasPasskey\":%s,\"passkeySummary\":",
               rem_sec,
               e->passkey.present ? "true" : "false");
        print_json_str(pk_summary);
        fputs(",\"passkey\":", stdout);
        print_passkey_json(&e->passkey);
        printf("},\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);

        crypto_wipe(code, sizeof(code));
        crypto_wipe(e, sizeof(*e));
        lockfast_secret_free(e);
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
        if (!session_get_entry(&ctx->s, id, e)) {
            lockfast_secret_free(e);
            rc = json_err_us("Entry not found", elapsed_us_since(t0));
            goto done;
        }
        bool copied = false;
        uint32_t rem_sec = 0;
        if (strcmp(field, "username") == 0) {
            if (e->username[0] == '\0') {
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Entry has no username", elapsed_us_since(t0));
                goto done;
            }
            copied = clipboard_copy_secret(e->username);
        } else if (strcmp(field, "totp") == 0) {
            if (e->totp[0] == '\0') {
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
            if (e->notes[0] == '\0') {
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Entry has no notes", elapsed_us_since(t0));
                goto done;
            }
            copied = clipboard_copy_secret(e->notes);
        } else {
            if (e->password[0] == '\0') {
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Entry has no password", elapsed_us_since(t0));
                goto done;
            }
            copied = clipboard_copy_secret(e->password);
        }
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
        VaultEntry *e = sodium_malloc(sizeof(*e));
        if (!e) {
            rc = json_err_us("Out of locked memory", elapsed_us_since(t0));
            goto done;
        }
        memset(e, 0, sizeof(*e));
        if (strlen(lines[0]) >= sizeof(e->title) ||
            strlen(lines[1]) >= sizeof(e->username) ||
            strlen(lines[2]) >= sizeof(e->url) ||
            strlen(lines[3]) >= sizeof(e->folder) ||
            strlen(lines[4]) >= sizeof(e->collection) ||
            strlen(lines[5]) >= sizeof(e->password) ||
            strlen(lines[6]) >= sizeof(e->notes) ||
            strlen(lines[7]) >= MAX_TOTP_LEN) {
            lockfast_secret_free(e);
            rc = json_err_us("One or more fields exceed vault size limit", elapsed_us_since(t0));
            goto done;
        }
        snprintf(e->title, sizeof(e->title), "%s", lines[0]);
        snprintf(e->username, sizeof(e->username), "%s", lines[1]);
        snprintf(e->url, sizeof(e->url), "%s", lines[2]);
        snprintf(e->folder, sizeof(e->folder), "%s", lines[3]);
        snprintf(e->collection, sizeof(e->collection), "%s", lines[4]);
        snprintf(e->password, sizeof(e->password), "%s", lines[5]);
        snprintf(e->notes, sizeof(e->notes), "%s", lines[6]);

        if (e->title[0] == '\0') {
            crypto_wipe(e, sizeof(*e));
            lockfast_secret_free(e);
            rc = json_err_us("Title is required", elapsed_us_since(t0));
            goto done;
        }
        if (lines[7][0] != '\0') {
            if (!totp_normalize_spec(lines[7], e->totp, sizeof(e->totp))) {
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Invalid TOTP secret or otpauth:// URI", elapsed_us_since(t0));
                goto done;
            }
        }
        if (!vault_entry_is_valid(e)) {
            crypto_wipe(e, sizeof(*e));
            lockfast_secret_free(e);
            rc = json_err_us("Invalid entry characters or field too long", elapsed_us_since(t0));
            goto done;
        }
        int64_t new_id = 0;
        bool added = session_add_entry(&ctx->s, e, &new_id);
        crypto_wipe(e, sizeof(*e));
        lockfast_secret_free(e);
        if (!added) {
            rc = json_err_us("Failed to save entry", elapsed_us_since(t0));
            goto done;
        }
        ctx_checkpoint_passive(ctx);
        printf("{\"ok\":true,\"id\":%" PRId64 ",\"elapsedUs\":%" PRIu64 "}\n",
               new_id, elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "update") == 0) {
        int64_t id = 0;
        if (argc < 1 || !vault_parse_entry_id(argv[0], &id) || line_count < 10) {
            rc = json_err_us("Invalid update arguments", elapsed_us_since(t0));
            goto done;
        }
        VaultEntry *e = sodium_malloc(sizeof(*e));
        if (!e) {
            rc = json_err_us("Out of locked memory", elapsed_us_since(t0));
            goto done;
        }
        memset(e, 0, sizeof(*e));
        if (!session_get_entry(&ctx->s, id, e)) {
            lockfast_secret_free(e);
            rc = json_err_us("Entry not found", elapsed_us_since(t0));
            goto done;
        }
        if (strlen(lines[0]) >= sizeof(e->title) ||
            strlen(lines[1]) >= sizeof(e->username) ||
            strlen(lines[2]) >= sizeof(e->url) ||
            strlen(lines[3]) >= sizeof(e->folder) ||
            strlen(lines[4]) >= sizeof(e->collection) ||
            strlen(lines[6]) >= sizeof(e->password) ||
            strlen(lines[7]) >= sizeof(e->notes) ||
            strlen(lines[9]) >= MAX_TOTP_LEN ||
            lines[0][0] == '\0') {
            crypto_wipe(e, sizeof(*e));
            lockfast_secret_free(e);
            rc = json_err_us("Title required and fields must fit vault limits", elapsed_us_since(t0));
            goto done;
        }
        snprintf(e->title, sizeof(e->title), "%s", lines[0]);
        snprintf(e->username, sizeof(e->username), "%s", lines[1]);
        snprintf(e->url, sizeof(e->url), "%s", lines[2]);
        snprintf(e->folder, sizeof(e->folder), "%s", lines[3]);
        snprintf(e->collection, sizeof(e->collection), "%s", lines[4]);
        snprintf(e->notes, sizeof(e->notes), "%s", lines[7]);

        if (strcmp(lines[5], "clear") == 0) {
            crypto_wipe(e->password, sizeof(e->password));
        } else if (strcmp(lines[5], "set") == 0) {
            snprintf(e->password, sizeof(e->password), "%s", lines[6]);
        }

        if (strcmp(lines[8], "clear") == 0) {
            crypto_wipe(e->totp, sizeof(e->totp));
        } else if (strcmp(lines[8], "set") == 0) {
            if (lines[9][0] == '\0') {
                crypto_wipe(e->totp, sizeof(e->totp));
            } else if (!totp_normalize_spec(lines[9], e->totp, sizeof(e->totp))) {
                crypto_wipe(e, sizeof(*e));
                lockfast_secret_free(e);
                rc = json_err_us("Invalid TOTP secret or otpauth:// URI", elapsed_us_since(t0));
                goto done;
            }
        }

        if (!vault_entry_is_valid(e)) {
            crypto_wipe(e, sizeof(*e));
            lockfast_secret_free(e);
            rc = json_err_us("Invalid entry characters or field too long", elapsed_us_since(t0));
            goto done;
        }
        bool updated = false;
        bool ok = session_update_entry(&ctx->s, e, &updated);
        crypto_wipe(e, sizeof(*e));
        lockfast_secret_free(e);
        if (!ok || !updated) {
            rc = json_err_us("Failed to update entry", elapsed_us_since(t0));
            goto done;
        }
        ctx_checkpoint_passive(ctx);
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
        bool ok = session_delete_entry(&ctx->s, id, &deleted);
        if (!ok || !deleted) {
            rc = json_err_us("Failed to delete entry", elapsed_us_since(t0));
            goto done;
        }
        ctx_checkpoint_passive(ctx);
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
        bool ok = session_change_master_password(&ctx->s, lines[0], lines[1]);
        if (ok) {
            ctx_checkpoint_passive(ctx);
            (void)session_cache_in_agent(&ctx->s, ctx->vault_path, ctx->sock_path);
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
        KeyslotInfo *slots = NULL;
        size_t count = 0;
        bool ok = session_list_keyslots(&ctx->s, &slots, &count);
        if (!ok) {
            rc = json_err_us("Failed to list emergency keyslots", elapsed_us_since(t0));
            goto done;
        }
        fputs("{\"ok\":true,\"keyslots\":[", stdout);
        for (size_t i = 0; i < count; i++) {
            if (i > 0) putchar(',');
            printf("{\"id\":%" PRId64 ",\"label\":", slots[i].slot_id);
            print_json_str(slots[i].label);
            printf(",\"type\":%u,\"threshold\":%u,\"shares\":%u,\"createdAt\":%" PRId64 "}",
                   slots[i].slot_type, slots[i].threshold, slots[i].total_shares, slots[i].created_at);
        }
        printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        free(slots);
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
                !session_add_keyslot(&ctx->s, rec_key, KEYSLOT_TYPE_RECOVERY, 1U, 1U, label, &slot_id)) {
                crypto_wipe(rec_key, SSS_SECRET_LEN);
                crypto_wipe(str_buf, SSS_SHARE_STR_MAX);
                lockfast_secret_free(rec_key);
                lockfast_secret_free(str_buf);
                lockfast_secret_free(shares);
                rc = json_err_us("Failed to add recovery keyslot (max 16 slots)", elapsed_us_since(t0));
                goto done;
            }
            ctx_checkpoint_passive(ctx);
            printf("{\"ok\":true,\"slotId\":%" PRId64 ",\"label\":", slot_id);
            print_json_str(label);
            fputs(",\"type\":1,\"threshold\":1,\"shares\":1,\"secrets\":[", stdout);
            print_json_str(str_buf);
            printf("],\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
            fflush(stdout);
        } else {
            if (!sss_split(rec_key, (uint8_t)thresh, (uint8_t)total, shares) ||
                !session_add_keyslot(&ctx->s, rec_key, KEYSLOT_TYPE_SHAMIR,
                                     (uint32_t)thresh, (uint32_t)total, label, &slot_id)) {
                crypto_wipe(rec_key, SSS_SECRET_LEN);
                crypto_wipe(shares, SSS_MAX_SHARES * sizeof(SssShare));
                lockfast_secret_free(rec_key);
                lockfast_secret_free(str_buf);
                lockfast_secret_free(shares);
                rc = json_err_us("Failed to add Shamir keyslot (max 16 slots)", elapsed_us_since(t0));
                goto done;
            }
            ctx_checkpoint_passive(ctx);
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
        if (!session_revoke_keyslot(&ctx->s, slot_id)) {
            rc = json_err_us("Emergency keyslot not found", elapsed_us_since(t0));
            goto done;
        }
        ctx_checkpoint_passive(ctx);
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "emergency-rotate-dek") == 0) {
        if (line_count < 1 || lines[0][0] == '\0' || strlen(lines[0]) >= MAX_PASS_LEN) {
            rc = json_err_us("Current master password required", elapsed_us_since(t0));
            goto done;
        }
        bool ok = session_rotate_dek(&ctx->s, lines[0], ctx->vault_path, ctx->sock_path);
        if (!ok) {
            rc = json_err_us("DEK rotation failed (incorrect current master password)", elapsed_us_since(t0));
            goto done;
        }
        ctx_checkpoint_passive(ctx);
        (void)session_cache_in_agent(&ctx->s, ctx->vault_path, ctx->sock_path);
        printf("{\"ok\":true,\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
        goto done;
    }

    if (strcmp(cmd, "import") == 0) {
        /* import <format> <path> ; optional line[0]: passphrase */
        if (argc < 2 || argv[1][0] == '\0') {
            rc = json_err_us("Invalid import arguments", elapsed_us_since(t0));
            goto done;
        }
        const char *fmt = argv[0];
        const char *in_path = argv[1];
        const char *pw = (line_count >= 1 && lines[0][0] != '\0') ? lines[0] : NULL;
        char err_buf[256] = {0};
        TransferStats stats = {0, 0};
        bool ok = false;

        if (strcmp(fmt, "auto") == 0) {
            if (ascii_ends_with_ci(in_path, ".csv")) {
                fmt = "csv";
            } else if (ascii_ends_with_ci(in_path, ".json")) {
                JsonExportFormat jfmt = transfer_probe_json_file(in_path, err_buf, sizeof(err_buf));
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
            } else if (ascii_ends_with_ci(in_path, ".zip")) {
                ProtonZipKind zkind = transfer_probe_proton_zip_file(in_path, err_buf, sizeof(err_buf));
                if (zkind == PROTON_ZIP_PLAINTEXT) fmt = "proton-zip";
                else if (zkind == PROTON_ZIP_PGP) fmt = "proton-pgp-zip";
                else {
                    rc = json_err_us(err_buf[0] ? err_buf : "Unrecognized ZIP archive (expected Proton Pass export)", elapsed_us_since(t0));
                    goto done;
                }
            } else if (ascii_ends_with_ci(in_path, ".pgp") || ascii_ends_with_ci(in_path, ".asc")) {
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

        if (strcmp(fmt, "csv") == 0) {
            ok = session_import_csv(&ctx->s, in_path, &stats, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-json") == 0) {
            ok = session_import_bitwarden_json(&ctx->s, in_path, &stats, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-enc-json") == 0) {
            ok = session_import_bitwarden_json_encrypted(&ctx->s, in_path, pw, &stats, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-json") == 0) {
            ok = session_import_proton_json(&ctx->s, in_path, &stats, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-zip") == 0) {
            ok = session_import_proton_zip(&ctx->s, in_path, &stats, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-pgp") == 0) {
            ok = session_import_proton_pgp(&ctx->s, in_path, pw, &stats, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-pgp-zip") == 0) {
            ok = session_import_proton_pgp_zip(&ctx->s, in_path, pw, &stats, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "lockfast") == 0) {
            ok = session_import_lockfast(&ctx->s, in_path, pw, &stats, err_buf, sizeof(err_buf));
        } else {
            rc = json_err_us("Unsupported import format", elapsed_us_since(t0));
            goto done;
        }

        if (!ok) {
            rc = json_err_us(err_buf[0] ? err_buf : "Import failed", elapsed_us_since(t0));
            goto done;
        }
        ctx_checkpoint_passive(ctx);
        printf("{\"ok\":true,\"imported\":%zu,\"skipped\":%zu,\"format\":",
               stats.imported, stats.skipped);
        print_json_str(fmt);
        printf(",\"elapsedUs\":%" PRIu64 "}\n", elapsed_us_since(t0));
        fflush(stdout);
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
            ok = session_export_lockfast(&ctx->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-json") == 0) {
            ok = session_export_bitwarden_json(&ctx->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-org-json") == 0) {
            ok = session_export_bitwarden_org_json(&ctx->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-enc-json") == 0) {
            ok = session_export_bitwarden_json_encrypted(&ctx->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "bitwarden-org-enc-json") == 0) {
            ok = session_export_bitwarden_org_json_encrypted(&ctx->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-json") == 0) {
            ok = session_export_proton_json(&ctx->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-zip") == 0) {
            ok = session_export_proton_zip(&ctx->s, out_path, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-pgp") == 0) {
            ok = session_export_proton_pgp(&ctx->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
        } else if (strcmp(fmt, "proton-pgp-zip") == 0) {
            ok = session_export_proton_pgp_zip(&ctx->s, out_path, pw, &exported, err_buf, sizeof(err_buf));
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
    if (!serve_mode) {
        ctx_lock(ctx);
    }
    return rc;
}

static int run_serve_loop(BridgeCtx *ctx) {
    char *header = sodium_malloc(256U);
    char *arg_buf = sodium_malloc((size_t)SERVE_MAX_ARGS * SERVE_LINE_CAP);
    char *line_buf = sodium_malloc((size_t)SERVE_MAX_LINES * SERVE_LINE_CAP);
    if (!header || !arg_buf || !line_buf) {
        lockfast_secret_free(header);
        lockfast_secret_free(arg_buf);
        lockfast_secret_free(line_buf);
        return json_err("Out of locked memory");
    }

    char *argv_ptrs[SERVE_MAX_ARGS];
    char *line_ptrs[SERVE_MAX_LINES];
    for (int i = 0; i < SERVE_MAX_ARGS; i++) {
        argv_ptrs[i] = arg_buf + (size_t)i * SERVE_LINE_CAP;
    }
    for (int i = 0; i < SERVE_MAX_LINES; i++) {
        line_ptrs[i] = line_buf + (size_t)i * SERVE_LINE_CAP;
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
        for (int i = 0; i < argc; i++) {
            if (!read_line_buf(argv_ptrs[i], SERVE_LINE_CAP)) {
                frame_ok = false;
                break;
            }
        }
        for (int i = 0; frame_ok && i < line_count; i++) {
            if (!read_line_buf(line_ptrs[i], SERVE_LINE_CAP)) {
                frame_ok = false;
                break;
            }
        }
        if (!frame_ok) {
            (void)json_err("Unexpected EOF or oversized line in worker frame");
            break;
        }

        if (strcmp(cmd, "quit") == 0) {
            ctx_lock(ctx);
            fputs("{\"ok\":true}\n", stdout);
            fflush(stdout);
            break;
        }

        (void)dispatch_command(ctx, true, cmd, argc, argv_ptrs, line_count, line_ptrs);

        crypto_wipe(arg_buf, (size_t)argc * SERVE_LINE_CAP);
        crypto_wipe(line_buf, (size_t)line_count * SERVE_LINE_CAP);
        crypto_wipe(header, 256U);
    }

    ctx_lock(ctx);
    crypto_wipe(arg_buf, (size_t)SERVE_MAX_ARGS * SERVE_LINE_CAP);
    crypto_wipe(line_buf, (size_t)SERVE_MAX_LINES * SERVE_LINE_CAP);
    crypto_wipe(header, 256U);
    lockfast_secret_free(header);
    lockfast_secret_free(arg_buf);
    lockfast_secret_free(line_buf);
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
        ctx_lock(&ctx);
        clipboard_reap_cleaner(false);
        return rc;
    }

    const char *cmd = argv[1];
    int cmd_argc = argc - 2;
    char **cmd_argv = (cmd_argc > 0) ? (argv + 2) : NULL;

    /* One-shot CLI compatibility: read optional stdin lines into locked memory */
    char *line_buf = sodium_malloc((size_t)SERVE_MAX_LINES * SERVE_LINE_CAP);
    if (!line_buf) return json_err("Out of locked memory");
    char *line_ptrs[SERVE_MAX_LINES];
    int line_count = 0;

    int expected_lines = 0;
    if (strcmp(cmd, "unlock") == 0 || strcmp(cmd, "create") == 0 ||
        strcmp(cmd, "emergency-rotate-dek") == 0 || strcmp(cmd, "emergency-setup") == 0) {
        expected_lines = 1;
    } else if (strcmp(cmd, "change-master") == 0) {
        expected_lines = 2;
    } else if (strcmp(cmd, "add") == 0) {
        expected_lines = 8;
    } else if (strcmp(cmd, "update") == 0) {
        expected_lines = 10;
    } else if (strcmp(cmd, "import") == 0 || strcmp(cmd, "export") == 0 || strcmp(cmd, "emergency-recover") == 0) {
        expected_lines = SERVE_MAX_LINES;
    }

    for (int i = 0; i < expected_lines; i++) {
        line_ptrs[i] = line_buf + (size_t)i * SERVE_LINE_CAP;
        if (!read_line_buf(line_ptrs[i], SERVE_LINE_CAP)) {
            break;
        }
        line_count++;
    }

    int rc = dispatch_command(&ctx, false, cmd, cmd_argc, cmd_argv, line_count, line_ptrs);
    ctx_lock(&ctx);
    crypto_wipe(line_buf, (size_t)SERVE_MAX_LINES * SERVE_LINE_CAP);
    lockfast_secret_free(line_buf);
    clipboard_reap_cleaner(false);
    return rc;
}
