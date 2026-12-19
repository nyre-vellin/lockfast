#ifndef LOCKFAST_MODEL_H
#define LOCKFAST_MODEL_H

#include "vault.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define MODEL_SCHEMA_VERSION        4U

#define MODEL_TITLE_MAX             127U
#define MODEL_USER_MAX              127U
#define MODEL_URL_MAX               255U
#define MODEL_FOLDER_MAX            127U
#define MODEL_COLLECTION_MAX        255U
#define MODEL_PASSWORD_MAX          255U
#define MODEL_NOTES_SUMMARY_MAX     511U
#define MODEL_TOTP_MAX              255U
#define MODEL_LONG_NOTES_MAX        65536U
#define MODEL_EXT_META_MAX          65536U
#define MODEL_EXT_SEC_MAX           131072U
#define MODEL_SECTIONS_MAX          24U
#define MODEL_FIELDS_PER_SEC_MAX    32U
#define MODEL_SEC_TITLE_MAX         256U
#define MODEL_FIELD_LABEL_MAX       256U
#define MODEL_FIELD_VALUE_MAX       8192U
#define MODEL_FIELD_ID_MAX          64U
#define MODEL_TAGS_MAX              32U
#define MODEL_TAG_MAX               160U
#define MODEL_EXTRA_URLS_MAX        16U
#define MODEL_PW_HISTORY_MAX        20U

typedef enum {
    MODEL_LIFE_ACTIVE = 0,
    MODEL_LIFE_ARCHIVED = 1,
    MODEL_LIFE_TRASHED = 2
} ModelLifecycle;

typedef enum {
    MODEL_FILTER_ACTIVE = 0,
    MODEL_FILTER_ARCHIVED = 1,
    MODEL_FILTER_TRASHED = 2,
    MODEL_FILTER_ALL = 3
} ModelLifecycleFilter;

typedef struct {
    const char *label;
    const char *type;
    const char *default_value;
} ModelDefaultFieldDef;

typedef struct {
    const char                 *title;
    size_t                      field_count;
    const ModelDefaultFieldDef *fields;
} ModelDefaultSectionDef;

typedef struct {
    const char                   *id;
    const char                   *label;
    const char                   *plural;
    const char                   *icon;
    const char                   *primary_user_label;
    const char                   *primary_user_placeholder;
    const char                   *primary_secret_label;
    bool                          has_url;
    bool                          has_totp;
    size_t                        default_section_count;
    const ModelDefaultSectionDef *default_sections;
} ModelCategoryDef;

typedef struct {
    char id[24];
    bool favorite;
    bool archived;
    int64_t trashed_at;
    int64_t updated_at;
} ModelItemMeta;

#define MODEL_QUERY_MAX_TERMS 16U

typedef struct {
    ModelLifecycleFilter status_filter;
    bool                 has_status_filter;
    char                 item_type[24];
    char                 tag[64];
    char                 folder[64];
    char                 vault_filter[64];
    bool                 require_favorite;
    bool                 require_unfavorite;
    bool                 require_totp;
    bool                 require_passkey;
    size_t               text_term_count;
    char                 text_terms[MODEL_QUERY_MAX_TERMS][64];
} ModelQuery;

typedef enum {
    MODEL_GEN_RANDOM = 0,
    MODEL_GEN_PASSPHRASE = 1,
    MODEL_GEN_PIN = 2
} ModelGenMode;

typedef struct {
    ModelGenMode mode;
    int          length;
    bool         use_digits;
    bool         use_symbols;
    bool         use_upper;
    bool         use_lower;
    bool         exclude_ambiguous;
    int          word_count;
    char         separator;
    bool         capitalize;
    bool         include_number;
} ModelGenOptions;

/* Canonical category & field type registry */
const ModelCategoryDef *model_categories(size_t *out_count);
const ModelCategoryDef *model_category_find(const char *id);
const char             *model_category_normalize(const char *raw);
const char             *model_field_type_normalize(const char *raw);
bool                    model_field_type_valid(const char *type_id);
const char *const      *model_field_types(size_t *out_count);
const char             *model_passphrase_word(size_t index);

/* Authoritative schema contract emission (CLI + Bridge -> TS/Browser) */
bool  model_emit_schema_json(FILE *out);
char *model_build_schema_json(size_t *out_len);

/* Byte-safe UTF-8 and control validation (no silent truncation) */
bool model_validate_single_line(const char *raw,
                                const char *label,
                                size_t max_bytes,
                                bool required,
                                char *err_buf,
                                size_t err_cap);

bool model_validate_multiline(const char *raw,
                              const char *label,
                              size_t max_bytes,
                              char **out_normalized_alloc,
                              char *out_summary,
                              size_t summary_cap,
                              char *err_buf,
                              size_t err_cap);

/* Stable UUIDv4 generator & canonical extension JSON normalization/merge */
void model_uuid_v4_str(char out[37]);
void model_uuid_format(const uint8_t raw[16], char out[37]);
bool model_uuid_parse(const char *s, uint8_t out_u[16]);

void model_parse_item_meta(const char *ext_meta_json,
                           const VaultSummary *fallback_summary,
                           const VaultEntry *fallback_entry,
                           ModelItemMeta *out);

ModelLifecycle model_meta_lifecycle(const ModelItemMeta *m);

/* Caller must wipe and free *out_json with free(). */
bool model_normalize_ext_meta(const char *orig_meta_json,
                              const char *patch_meta_json,
                              int64_t now_ms,
                              bool is_update,
                              char **out_json,
                              char *err_buf,
                              size_t err_cap);

/* Caller must wipe and free *out_json with free(). */
bool model_normalize_ext_sec(const char *orig_sec_json,
                             const char *patch_sec_json,
                             const char *old_pw_if_changed,
                             int64_t now_ms,
                             bool is_update,
                             char **out_json,
                             char *err_buf,
                             size_t err_cap);

/* Canonical query parsing and case-insensitive matching */
void model_query_parse(const char *raw_query, ModelQuery *out);
bool model_query_matches(const ModelQuery *q,
                         const VaultSummary *summary,
                         const char *ext_meta_json,
                         bool has_totp,
                         bool has_passkey);

/* Shared CSPRNG generator and password strength estimator */
void model_gen_options_default(ModelGenOptions *opts);
bool model_generate_secret(const ModelGenOptions *opts,
                           char *out_buf,
                           size_t out_cap,
                           uint32_t *out_entropy_bits);
void model_eval_password_strength(const char *pw,
                                  uint32_t *out_entropy_bits,
                                  uint32_t *out_score,
                                  const char **out_tier);

#endif /* LOCKFAST_MODEL_H */
