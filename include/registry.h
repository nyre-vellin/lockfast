#ifndef LOCKFAST_REGISTRY_H
#define LOCKFAST_REGISTRY_H

#include "service.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define REGISTRY_VERSION           1
#define REGISTRY_UUID_CAP          37U
#define REGISTRY_NAME_MAX          96U
#define REGISTRY_KIND_MAX          24U
#define REGISTRY_ICON_MAX          32U
#define REGISTRY_SCOPE_TYPE_MAX    16U
#define REGISTRY_PATH_MAX          1024U
#define REGISTRY_MAX_NAMESPACES    32U
#define REGISTRY_MAX_VAULTS        64U
#define REGISTRY_MAX_COLLECTIONS   64U
#define REGISTRY_MAX_COLL_VAULTS   64U
#define REGISTRY_MAX_JOURNAL_OPS   16U
#define REGISTRY_MAX_JOURNAL_ITEMS 256U

typedef enum {
    REGISTRY_STATUS_OK = 0,
    REGISTRY_STATUS_NOT_FOUND = 1,
    REGISTRY_STATUS_CORRUPT = 2,
    REGISTRY_STATUS_UNSAFE = 3,
    REGISTRY_STATUS_IO_ERR = 4
} RegistryStatus;

typedef enum {
    REGISTRY_XFER_STEP_PENDING = 0,
    REGISTRY_XFER_STEP_COPIED = 1,
    REGISTRY_XFER_STEP_VERIFIED = 2,
    REGISTRY_XFER_STEP_COMPLETED = 3
} RegistryXferStep;

typedef struct {
    char    id[REGISTRY_UUID_CAP];
    char    name[REGISTRY_NAME_MAX];
    char    kind[REGISTRY_KIND_MAX]; /* "local" | "work" | "enterprise" */
    int64_t created_at;
} RegistryNamespace;

typedef struct {
    /* Plaintext minimalism: never store displayName, tags, counts, or secrets here. */
    char    uuid[REGISTRY_UUID_CAP];
    char    namespace_id[REGISTRY_UUID_CAP];
    char    path[REGISTRY_PATH_MAX];
    int64_t enrolled_at;
} RegistryVault;

typedef struct {
    char    id[REGISTRY_UUID_CAP];
    char    name[REGISTRY_NAME_MAX];
    char    icon[REGISTRY_ICON_MAX];
    size_t  vault_count;
    char    vault_uuids[REGISTRY_MAX_COLL_VAULTS][REGISTRY_UUID_CAP];
    int64_t created_at;
} RegistryCollection;

typedef struct {
    char type[REGISTRY_SCOPE_TYPE_MAX]; /* "vault" | "collection" | "all" */
    char target_id[REGISTRY_UUID_CAP];
    char active_vault_uuid[REGISTRY_UUID_CAP];
} RegistryScope;

typedef struct {
    int64_t src_entry_id;
    char    src_uuid[REGISTRY_UUID_CAP];
    int64_t dst_entry_id;
    char    dst_uuid[REGISTRY_UUID_CAP];
    int     step; /* RegistryXferStep */
} RegistryJournalItem;

typedef struct {
    char                 op_id[REGISTRY_UUID_CAP];
    char                 kind[16]; /* "copy" | "move" */
    char                 src_vault_uuid[REGISTRY_UUID_CAP];
    char                 dst_vault_uuid[REGISTRY_UUID_CAP];
    int64_t              created_at;
    size_t               item_count;
    RegistryJournalItem *items;
} RegistryJournalOp;

typedef struct {
    bool               has_fingerprint;
    uint8_t            fingerprint[32]; /* Optimistic concurrency token for the persisted JSON. */
    int                version;
    RegistryNamespace  namespaces[REGISTRY_MAX_NAMESPACES];
    size_t             namespace_count;
    RegistryVault      vaults[REGISTRY_MAX_VAULTS];
    size_t             vault_count;
    RegistryCollection collections[REGISTRY_MAX_COLLECTIONS];
    size_t             collection_count;
    RegistryScope      selection;
    RegistryJournalOp  journal[REGISTRY_MAX_JOURNAL_OPS];
    size_t             journal_count;
} RegistryState;

typedef struct {
    size_t total_items;
    size_t completed_items;
    size_t copied_items;
    size_t deleted_source_items;
    bool   interrupted_by_fault;
    char   op_id[REGISTRY_UUID_CAP];
} RegistryTransferResult;

void registry_init_defaults(RegistryState *state);
void registry_free(RegistryState *state);

const char *registry_status_str(RegistryStatus st);

bool registry_default_path(char *out_path, size_t cap);
bool registry_canonical_path(const char *path, char *out_path, size_t cap, char *err_buf, size_t err_cap);

RegistryStatus registry_load(const char *path, RegistryState *out, char *err_buf, size_t err_cap);
RegistryStatus registry_load_or_init(const char *path,
                                     RegistryState *out,
                                     bool *out_created,
                                     char *err_buf,
                                     size_t err_cap);
bool registry_save(const char *path, RegistryState *state, char *err_buf, size_t err_cap);
bool registry_reset_corrupt(const char *path, RegistryState *out, char *err_buf, size_t err_cap);

const RegistryNamespace *registry_find_namespace(const RegistryState *s, const char *id_or_name);
bool registry_create_namespace(RegistryState *s,
                               const char *name,
                               const char *kind,
                               char out_id[REGISTRY_UUID_CAP],
                               char *err_buf,
                               size_t err_cap);
bool registry_rename_namespace(RegistryState *s,
                               const char *id,
                               const char *new_name,
                               const char *new_kind,
                               char *err_buf,
                               size_t err_cap);
bool registry_delete_namespace(RegistryState *s,
                               const char *id,
                               const char *reassign_ns_id,
                               char *err_buf,
                               size_t err_cap);

const RegistryVault *registry_find_vault_by_uuid(const RegistryState *s, const char *uuid);
const RegistryVault *registry_find_vault_by_path(const RegistryState *s, const char *path);
bool registry_enroll_vault(RegistryState *s,
                           const char *path,
                           const char *opt_uuid,
                           const char *opt_namespace_id,
                           char out_uuid[REGISTRY_UUID_CAP],
                           bool *out_added,
                           char *err_buf,
                           size_t err_cap);
bool registry_assign_vault_namespace(RegistryState *s,
                                     const char *vault_uuid,
                                     const char *namespace_id,
                                     char *err_buf,
                                     size_t err_cap);
bool registry_remove_vault(RegistryState *s,
                           const char *uuid,
                           char *err_buf,
                           size_t err_cap);

const RegistryCollection *registry_find_collection(const RegistryState *s, const char *id);
bool registry_collection_contains(const RegistryCollection *c, const char *vault_uuid);
bool registry_upsert_collection(RegistryState *s,
                                const char *opt_id,
                                const char *name,
                                const char *icon,
                                const char *const *vault_uuids,
                                size_t vault_count,
                                char out_id[REGISTRY_UUID_CAP],
                                char *err_buf,
                                size_t err_cap);
bool registry_delete_collection(RegistryState *s,
                                const char *id,
                                char *err_buf,
                                size_t err_cap);

bool registry_set_selection(RegistryState *s,
                            const char *scope_type,
                            const char *target_id,
                            const char *active_vault_uuid,
                            char *err_buf,
                            size_t err_cap);
bool registry_vault_in_scope(const RegistryState *s, const char *vault_uuid);

RegistryJournalOp *registry_journal_find(RegistryState *s, const char *op_id);
bool registry_journal_begin(RegistryState *s,
                            const char *kind,
                            const char *src_vault_uuid,
                            const char *dst_vault_uuid,
                            const int64_t *src_ids,
                            const char *const *src_uuids,
                            size_t count,
                            char out_op_id[REGISTRY_UUID_CAP],
                            char *err_buf,
                            size_t err_cap);
bool registry_journal_remove(RegistryState *s, const char *op_id);

/*
 * Executes or resumes a crash-resumable cross-vault copy or move.
 * If fault_stop_step > 0: simulates crash right after step fault_stop_step on the first unfinished item:
 *   1 = stop immediately after committing destination insert (before setting journal step = COPIED)
 *   2 = stop immediately after marking journal step = COPIED (before verification)
 *   3 = stop immediately after marking journal step = VERIFIED (before deleting source on move)
 */
bool registry_execute_transfer(RegistryState *reg,
                               const char *reg_path,
                               const char *op_id,
                               LockfastSession *src,
                               LockfastSession *dst,
                               int fault_stop_step,
                               RegistryTransferResult *out_res,
                               ServiceStatus *out_status,
                               char *err_buf,
                               size_t err_cap);

#endif /* LOCKFAST_REGISTRY_H */
