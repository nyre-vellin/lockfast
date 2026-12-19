#ifndef LOCKFAST_SERVICE_H
#define LOCKFAST_SERVICE_H

#include "db.h"
#include "model.h"
#include "session.h"
#include "vault.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Documented CLI & IPC service status codes */
typedef enum {
    SVC_OK = 0,
    SVC_ERR = 1,
    SVC_INVALID = 2,
    SVC_LOCKED = 3,
    SVC_NOT_FOUND = 4,
    SVC_CONFLICT = 5
} ServiceStatus;

typedef struct {
    VaultSummary  base;
    char          uuid_hex[37];
    char          created_at[32];
    char          revision[DB_REVISION_CAP];
    ModelItemMeta meta;
    char         *ext_meta_json; /* sodium_malloc; freed by service_list_free */
    bool          has_totp;
    bool          has_passkey;
    char          passkey_summary[256];
} ServiceItemSummary;

typedef struct {
    VaultEntry    entry;
    char          uuid_hex[37];
    char          created_at[32];
    char          revision[DB_REVISION_CAP];
    ModelItemMeta meta;
    char         *ext_meta_json; /* sodium_malloc; freed by service_detail_free */
    char         *ext_sec_json;  /* sodium_malloc; freed by service_detail_free */
} ServiceItemDetail;

typedef enum {
    SVC_PASSKEY_KEEP = 0,
    SVC_PASSKEY_CLEAR = 1,
    SVC_PASSKEY_SET = 2
} ServicePasskeyMode;

typedef struct {
    bool               has_title;
    const char        *title;
    bool               has_username;
    const char        *username;
    bool               has_url;
    const char        *url;
    bool               has_folder;
    const char        *folder;
    bool               has_collection;
    const char        *collection;
    bool               has_password;
    const char        *password;
    bool               has_notes;
    const char        *notes;
    bool               has_totp;
    const char        *totp;
    ServicePasskeyMode passkey_mode;
    VaultPasskey       passkey;
    const char        *ext_meta_patch; /* JSON object or NULL */
    const char        *ext_sec_patch;  /* JSON object or NULL */
} ServiceItemInput;

const char *service_status_code_str(ServiceStatus st);

bool service_resolve_item_id(LockfastSession *s,
                             const char *target,
                             int64_t *out_id,
                             ServiceStatus *out_status,
                             char *err_buf,
                             size_t err_cap);

bool service_list_items(LockfastSession *s,
                        const char *query,
                        ServiceItemSummary **out_items,
                        size_t *out_count,
                        ServiceStatus *out_status,
                        char *err_buf,
                        size_t err_cap);

void service_list_free(ServiceItemSummary *items, size_t count);

bool service_get_item(LockfastSession *s,
                      int64_t id,
                      ServiceItemDetail *out_detail,
                      ServiceStatus *out_status,
                      char *err_buf,
                      size_t err_cap);

void service_detail_free(ServiceItemDetail *detail);

bool service_save_item(LockfastSession *s,
                       int64_t id,
                       const char *expected_rev,
                       const ServiceItemInput *in,
                       int64_t *out_id,
                       char *out_rev,
                       size_t rev_cap,
                       ServiceStatus *out_status,
                       char *err_buf,
                       size_t err_cap);

bool service_set_lifecycle(LockfastSession *s,
                           int64_t id,
                           const char *expected_rev,
                           const char *action,
                           char *out_rev,
                           size_t rev_cap,
                           ServiceStatus *out_status,
                           char *err_buf,
                           size_t err_cap);

bool service_migrate_v4(LockfastSession *s,
                        const char *master_pw,
                        const char *backup_out_path,
                        size_t *out_backfilled,
                        ServiceStatus *out_status,
                        char *err_buf,
                        size_t err_cap);

#endif /* LOCKFAST_SERVICE_H */
