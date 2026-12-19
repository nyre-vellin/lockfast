#define _POSIX_C_SOURCE 200809L

#include "model.h"
#include "json_mini.h"
#include "vault.h"
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Canonical 256 memorable diceware-style words (8 bits of entropy per word) */
static const char *const k_passphrase_words[256] = {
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

_Static_assert(sizeof(k_passphrase_words) / sizeof(k_passphrase_words[0]) == 256U,
               "k_passphrase_words must have 256 entries");

static const char *const k_field_types[] = {
    "text", "concealed", "url", "totp", "email", "date",
    "monthYear", "phone", "address", "sshKey", "reference"
};

/* Default templates for all 23 item categories */
static const ModelDefaultFieldDef k_card_fields[] = {
    {"Cardholder Name", "text", ""},
    {"Type", "text", ""},
    {"Number", "concealed", ""},
    {"Verification Number", "concealed", ""},
    {"Expiry Date", "monthYear", ""},
    {"Valid From", "monthYear", ""},
    {"Issuing Bank", "text", ""}
};
static const ModelDefaultSectionDef k_card_secs[] = {
    {"Card Details", sizeof(k_card_fields) / sizeof(k_card_fields[0]), k_card_fields}
};

static const ModelDefaultFieldDef k_identity_fields[] = {
    {"First Name", "text", ""},
    {"Middle Name", "text", ""},
    {"Last Name", "text", ""},
    {"Birth Date", "date", ""},
    {"Email", "email", ""},
    {"Phone", "phone", ""},
    {"Address", "address", ""}
};
static const ModelDefaultSectionDef k_identity_secs[] = {
    {"Identification", sizeof(k_identity_fields) / sizeof(k_identity_fields[0]), k_identity_fields}
};

static const ModelDefaultFieldDef k_ssh_fields[] = {
    {"Public Key", "text", ""},
    {"Private Key", "sshKey", ""},
    {"Fingerprint", "text", ""},
    {"Key Type", "text", "ed25519"}
};
static const ModelDefaultSectionDef k_ssh_secs[] = {
    {"SSH Key Material", sizeof(k_ssh_fields) / sizeof(k_ssh_fields[0]), k_ssh_fields}
};

static const ModelDefaultFieldDef k_api_fields[] = {
    {"Environment / Type", "text", ""},
    {"Endpoint URL", "url", ""},
    {"Filename / Client Secret", "concealed", ""},
    {"Valid From", "date", ""},
    {"Expires", "date", ""}
};
static const ModelDefaultSectionDef k_api_secs[] = {
    {"API Configuration", sizeof(k_api_fields) / sizeof(k_api_fields[0]), k_api_fields}
};

static const ModelDefaultFieldDef k_license_fields[] = {
    {"Version", "text", ""},
    {"Registered Email", "email", ""},
    {"Company", "text", ""},
    {"Order Number", "text", ""},
    {"Purchase Date", "date", ""}
};
static const ModelDefaultSectionDef k_license_secs[] = {
    {"License Details", sizeof(k_license_fields) / sizeof(k_license_fields[0]), k_license_fields}
};

static const ModelDefaultFieldDef k_wifi_fields[] = {
    {"Base Station Name", "text", ""},
    {"Base Station Password", "concealed", ""},
    {"Security Type", "text", "WPA3-Personal"},
    {"Router IP", "text", "192.168.1.1"},
    {"Attached Storage Password", "concealed", ""}
};
static const ModelDefaultSectionDef k_wifi_secs[] = {
    {"Router Config", sizeof(k_wifi_fields) / sizeof(k_wifi_fields[0]), k_wifi_fields}
};

static const ModelDefaultFieldDef k_bank_fields[] = {
    {"Bank Name", "text", ""},
    {"Account Type", "text", "Checking"},
    {"Routing Number", "text", ""},
    {"Account Number", "concealed", ""},
    {"IBAN", "concealed", ""},
    {"SWIFT Code", "text", ""},
    {"Branch Phone", "phone", ""}
};
static const ModelDefaultSectionDef k_bank_secs[] = {
    {"Account Details", sizeof(k_bank_fields) / sizeof(k_bank_fields[0]), k_bank_fields}
};

static const ModelDefaultFieldDef k_document_fields[] = {
    {"Document Identifier", "text", ""},
    {"Issuing Authority", "text", ""},
    {"File Reference", "reference", ""},
    {"SHA-256 Digest", "text", ""}
};
static const ModelDefaultSectionDef k_document_secs[] = {
    {"Document Metadata", sizeof(k_document_fields) / sizeof(k_document_fields[0]), k_document_fields}
};

static const ModelDefaultFieldDef k_crypto_wallet_fields[] = {
    {"Recovery Phrase", "concealed", ""},
    {"Wallet Password", "concealed", ""},
    {"Wallet Address", "text", ""},
    {"Network / Chain", "text", ""},
    {"Derivation Path", "text", ""}
};
static const ModelDefaultSectionDef k_crypto_wallet_secs[] = {
    {"Wallet Details", sizeof(k_crypto_wallet_fields) / sizeof(k_crypto_wallet_fields[0]), k_crypto_wallet_fields}
};

static const ModelDefaultFieldDef k_database_fields[] = {
    {"Database Type", "text", "PostgreSQL"},
    {"Server", "text", ""},
    {"Port", "text", "5432"},
    {"Database Name", "text", ""},
    {"SID / Schema", "text", ""},
    {"Connection Options", "text", ""}
};
static const ModelDefaultSectionDef k_database_secs[] = {
    {"Database Connection", sizeof(k_database_fields) / sizeof(k_database_fields[0]), k_database_fields}
};

static const ModelDefaultFieldDef k_driver_license_fields[] = {
    {"Full Name", "text", ""},
    {"Address", "address", ""},
    {"Birth Date", "date", ""},
    {"Sex", "text", ""},
    {"Height", "text", ""},
    {"Number", "concealed", ""},
    {"Conditions / Restrictions", "text", ""},
    {"State / Country", "text", ""},
    {"Issued On", "date", ""},
    {"Expires", "monthYear", ""}
};
static const ModelDefaultSectionDef k_driver_license_secs[] = {
    {"License Card", sizeof(k_driver_license_fields) / sizeof(k_driver_license_fields[0]), k_driver_license_fields}
};

static const ModelDefaultFieldDef k_email_acct_fields[] = {
    {"Type", "text", "IMAP"},
    {"IMAP/POP Server", "text", ""},
    {"Port", "text", "993"},
    {"SMTP Server", "text", ""},
    {"SMTP Port", "text", "465"},
    {"SMTP Username", "text", ""},
    {"SMTP Password", "concealed", ""},
    {"Provider Support URL", "url", ""}
};
static const ModelDefaultSectionDef k_email_acct_secs[] = {
    {"Mail Server Configuration", sizeof(k_email_acct_fields) / sizeof(k_email_acct_fields[0]), k_email_acct_fields}
};

static const ModelDefaultFieldDef k_medical_fields[] = {
    {"Date", "date", ""},
    {"Location", "text", ""},
    {"Healthcare Professional", "text", ""},
    {"Patient Identifier", "concealed", ""},
    {"Reason / Condition", "text", ""},
    {"Medication / Dosage", "text", ""}
};
static const ModelDefaultSectionDef k_medical_secs[] = {
    {"Patient & Care Details", sizeof(k_medical_fields) / sizeof(k_medical_fields[0]), k_medical_fields}
};

static const ModelDefaultFieldDef k_membership_fields[] = {
    {"Group / Organization", "text", ""},
    {"Telephone", "phone", ""},
    {"Member Name", "text", ""},
    {"Member Since", "monthYear", ""},
    {"Expires", "monthYear", ""},
    {"Membership ID", "text", ""},
    {"PIN", "concealed", ""}
};
static const ModelDefaultSectionDef k_membership_secs[] = {
    {"Membership Info", sizeof(k_membership_fields) / sizeof(k_membership_fields[0]), k_membership_fields}
};

static const ModelDefaultFieldDef k_outdoor_fields[] = {
    {"Name", "text", ""},
    {"License Number", "text", ""},
    {"Approved Wildlife", "text", ""},
    {"Maximum Quantity", "text", ""},
    {"Valid From", "date", ""},
    {"Expires", "date", ""},
    {"State / Country", "text", ""}
};
static const ModelDefaultSectionDef k_outdoor_secs[] = {
    {"License Details", sizeof(k_outdoor_fields) / sizeof(k_outdoor_fields[0]), k_outdoor_fields}
};

static const ModelDefaultFieldDef k_passport_fields[] = {
    {"Type", "text", "P"},
    {"Issuing Country", "text", ""},
    {"Passport Number", "concealed", ""},
    {"Full Name", "text", ""},
    {"Nationality", "text", ""},
    {"Birth Date", "date", ""},
    {"Birth Place", "text", ""},
    {"Issued On", "date", ""},
    {"Expires On", "date", ""},
    {"Issuing Authority", "text", ""}
};
static const ModelDefaultSectionDef k_passport_secs[] = {
    {"Passport Data", sizeof(k_passport_fields) / sizeof(k_passport_fields[0]), k_passport_fields}
};

static const ModelDefaultFieldDef k_reward_fields[] = {
    {"Company Name", "text", ""},
    {"Member Name", "text", ""},
    {"Membership ID", "text", ""},
    {"PIN", "concealed", ""},
    {"Additional Number", "text", ""},
    {"Customer Service Phone", "phone", ""}
};
static const ModelDefaultSectionDef k_reward_secs[] = {
    {"Program Details", sizeof(k_reward_fields) / sizeof(k_reward_fields[0]), k_reward_fields}
};

static const ModelDefaultFieldDef k_server_fields[] = {
    {"Hostname / IP", "text", ""},
    {"Admin Console URL", "url", ""},
    {"Admin Username", "text", ""},
    {"Admin Console Password", "concealed", ""},
    {"Hosting Provider", "text", ""},
    {"Support URL", "url", ""},
    {"Operating System", "text", ""}
};
static const ModelDefaultSectionDef k_server_secs[] = {
    {"Server Details", sizeof(k_server_fields) / sizeof(k_server_fields[0]), k_server_fields}
};

static const ModelDefaultFieldDef k_ssn_fields[] = {
    {"Full Name", "text", ""},
    {"Number", "concealed", ""}
};
static const ModelDefaultSectionDef k_ssn_secs[] = {
    {"SSN Details", sizeof(k_ssn_fields) / sizeof(k_ssn_fields[0]), k_ssn_fields}
};

static const ModelCategoryDef k_categories[] = {
    {"login", "Login", "Logins", "key", "Username", "alice@example.com", "Password", true, true, 0U, NULL},
    {"note", "Secure Note", "Secure Notes", "note", "Subtitle", "Optional label or owner", "Recovery Secret", false, false, 0U, NULL},
    {"card", "Credit Card", "Credit Cards", "card", "Cardholder Name", "Alice Mercer", "PIN / Card Secret", true, false, 1U, k_card_secs},
    {"identity", "Identity", "Identities", "user", "Full Name / Email", "alice@example.com", "National ID / SSN", true, false, 1U, k_identity_secs},
    {"passkey", "Passkey", "Passkeys", "passkey", "Account / User", "alice@example.com", "Backup Secret", true, true, 0U, NULL},
    {"ssh", "SSH Key", "SSH Keys", "terminal", "Host / Account", "git@github.com", "Key Passphrase", true, false, 1U, k_ssh_secs},
    {"api", "API Credential", "API Credentials", "code", "Key / Client ID", "pk_live_...", "API Token / Secret", true, true, 1U, k_api_secs},
    {"license", "Software License", "Software Licenses", "award", "Licensed To", "alice@example.com", "License Key", true, false, 1U, k_license_secs},
    {"wifi", "Wireless Router", "Wireless Routers", "wifi", "Network Name (SSID)", "Studio-5G", "Wi-Fi Password", true, false, 1U, k_wifi_secs},
    {"bank", "Bank Account", "Bank Accounts", "bank", "Bank / Owner", "Alice Mercer", "Account PIN / Code", true, false, 1U, k_bank_secs},
    {"password", "Password", "Passwords", "key", "Account / Context", "Optional label", "Password", true, true, 0U, NULL},
    {"document", "Document", "Documents", "file", "Owner / Reference", "Document owner", "Access Passcode", true, false, 1U, k_document_secs},
    {"crypto_wallet", "Crypto Wallet", "Crypto Wallets", "vault", "Wallet Name / Address", "0x...", "Wallet PIN", true, false, 1U, k_crypto_wallet_secs},
    {"database", "Database", "Databases", "database", "Username", "db_admin", "Password", true, false, 1U, k_database_secs},
    {"driver_license", "Driver License", "Driver Licenses", "card", "Full Name", "Alice Mercer", "License Number", false, false, 1U, k_driver_license_secs},
    {"email_account", "Email Account", "Email Accounts", "mail", "Email Address", "alice@example.com", "Password", true, true, 1U, k_email_acct_secs},
    {"medical_record", "Medical Record", "Medical Records", "shield", "Patient Name", "Alice Mercer", "Health ID / Secret", true, false, 1U, k_medical_secs},
    {"membership", "Membership", "Memberships", "user", "Member Name", "Alice Mercer", "Member PIN", true, false, 1U, k_membership_secs},
    {"outdoor_license", "Outdoor License", "Outdoor Licenses", "award", "Holder Name", "Alice Mercer", "Permit Secret", false, false, 1U, k_outdoor_secs},
    {"passport", "Passport", "Passports", "globe", "Full Name", "Alice Mercer", "Passport Number", false, false, 1U, k_passport_secs},
    {"reward_program", "Reward Program", "Reward Programs", "star", "Member Name", "Alice Mercer", "PIN / Passcode", true, false, 1U, k_reward_secs},
    {"server", "Server", "Servers", "terminal", "Admin Username", "root", "Admin Password", true, true, 1U, k_server_secs},
    {"ssn", "Social Security Number", "Social Security Numbers", "shield", "Full Name", "Alice Mercer", "SSN", false, false, 1U, k_ssn_secs}
};

static bool eq_ascii_ci(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == *b;
}

static void copy_tok_bounded(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0U) return;
    dst[0] = '\0';
    if (!src) return;
    size_t len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1U;
        while (len > 0U && (((unsigned char)src[len]) & 0xC0U) == 0x80U) {
            len--;
        }
    }
    if (len > 0U) memcpy(dst, src, len);
    dst[len] = '\0';
}

static void set_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf && err_cap > 0U) {
        snprintf(err_buf, err_cap, "%s", msg ? msg : "Error");
    }
}

const ModelCategoryDef *model_categories(size_t *out_count) {
    if (out_count) {
        *out_count = sizeof(k_categories) / sizeof(k_categories[0]);
    }
    return k_categories;
}

const ModelCategoryDef *model_category_find(const char *id) {
    const char *norm = model_category_normalize(id);
    if (!norm) return NULL;
    size_t n = sizeof(k_categories) / sizeof(k_categories[0]);
    for (size_t i = 0U; i < n; i++) {
        if (strcmp(k_categories[i].id, norm) == 0) {
            return &k_categories[i];
        }
    }
    return NULL;
}

const char *model_category_normalize(const char *raw) {
    if (!raw) return NULL;
    while (*raw == ' ' || *raw == '\t') raw++;
    size_t len = strlen(raw);
    while (len > 0U && (raw[len - 1U] == ' ' || raw[len - 1U] == '\t')) len--;
    if (len == 0U || len >= 40U) return NULL;

    char clean[40];
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c == '-' || c == ' ') clean[i] = '_';
        else clean[i] = (char)tolower(c);
    }
    clean[len] = '\0';

    size_t n = sizeof(k_categories) / sizeof(k_categories[0]);
    for (size_t i = 0U; i < n; i++) {
        if (strcmp(clean, k_categories[i].id) == 0) {
            return k_categories[i].id;
        }
    }
    if (strcmp(clean, "ssh_key") == 0 || strcmp(clean, "sshkey") == 0) return "ssh";
    if (strcmp(clean, "secure_note") == 0 || strcmp(clean, "securenote") == 0) return "note";
    if (strcmp(clean, "credit_card") == 0 || strcmp(clean, "creditcard") == 0) return "card";
    if (strcmp(clean, "api_credential") == 0 || strcmp(clean, "apicredential") == 0) return "api";
    if (strcmp(clean, "software_license") == 0 || strcmp(clean, "softwarelicense") == 0) return "license";
    if (strcmp(clean, "wireless_router") == 0 || strcmp(clean, "wirelessrouter") == 0 ||
        strcmp(clean, "router") == 0) return "wifi";
    if (strcmp(clean, "bank_account") == 0 || strcmp(clean, "bankaccount") == 0) return "bank";
    if (strcmp(clean, "crypto") == 0 || strcmp(clean, "wallet") == 0) return "crypto_wallet";
    if (strcmp(clean, "driver") == 0 || strcmp(clean, "drivers_license") == 0) return "driver_license";
    if (strcmp(clean, "email") == 0) return "email_account";
    if (strcmp(clean, "medical") == 0) return "medical_record";
    if (strcmp(clean, "outdoor") == 0) return "outdoor_license";
    if (strcmp(clean, "reward") == 0) return "reward_program";
    if (strcmp(clean, "social_security_number") == 0) return "ssn";
    return NULL;
}

const char *model_field_type_normalize(const char *raw) {
    if (!raw || raw[0] == '\0') return "text";
    for (size_t i = 0U; i < sizeof(k_field_types) / sizeof(k_field_types[0]); i++) {
        if (strcmp(raw, k_field_types[i]) == 0) {
            return k_field_types[i];
        }
    }
    if (eq_ascii_ci(raw, "string") || eq_ascii_ci(raw, "menu")) return "text";
    if (eq_ascii_ci(raw, "password") || eq_ascii_ci(raw, "secret")) return "concealed";
    if (eq_ascii_ci(raw, "otp")) return "totp";
    if (eq_ascii_ci(raw, "month_year") || eq_ascii_ci(raw, "monthyear")) return "monthYear";
    if (eq_ascii_ci(raw, "ssh_key") || eq_ascii_ci(raw, "sshkey")) return "sshKey";
    if (eq_ascii_ci(raw, "url")) return "url";
    if (eq_ascii_ci(raw, "email")) return "email";
    if (eq_ascii_ci(raw, "date")) return "date";
    if (eq_ascii_ci(raw, "phone")) return "phone";
    if (eq_ascii_ci(raw, "address")) return "address";
    if (eq_ascii_ci(raw, "reference")) return "reference";
    return NULL;
}

bool model_field_type_valid(const char *type_id) {
    if (!type_id) return false;
    for (size_t i = 0U; i < sizeof(k_field_types) / sizeof(k_field_types[0]); i++) {
        if (strcmp(type_id, k_field_types[i]) == 0) return true;
    }
    return false;
}

const char *const *model_field_types(size_t *out_count) {
    if (out_count) {
        *out_count = sizeof(k_field_types) / sizeof(k_field_types[0]);
    }
    return k_field_types;
}

const char *model_passphrase_word(size_t index) {
    return k_passphrase_words[index & 0xFFU];
}

void model_uuid_format(const uint8_t raw[16], char out[37]) {
    if (!out) return;
    if (!raw) {
        out[0] = '\0';
        return;
    }
    snprintf(out,
             37U,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
             raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]);
}

bool model_uuid_parse(const char *s, uint8_t out_u[16]) {
    if (!s || !out_u) return false;
    char clean[33];
    size_t w = 0U;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] == '-') continue;
        if (!isxdigit((unsigned char)s[i]) || w >= 32U) return false;
        clean[w++] = (char)tolower((unsigned char)s[i]);
    }
    if (w != 32U) return false;
    clean[32] = '\0';
    size_t bin_len = 0U;
    bool ok = sodium_hex2bin(out_u, 16U, clean, 32U, NULL, &bin_len, NULL) == 0 && bin_len == 16U;
    crypto_wipe(clean, sizeof(clean));
    return ok;
}

void model_uuid_v4_str(char out[37]) {
    uint8_t u[16];
    randombytes_buf(u, sizeof(u));
    u[6] = (uint8_t)((u[6] & 0x0FU) | 0x40U);
    u[8] = (uint8_t)((u[8] & 0x3FU) | 0x80U);
    model_uuid_format(u, out);
    crypto_wipe(u, sizeof(u));
}

bool model_validate_single_line(const char *raw,
                                const char *label,
                                size_t max_bytes,
                                bool required,
                                char *err_buf,
                                size_t err_cap) {
    const char *lbl = (label && label[0] != '\0') ? label : "Field";
    const char *s = raw ? raw : "";

    if (required) {
        bool has_non_ws = false;
        for (size_t i = 0U; s[i] != '\0'; i++) {
            if (s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r') {
                has_non_ws = true;
                break;
            }
        }
        if (!has_non_ws) {
            if (err_buf && err_cap > 0U) {
                snprintf(err_buf, err_cap, "%s is required", lbl);
            }
            return false;
        }
    }

    size_t len = strlen(s);
    if (len > max_bytes) {
        if (err_buf && err_cap > 0U) {
            snprintf(err_buf, err_cap, "%s exceeds %zu bytes", lbl, max_bytes);
        }
        return false;
    }

    size_t off = 0U;
    uint32_t cp = 0U;
    bool valid = false;
    while (vault_utf8_next_cp(s, &off, &cp, &valid)) {
        if (!valid) {
            if (err_buf && err_cap > 0U) {
                snprintf(err_buf, err_cap, "%s contains invalid UTF-8 bytes", lbl);
            }
            return false;
        }
        if (vault_is_disallowed_cp(cp)) {
            if (err_buf && err_cap > 0U) {
                snprintf(err_buf, err_cap, "%s cannot contain newlines, tabs, or control characters", lbl);
            }
            return false;
        }
    }
    return true;
}

bool model_validate_multiline(const char *raw,
                              const char *label,
                              size_t max_bytes,
                              char **out_normalized_alloc,
                              char *out_summary,
                              size_t summary_cap,
                              char *err_buf,
                              size_t err_cap) {
    if (out_normalized_alloc) *out_normalized_alloc = NULL;
    if (out_summary && summary_cap > 0U) out_summary[0] = '\0';

    const char *lbl = (label && label[0] != '\0') ? label : "Notes";
    const char *s = raw ? raw : "";
    size_t raw_len = strlen(s);

    char *norm = calloc(raw_len + 1U, 1U);
    if (!norm) {
        set_err(err_buf, err_cap, "Out of memory normalizing multiline text");
        return false;
    }

    size_t w = 0U;
    for (size_t i = 0U; i < raw_len; i++) {
        if (s[i] == '\r') {
            if (i + 1U < raw_len && s[i + 1U] == '\n') i++;
            norm[w++] = '\n';
        } else {
            norm[w++] = s[i];
        }
    }
    norm[w] = '\0';

    if (w > max_bytes) {
        crypto_wipe(norm, raw_len + 1U);
        free(norm);
        if (err_buf && err_cap > 0U) {
            snprintf(err_buf, err_cap, "%s exceeds %zu bytes", lbl, max_bytes);
        }
        return false;
    }

    size_t off = 0U;
    uint32_t cp = 0U;
    bool valid = false;
    while (vault_utf8_next_cp(norm, &off, &cp, &valid)) {
        if (!valid) {
            crypto_wipe(norm, raw_len + 1U);
            free(norm);
            if (err_buf && err_cap > 0U) {
                snprintf(err_buf, err_cap, "%s contains invalid UTF-8 bytes", lbl);
            }
            return false;
        }
        if (cp != (uint32_t)'\n' && cp != (uint32_t)'\t' && vault_is_disallowed_cp(cp)) {
            crypto_wipe(norm, raw_len + 1U);
            free(norm);
            if (err_buf && err_cap > 0U) {
                snprintf(err_buf, err_cap, "%s contains invalid control characters", lbl);
            }
            return false;
        }
    }

    if (out_summary && summary_cap > 1U) {
        /* Build UTF-8 boundary-safe single-line preview up to summary_cap - 1 */
        size_t max_sum = summary_cap - 1U;
        size_t sum_w = 0U;
        bool in_ws = true;
        size_t cur = 0U;
        while (cur < w) {
            size_t next = cur;
            uint32_t ccp = 0U;
            bool cvalid = false;
            if (!vault_utf8_next_cp(norm, &next, &ccp, &cvalid) || !cvalid) break;
            if (ccp == (uint32_t)'\n' || ccp == (uint32_t)'\t' || ccp == (uint32_t)' ') {
                if (!in_ws && sum_w + 1U <= max_sum) {
                    out_summary[sum_w++] = ' ';
                    in_ws = true;
                }
            } else {
                size_t clen = next - cur;
                if (sum_w + clen > max_sum) break;
                memcpy(out_summary + sum_w, norm + cur, clen);
                sum_w += clen;
                in_ws = false;
            }
            cur = next;
        }
        while (sum_w > 0U && out_summary[sum_w - 1U] == ' ') sum_w--;
        out_summary[sum_w] = '\0';
    }

    if (out_normalized_alloc) {
        *out_normalized_alloc = norm;
    } else {
        crypto_wipe(norm, raw_len + 1U);
        free(norm);
    }
    return true;
}

static bool key_in_list(const char *k, const char *const *known, size_t n) {
    for (size_t i = 0U; i < n; i++) {
        if (strcmp(k, known[i]) == 0) return true;
    }
    return false;
}

static bool copy_unknown_object_members(BjBuf *b,
                                        const char *obj,
                                        const char *const *known,
                                        size_t known_count,
                                        bool *need_comma) {
    if (!obj || obj[0] != '{' || !bjson_is_valid(obj)) return false;
    size_t len = strlen(obj);
    size_t pos = bjson_ws(obj, len, 1U);
    while (pos < len && obj[pos] != '}') {
        size_t start = pos;
        size_t end_k = bjson_skip_str(obj, len, pos);
        if (end_k == SIZE_MAX) return false;
        pos = bjson_ws(obj, len, end_k);
        if (pos >= len || obj[pos] != ':') return false;
        size_t vend = bjson_skip_val(obj, len, bjson_ws(obj, len, pos + 1U), 1U);
        if (vend == SIZE_MAX) return false;

        char *kstr = bjson_unquote_alloc(obj + start, end_k - start);
        if (!kstr) return false;
        bool is_known = key_in_list(kstr, known, known_count);
        crypto_wipe(kstr, strlen(kstr));
        free(kstr);

        if (!is_known) {
            if (*need_comma && !bj_buf_ch(b, ',')) return false;
            if (!bj_buf_mem(b, obj + start, vend - start)) return false;
            *need_comma = true;
        }
        pos = bjson_ws(obj, len, vend);
        if (pos < len && obj[pos] == ',') pos = bjson_ws(obj, len, pos + 1U);
    }
    return true;
}

void model_parse_item_meta(const char *ext_meta_json,
                           const VaultSummary *fallback_summary,
                           const VaultEntry *fallback_entry,
                           ModelItemMeta *out) {
    memset(out, 0, sizeof(*out));
    snprintf(out->id, sizeof(out->id), "login");
    if (ext_meta_json && ext_meta_json[0] == '{') {
        char tbuf[32] = {0};
        if (bjson_get_str_buf(ext_meta_json, "itemType", tbuf, sizeof(tbuf)) && tbuf[0] != '\0') {
            const char *norm = model_category_normalize(tbuf);
            snprintf(out->id, sizeof(out->id), "%s", norm ? norm : "login");
        }
        out->favorite = bjson_get_bool(ext_meta_json, "favorite", false);
        out->archived = bjson_get_bool(ext_meta_json, "archived", false);
        out->trashed_at = bjson_get_i64(ext_meta_json, "trashedAt", 0);
        out->updated_at = bjson_get_i64(ext_meta_json, "updatedAt", 0);
        return;
    }
    if (fallback_entry) {
        if (fallback_entry->passkey.present) {
            snprintf(out->id, sizeof(out->id), "passkey");
        } else if (fallback_entry->url[0] == '\0' &&
                   fallback_entry->username[0] == '\0' &&
                   fallback_entry->password[0] == '\0' &&
                   fallback_entry->notes[0] != '\0') {
            snprintf(out->id, sizeof(out->id), "note");
        }
        return;
    }
    if (fallback_summary &&
        fallback_summary->url[0] == '\0' &&
        fallback_summary->username[0] == '\0') {
        snprintf(out->id, sizeof(out->id), "note");
    }
}

ModelLifecycle model_meta_lifecycle(const ModelItemMeta *m) {
    if (!m) return MODEL_LIFE_ACTIVE;
    if (m->trashed_at > 0) return MODEL_LIFE_TRASHED;
    if (m->archived) return MODEL_LIFE_ARCHIVED;
    return MODEL_LIFE_ACTIVE;
}

static bool append_normalized_str_array(BjBuf *b,
                                        const char *arr_slice,
                                        size_t arr_len,
                                        const char *key,
                                        size_t max_count,
                                        size_t max_item_bytes,
                                        bool *need_comma,
                                        char *err_buf,
                                        size_t err_cap) {
    if (!bj_buf_cstr(b, *need_comma ? "," : "") ||
        !bj_buf_json_str(b, key) ||
        !bj_buf_cstr(b, ":[")) {
        return false;
    }
    *need_comma = true;

    size_t pos = bjson_ws(arr_slice, arr_len, 0U);
    if (pos >= arr_len || arr_slice[pos] != '[') {
        if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "%s must be an array", key);
        return false;
    }

    char seen[MODEL_TAGS_MAX][256];
    size_t seen_n = 0U;
    bool first_out = true;

    const char *el = NULL;
    size_t el_len = 0U;
    for (size_t idx = 0U; bjson_arr_get(arr_slice, arr_len, idx, &el, &el_len); idx++) {
        if (idx >= max_count) {
            if (err_buf && err_cap > 0U) {
                snprintf(err_buf, err_cap, "%s exceeds max count of %zu", key, max_count);
            }
            return false;
        }
        if (el_len < 2U || el[0] != '"') {
            if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "%s values must be text", key);
            return false;
        }
        char *val = bjson_unquote_alloc(el, el_len);
        if (!val) {
            set_err(err_buf, err_cap, "Out of memory decoding array element");
            return false;
        }
        /* Trim outer ASCII whitespace */
        char *p = val;
        while (*p == ' ' || *p == '\t') p++;
        size_t plen = strlen(p);
        while (plen > 0U && (p[plen - 1U] == ' ' || p[plen - 1U] == '\t')) p[--plen] = '\0';

        if (!model_validate_single_line(p, key, max_item_bytes, false, err_buf, err_cap)) {
            crypto_wipe(val, strlen(val));
            free(val);
            return false;
        }
        if (plen > 0U) {
            bool dup = false;
            for (size_t s = 0U; s < seen_n; s++) {
                if (strcmp(seen[s], p) == 0) { dup = true; break; }
            }
            if (!dup) {
                if (seen_n < MODEL_TAGS_MAX && plen < sizeof(seen[0])) {
                    memcpy(seen[seen_n], p, plen + 1U);
                    seen_n++;
                }
                if (!first_out && !bj_buf_ch(b, ',')) {
                    crypto_wipe(val, strlen(val));
                    free(val);
                    return false;
                }
                first_out = false;
                if (!bj_buf_json_str(b, p)) {
                    crypto_wipe(val, strlen(val));
                    free(val);
                    return false;
                }
            }
        }
        crypto_wipe(val, strlen(val));
        free(val);
    }

    crypto_wipe(seen, sizeof(seen));
    return bj_buf_ch(b, ']');
}

bool model_normalize_ext_meta(const char *orig_meta_json,
                              const char *patch_meta_json,
                              int64_t now_ms,
                              bool is_update,
                              char **out_json,
                              char *err_buf,
                              size_t err_cap) {
    if (out_json) *out_json = NULL;
    if (!out_json) return false;

    const char *orig = (orig_meta_json && orig_meta_json[0] != '\0') ? orig_meta_json : "{}";
    const char *patch = (patch_meta_json && patch_meta_json[0] != '\0') ? patch_meta_json : "{}";
    if (!bjson_is_valid(orig) || orig[0] != '{' || !bjson_is_valid(patch) || patch[0] != '{') {
        set_err(err_buf, err_cap, "Metadata payload must be a JSON object");
        return false;
    }

    char *merged = bjson_merge_objects(orig, patch);
    if (!merged) {
        set_err(err_buf, err_cap, "Out of memory merging metadata object");
        return false;
    }
    size_t mlen = strlen(merged);

    /* Validate itemType */
    char raw_type[64] = {0};
    const char *canonical_type = "login";
    const char *tv = NULL;
    size_t tv_l = 0U;
    int t_st = bjson_member_ex(merged, mlen, "itemType", &tv, &tv_l);
    if (t_st < 0) {
        crypto_wipe(merged, mlen); free(merged);
        set_err(err_buf, err_cap, "Malformed itemType in metadata");
        return false;
    }
    if (t_st > 0) {
        if (tv_l < 2U || tv[0] != '"') {
            crypto_wipe(merged, mlen); free(merged);
            set_err(err_buf, err_cap, "Unsupported item category");
            return false;
        }
        char *tstr = bjson_unquote_alloc(tv, tv_l);
        if (!tstr) {
            crypto_wipe(merged, mlen); free(merged);
            set_err(err_buf, err_cap, "Out of memory reading itemType");
            return false;
        }
        snprintf(raw_type, sizeof(raw_type), "%s", tstr);
        crypto_wipe(tstr, strlen(tstr));
        free(tstr);
        canonical_type = model_category_normalize(raw_type);
        if (!canonical_type) {
            crypto_wipe(merged, mlen); free(merged);
            set_err(err_buf, err_cap, "Unsupported item category");
            return false;
        }
    }

    bool fav = false;
    const char *fv = NULL;
    size_t fv_l = 0U;
    int f_st = bjson_member_ex(merged, mlen, "favorite", &fv, &fv_l);
    if (f_st < 0 || (f_st > 0 && !(fv_l == 4U && memcmp(fv, "true", 4U) == 0) &&
                     !(fv_l == 5U && memcmp(fv, "false", 5U) == 0))) {
        crypto_wipe(merged, mlen); free(merged);
        set_err(err_buf, err_cap, "favorite must be a boolean");
        return false;
    }
    if (f_st > 0) fav = (fv_l == 4U);

    bool arch = false;
    const char *av = NULL;
    size_t av_l = 0U;
    int a_st = bjson_member_ex(merged, mlen, "archived", &av, &av_l);
    if (a_st < 0 || (a_st > 0 && !(av_l == 4U && memcmp(av, "true", 4U) == 0) &&
                     !(av_l == 5U && memcmp(av, "false", 5U) == 0))) {
        crypto_wipe(merged, mlen); free(merged);
        set_err(err_buf, err_cap, "archived must be a boolean");
        return false;
    }
    if (a_st > 0) arch = (av_l == 4U);

    int64_t trashed_at = bjson_get_i64(merged, "trashedAt", 0);
    if (trashed_at < 0) trashed_at = 0;
    int64_t updated_at = bjson_get_i64(merged, "updatedAt", 0);
    if (is_update || updated_at <= 0) {
        updated_at = (now_ms > 0) ? now_ms : 0;
    }

    BjBuf out = {0};
    bool ok = bj_buf_cstr(&out, "{\"itemType\":") &&
              bj_buf_json_str(&out, canonical_type) &&
              bj_buf_fmt(&out,
                         ",\"favorite\":%s,\"archived\":%s,\"trashedAt\":%" PRId64 ",\"updatedAt\":%" PRId64,
                         fav ? "true" : "false",
                         arch ? "true" : "false",
                         trashed_at,
                         updated_at);
    bool need_comma = true;

    const char *tags_v = NULL;
    size_t tags_l = 0U;
    int tags_st = bjson_member_ex(merged, mlen, "tags", &tags_v, &tags_l);
    if (ok && tags_st < 0) ok = false;
    else if (ok && tags_st > 0) {
        ok = append_normalized_str_array(&out, tags_v, tags_l, "tags",
                                         MODEL_TAGS_MAX, MODEL_TAG_MAX,
                                         &need_comma, err_buf, err_cap);
    } else if (ok) {
        ok = bj_buf_cstr(&out, ",\"tags\":[]");
    }

    const char *urls_v = NULL;
    size_t urls_l = 0U;
    int urls_st = bjson_member_ex(merged, mlen, "extraUrls", &urls_v, &urls_l);
    if (ok && urls_st < 0) ok = false;
    else if (ok && urls_st > 0) {
        ok = append_normalized_str_array(&out, urls_v, urls_l, "extraUrls",
                                         MODEL_EXTRA_URLS_MAX, MODEL_URL_MAX,
                                         &need_comma, err_buf, err_cap);
    } else if (ok) {
        ok = bj_buf_cstr(&out, ",\"extraUrls\":[]");
    }

    static const char *const k_known_meta[] = {
        "itemType", "favorite", "archived", "trashedAt", "updatedAt", "tags", "extraUrls"
    };
    if (ok) {
        ok = copy_unknown_object_members(&out, merged, k_known_meta,
                                         sizeof(k_known_meta) / sizeof(k_known_meta[0]),
                                         &need_comma);
    }
    ok = ok && bj_buf_ch(&out, '}');

    crypto_wipe(merged, mlen);
    free(merged);

    if (!ok) {
        if (err_buf && err_cap > 0U && err_buf[0] == '\0') {
            set_err(err_buf, err_cap, "Failed normalizing metadata payload");
        }
        bj_buf_free(&out);
        return false;
    }
    if (out.len > MODEL_EXT_META_MAX) {
        bj_buf_free(&out);
        set_err(err_buf, err_cap, "Metadata payload exceeds maximum size");
        return false;
    }

    *out_json = out.data;
    return true;
}

static bool normalize_sections_array(BjBuf *out,
                                     const char *secs_slice,
                                     size_t secs_len,
                                     char *err_buf,
                                     size_t err_cap) {
    size_t pos = bjson_ws(secs_slice, secs_len, 0U);
    if (pos >= secs_len || secs_slice[pos] != '[') {
        set_err(err_buf, err_cap, "sections must be an array");
        return false;
    }
    if (!bj_buf_ch(out, '[')) return false;

    static const char *const k_sec_keys[] = {"id", "title", "fields"};
    static const char *const k_fld_keys[] = {"id", "label", "type", "value"};

    const char *sec_el = NULL;
    size_t sec_l = 0U;
    for (size_t si = 0U; bjson_arr_get(secs_slice, secs_len, si, &sec_el, &sec_l); si++) {
        if (si >= MODEL_SECTIONS_MAX) {
            set_err(err_buf, err_cap, "Sections exceed limit of 24 entries");
            return false;
        }
        if (sec_l < 2U || sec_el[0] != '{') {
            set_err(err_buf, err_cap, "Each section must be an object");
            return false;
        }
        char *sec_copy = calloc(sec_l + 1U, 1U);
        if (!sec_copy) return false;
        memcpy(sec_copy, sec_el, sec_l);
        if (!bjson_is_valid(sec_copy)) {
            crypto_wipe(sec_copy, sec_l); free(sec_copy);
            set_err(err_buf, err_cap, "Malformed section JSON");
            return false;
        }

        char sec_id[MODEL_FIELD_ID_MAX] = {0};
        if (!bjson_get_str_buf(sec_copy, "id", sec_id, sizeof(sec_id)) ||
            sec_id[0] == '\0' ||
            !model_validate_single_line(sec_id, "Section id", MODEL_FIELD_ID_MAX - 1U, false, NULL, 0U)) {
            model_uuid_v4_str(sec_id);
        }

        char *sec_title = bjson_get_str_alloc(sec_copy, "title");
        const char *title_src = (sec_title && sec_title[0] != '\0') ? sec_title : "Details";
        if (!model_validate_single_line(title_src, "Section title", MODEL_SEC_TITLE_MAX, false, err_buf, err_cap)) {
            if (sec_title) { crypto_wipe(sec_title, strlen(sec_title)); free(sec_title); }
            crypto_wipe(sec_copy, sec_l); free(sec_copy);
            return false;
        }

        if (si > 0U && !bj_buf_ch(out, ',')) {
            if (sec_title) { crypto_wipe(sec_title, strlen(sec_title)); free(sec_title); }
            crypto_wipe(sec_copy, sec_l); free(sec_copy);
            return false;
        }
        bool sec_ok = bj_buf_cstr(out, "{\"id\":") &&
                      bj_buf_json_str(out, sec_id) &&
                      bj_buf_cstr(out, ",\"title\":") &&
                      bj_buf_json_str(out, title_src) &&
                      bj_buf_cstr(out, ",\"fields\":[");
        if (sec_title) {
            crypto_wipe(sec_title, strlen(sec_title));
            free(sec_title);
        }

        const char *flds_v = NULL;
        size_t flds_l = 0U;
        int f_st = bjson_member_ex(sec_copy, sec_l, "fields", &flds_v, &flds_l);
        if (!sec_ok || f_st <= 0 || flds_l < 2U || flds_v[0] != '[') {
            crypto_wipe(sec_copy, sec_l); free(sec_copy);
            set_err(err_buf, err_cap, "Each section requires a fields array");
            return false;
        }

        const char *fld_el = NULL;
        size_t fld_l = 0U;
        for (size_t fi = 0U; bjson_arr_get(flds_v, flds_l, fi, &fld_el, &fld_l); fi++) {
            if (fi >= MODEL_FIELDS_PER_SEC_MAX) {
                crypto_wipe(sec_copy, sec_l); free(sec_copy);
                set_err(err_buf, err_cap, "Section exceeds 32 fields limit");
                return false;
            }
            if (fld_l < 2U || fld_el[0] != '{') {
                crypto_wipe(sec_copy, sec_l); free(sec_copy);
                set_err(err_buf, err_cap, "Each custom field must be an object");
                return false;
            }
            char *fld_copy = calloc(fld_l + 1U, 1U);
            if (!fld_copy) {
                crypto_wipe(sec_copy, sec_l); free(sec_copy);
                return false;
            }
            memcpy(fld_copy, fld_el, fld_l);
            if (!bjson_is_valid(fld_copy)) {
                crypto_wipe(fld_copy, fld_l); free(fld_copy);
                crypto_wipe(sec_copy, sec_l); free(sec_copy);
                set_err(err_buf, err_cap, "Malformed custom field JSON");
                return false;
            }

            char fld_id[MODEL_FIELD_ID_MAX] = {0};
            if (!bjson_get_str_buf(fld_copy, "id", fld_id, sizeof(fld_id)) ||
                fld_id[0] == '\0' ||
                !model_validate_single_line(fld_id, "Field id", MODEL_FIELD_ID_MAX - 1U, false, NULL, 0U)) {
                model_uuid_v4_str(fld_id);
            }

            char *lbl = bjson_get_str_alloc(fld_copy, "label");
            const char *lbl_src = (lbl && lbl[0] != '\0') ? lbl : "Field";
            if (!model_validate_single_line(lbl_src, "Field label", MODEL_FIELD_LABEL_MAX, false, err_buf, err_cap)) {
                if (lbl) { crypto_wipe(lbl, strlen(lbl)); free(lbl); }
                crypto_wipe(fld_copy, fld_l); free(fld_copy);
                crypto_wipe(sec_copy, sec_l); free(sec_copy);
                return false;
            }

            char *raw_ftype = bjson_get_str_alloc(fld_copy, "type");
            const char *norm_ftype = model_field_type_normalize(raw_ftype ? raw_ftype : "text");
            if (raw_ftype) { crypto_wipe(raw_ftype, strlen(raw_ftype)); free(raw_ftype); }
            if (!norm_ftype) {
                if (lbl) { crypto_wipe(lbl, strlen(lbl)); free(lbl); }
                crypto_wipe(fld_copy, fld_l); free(fld_copy);
                crypto_wipe(sec_copy, sec_l); free(sec_copy);
                set_err(err_buf, err_cap, "Unsupported custom field type");
                return false;
            }

            const char *fv_slice = NULL;
            size_t fv_len = 0U;
            int fv_st = bjson_member_ex(fld_copy, fld_l, "value", &fv_slice, &fv_len);
            if (fv_st <= 0 || fv_len < 2U || fv_slice[0] != '"') {
                if (lbl) { crypto_wipe(lbl, strlen(lbl)); free(lbl); }
                crypto_wipe(fld_copy, fld_l); free(fld_copy);
                crypto_wipe(sec_copy, sec_l); free(sec_copy);
                set_err(err_buf, err_cap, "Each field requires a text value");
                return false;
            }
            char *raw_val = bjson_unquote_alloc(fv_slice, fv_len);
            char *norm_val = NULL;
            if (!raw_val ||
                !model_validate_multiline(raw_val, "Field value", MODEL_FIELD_VALUE_MAX,
                                          &norm_val, NULL, 0U, err_buf, err_cap)) {
                if (raw_val) { crypto_wipe(raw_val, strlen(raw_val)); free(raw_val); }
                if (norm_val) { crypto_wipe(norm_val, strlen(norm_val)); free(norm_val); }
                if (lbl) { crypto_wipe(lbl, strlen(lbl)); free(lbl); }
                crypto_wipe(fld_copy, fld_l); free(fld_copy);
                crypto_wipe(sec_copy, sec_l); free(sec_copy);
                return false;
            }
            crypto_wipe(raw_val, strlen(raw_val));
            free(raw_val);

            bool fok = true;
            if (fi > 0U) fok = bj_buf_ch(out, ',');
            fok = fok && bj_buf_cstr(out, "{\"id\":") &&
                  bj_buf_json_str(out, fld_id) &&
                  bj_buf_cstr(out, ",\"label\":") &&
                  bj_buf_json_str(out, lbl_src) &&
                  bj_buf_cstr(out, ",\"type\":") &&
                  bj_buf_json_str(out, norm_ftype) &&
                  bj_buf_cstr(out, ",\"value\":") &&
                  bj_buf_json_str(out, norm_val);
            bool fld_comma = true;
            fok = fok && copy_unknown_object_members(out, fld_copy, k_fld_keys,
                                                     sizeof(k_fld_keys) / sizeof(k_fld_keys[0]),
                                                     &fld_comma) &&
                  bj_buf_ch(out, '}');

            crypto_wipe(norm_val, strlen(norm_val));
            free(norm_val);
            if (lbl) { crypto_wipe(lbl, strlen(lbl)); free(lbl); }
            crypto_wipe(fld_copy, fld_l);
            free(fld_copy);
            if (!fok) {
                crypto_wipe(sec_copy, sec_l);
                free(sec_copy);
                return false;
            }
        }

        bool sec_comma = true;
        bool end_sec = bj_buf_ch(out, ']') &&
                       copy_unknown_object_members(out, sec_copy, k_sec_keys,
                                                   sizeof(k_sec_keys) / sizeof(k_sec_keys[0]),
                                                   &sec_comma) &&
                       bj_buf_ch(out, '}');
        crypto_wipe(sec_copy, sec_l);
        free(sec_copy);
        if (!end_sec) return false;
    }

    return bj_buf_ch(out, ']');
}

bool model_normalize_ext_sec(const char *orig_sec_json,
                             const char *patch_sec_json,
                             const char *old_pw_if_changed,
                             int64_t now_ms,
                             bool is_update,
                             char **out_json,
                             char *err_buf,
                             size_t err_cap) {
    (void)is_update;
    if (out_json) *out_json = NULL;
    if (!out_json) return false;

    const char *orig = (orig_sec_json && orig_sec_json[0] != '\0') ? orig_sec_json : "{}";
    const char *patch = (patch_sec_json && patch_sec_json[0] != '\0') ? patch_sec_json : "{}";
    if (!bjson_is_valid(orig) || orig[0] != '{' || !bjson_is_valid(patch) || patch[0] != '{') {
        set_err(err_buf, err_cap, "Secret extension payload must be a JSON object");
        return false;
    }

    char *merged = bjson_merge_objects(orig, patch);
    if (!merged) {
        set_err(err_buf, err_cap, "Out of memory merging secret extensions");
        return false;
    }
    size_t mlen = strlen(merged);

    const char *orig_hist = NULL;
    size_t orig_hist_l = 0U;
    int hist_st = bjson_member_ex(orig, strlen(orig), "pwHistory", &orig_hist, &orig_hist_l);
    if (hist_st < 0) {
        crypto_wipe(merged, mlen); free(merged);
        set_err(err_buf, err_cap, "Malformed password history in stored entry");
        return false;
    }

    BjBuf out = {0};
    bool ok = bj_buf_ch(&out, '{');
    bool comma = false;

    const char *ln_slice = NULL;
    size_t ln_len = 0U;
    int ln_st = bjson_member_ex(merged, mlen, "longNotes", &ln_slice, &ln_len);
    if (ln_st < 0) {
        ok = false;
    } else if (ln_st > 0) {
        if (ln_len < 2U || ln_slice[0] != '"') {
            set_err(err_buf, err_cap, "longNotes must be a string");
            ok = false;
        } else {
            char *raw_ln = bjson_unquote_alloc(ln_slice, ln_len);
            char *norm_ln = NULL;
            if (!raw_ln ||
                !model_validate_multiline(raw_ln, "Notes", MODEL_LONG_NOTES_MAX,
                                          &norm_ln, NULL, 0U, err_buf, err_cap)) {
                ok = false;
            } else if (norm_ln[0] != '\0') {
                ok = bj_buf_cstr(&out, "\"longNotes\":") && bj_buf_json_str(&out, norm_ln);
                comma = true;
            }
            if (raw_ln) { crypto_wipe(raw_ln, strlen(raw_ln)); free(raw_ln); }
            if (norm_ln) { crypto_wipe(norm_ln, strlen(norm_ln)); free(norm_ln); }
        }
    }

    const char *secs_slice = NULL;
    size_t secs_len = 0U;
    int secs_st = bjson_member_ex(merged, mlen, "sections", &secs_slice, &secs_len);
    if (ok && secs_st < 0) {
        ok = false;
    } else if (ok && secs_st > 0) {
        if (comma) ok = bj_buf_ch(&out, ',');
        ok = ok && bj_buf_cstr(&out, "\"sections\":") &&
             normalize_sections_array(&out, secs_slice, secs_len, err_buf, err_cap);
        comma = true;
    }

    bool has_orig_hist = (hist_st > 0 && orig_hist_l >= 2U && orig_hist[0] == '[');
    if (ok && ((old_pw_if_changed && old_pw_if_changed[0] != '\0') || has_orig_hist)) {
        if (comma) ok = bj_buf_ch(&out, ',');
        ok = ok && bj_buf_cstr(&out, "\"pwHistory\":[");
        comma = true;
        size_t emitted = 0U;
        if (old_pw_if_changed && old_pw_if_changed[0] != '\0') {
            ok = ok && bj_buf_cstr(&out, "{\"value\":") &&
                 bj_buf_json_str(&out, old_pw_if_changed) &&
                 bj_buf_fmt(&out, ",\"changedAt\":%" PRId64 "}", now_ms);
            emitted++;
        }
        if (has_orig_hist) {
            const char *hel = NULL;
            size_t hel_l = 0U;
            for (size_t hi = 0U;
                 ok && emitted < MODEL_PW_HISTORY_MAX && bjson_arr_get(orig_hist, orig_hist_l, hi, &hel, &hel_l);
                 hi++) {
                if (emitted > 0U) ok = ok && bj_buf_ch(&out, ',');
                ok = ok && bj_buf_mem(&out, hel, hel_l);
                emitted++;
            }
        }
        ok = ok && bj_buf_ch(&out, ']');
    }

    static const char *const k_known_sec[] = {"longNotes", "sections", "pwHistory"};
    if (ok) {
        ok = copy_unknown_object_members(&out, merged, k_known_sec,
                                         sizeof(k_known_sec) / sizeof(k_known_sec[0]),
                                         &comma);
    }
    ok = ok && bj_buf_ch(&out, '}');

    crypto_wipe(merged, mlen);
    free(merged);

    if (!ok) {
        if (err_buf && err_cap > 0U && err_buf[0] == '\0') {
            set_err(err_buf, err_cap, "Failed normalizing secret extensions");
        }
        bj_buf_free(&out);
        return false;
    }
    if (out.len > MODEL_EXT_SEC_MAX) {
        bj_buf_free(&out);
        set_err(err_buf, err_cap, "Custom fields exceed maximum size limit");
        return false;
    }

    *out_json = out.data;
    return true;
}

static bool contains_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') return true;
    if (!haystack || haystack[0] == '\0') return false;
    size_t nlen = strlen(needle);
    for (const char *h = haystack; *h != '\0'; h++) {
        size_t i = 0U;
        while (i < nlen && h[i] != '\0' &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

void model_query_parse(const char *raw_query, ModelQuery *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->status_filter = MODEL_FILTER_ACTIVE;
    if (!raw_query || raw_query[0] == '\0') return;

    const char *p = raw_query;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == '\0') break;

        char tok[128];
        size_t tl = 0U;
        if (*p == '"') {
            p++;
            while (*p != '\0' && *p != '"') {
                if (tl + 1U < sizeof(tok)) tok[tl++] = *p;
                p++;
            }
            if (*p == '"') p++;
        } else {
            bool in_q = false;
            while (*p != '\0') {
                if (*p == '"') {
                    in_q = !in_q;
                    p++;
                    continue;
                }
                if (!in_q && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) break;
                if (tl + 1U < sizeof(tok)) tok[tl++] = *p;
                p++;
            }
        }
        tok[tl] = '\0';
        if (tl == 0U) continue;

        if (strncmp(tok, "status:", 7) == 0) {
            const char *v = tok + 7;
            out->has_status_filter = true;
            if (eq_ascii_ci(v, "archived")) out->status_filter = MODEL_FILTER_ARCHIVED;
            else if (eq_ascii_ci(v, "trashed") || eq_ascii_ci(v, "trash")) out->status_filter = MODEL_FILTER_TRASHED;
            else if (eq_ascii_ci(v, "all")) out->status_filter = MODEL_FILTER_ALL;
            else out->status_filter = MODEL_FILTER_ACTIVE;
        } else if (strncmp(tok, "type:", 5) == 0) {
            const char *cat = model_category_normalize(tok + 5);
            copy_tok_bounded(out->item_type, sizeof(out->item_type), cat ? cat : (tok + 5));
        } else if (strncmp(tok, "tag:", 4) == 0) {
            copy_tok_bounded(out->tag, sizeof(out->tag), tok + 4);
        } else if (strncmp(tok, "folder:", 7) == 0) {
            copy_tok_bounded(out->folder, sizeof(out->folder), tok + 7);
        } else if (strncmp(tok, "vault:", 6) == 0) {
            copy_tok_bounded(out->vault_filter, sizeof(out->vault_filter), tok + 6);
        } else if (strncmp(tok, "fav:", 4) == 0) {
            if (eq_ascii_ci(tok + 4, "true") || strcmp(tok + 4, "1") == 0) out->require_favorite = true;
            else if (eq_ascii_ci(tok + 4, "false") || strcmp(tok + 4, "0") == 0) out->require_unfavorite = true;
        } else if (strncmp(tok, "is:", 3) == 0) {
            const char *v = tok + 3;
            if (eq_ascii_ci(v, "favorite") || eq_ascii_ci(v, "fav")) out->require_favorite = true;
            else if (eq_ascii_ci(v, "archived")) { out->has_status_filter = true; out->status_filter = MODEL_FILTER_ARCHIVED; }
            else if (eq_ascii_ci(v, "trashed")) { out->has_status_filter = true; out->status_filter = MODEL_FILTER_TRASHED; }
        } else if (strncmp(tok, "has:", 4) == 0) {
            const char *v = tok + 4;
            if (eq_ascii_ci(v, "totp") || eq_ascii_ci(v, "otp")) out->require_totp = true;
            else if (eq_ascii_ci(v, "passkey")) out->require_passkey = true;
        } else if (out->text_term_count < MODEL_QUERY_MAX_TERMS) {
            copy_tok_bounded(out->text_terms[out->text_term_count],
                             sizeof(out->text_terms[0]),
                             tok);
            out->text_term_count++;
        }
    }
}

bool model_query_matches(const ModelQuery *q,
                         const VaultSummary *summary,
                         const char *ext_meta_json,
                         bool has_totp,
                         bool has_passkey) {
    if (!summary) return false;
    ModelItemMeta m;
    model_parse_item_meta(ext_meta_json, summary, NULL, &m);
    if (has_passkey && (!ext_meta_json || strstr(ext_meta_json, "\"itemType\"") == NULL)) {
        snprintf(m.id, sizeof(m.id), "passkey");
    }

    ModelLifecycle life = model_meta_lifecycle(&m);
    ModelLifecycleFilter filter = q ? q->status_filter : MODEL_FILTER_ACTIVE;
    if (filter == MODEL_FILTER_ACTIVE && life != MODEL_LIFE_ACTIVE) return false;
    if (filter == MODEL_FILTER_ARCHIVED && life != MODEL_LIFE_ARCHIVED) return false;
    if (filter == MODEL_FILTER_TRASHED && life != MODEL_LIFE_TRASHED) return false;

    if (!q) return true;
    if (q->item_type[0] != '\0' && strcmp(m.id, q->item_type) != 0) return false;
    if (q->require_favorite && !m.favorite) return false;
    if (q->require_unfavorite && m.favorite) return false;
    if (q->require_totp && !has_totp) return false;
    if (q->require_passkey && !has_passkey) return false;
    if (q->folder[0] != '\0' && !eq_ascii_ci(summary->folder, q->folder)) return false;

    if (q->tag[0] != '\0') {
        bool tag_hit = false;
        const char *tv = NULL;
        size_t tl = 0U;
        if (ext_meta_json && bjson_member(ext_meta_json, strlen(ext_meta_json), "tags", &tv, &tl)) {
            const char *el = NULL;
            size_t ell = 0U;
            for (size_t i = 0U; bjson_arr_get(tv, tl, i, &el, &ell); i++) {
                char *ts = bjson_unquote_alloc(el, ell);
                if (ts) {
                    if (eq_ascii_ci(ts, q->tag)) tag_hit = true;
                    crypto_wipe(ts, strlen(ts));
                    free(ts);
                }
                if (tag_hit) break;
            }
        }
        if (!tag_hit) return false;
    }

    for (size_t ti = 0U; ti < q->text_term_count; ti++) {
        const char *term = q->text_terms[ti];
        bool hit = contains_ci(summary->title, term) ||
                   contains_ci(summary->username, term) ||
                   contains_ci(summary->url, term) ||
                   contains_ci(summary->folder, term) ||
                   contains_ci(summary->collection, term);
        if (!hit && ext_meta_json) {
            const char *tv = NULL;
            size_t tl = 0U;
            if (bjson_member(ext_meta_json, strlen(ext_meta_json), "tags", &tv, &tl)) {
                const char *el = NULL;
                size_t ell = 0U;
                for (size_t i = 0U; bjson_arr_get(tv, tl, i, &el, &ell); i++) {
                    char *ts = bjson_unquote_alloc(el, ell);
                    if (ts) {
                        if (contains_ci(ts, term)) hit = true;
                        crypto_wipe(ts, strlen(ts));
                        free(ts);
                    }
                    if (hit) break;
                }
            }
        }
        if (!hit) return false;
    }
    return true;
}

void model_gen_options_default(ModelGenOptions *opts) {
    if (!opts) return;
    memset(opts, 0, sizeof(*opts));
    opts->mode = MODEL_GEN_RANDOM;
    opts->length = 22;
    opts->use_digits = true;
    opts->use_symbols = true;
    opts->use_upper = true;
    opts->use_lower = true;
    opts->exclude_ambiguous = false;
    opts->word_count = 4;
    opts->separator = '-';
    opts->capitalize = true;
    opts->include_number = true;
}

static uint32_t int_log2_floor(uint32_t v) {
    uint32_t r = 0U;
    while (v > 1U) {
        v >>= 1U;
        r++;
    }
    return r;
}

bool model_generate_secret(const ModelGenOptions *opts,
                           char *out_buf,
                           size_t out_cap,
                           uint32_t *out_entropy_bits) {
    if (out_entropy_bits) *out_entropy_bits = 0U;
    if (!opts || !out_buf || out_cap < 16U) return false;
    out_buf[0] = '\0';

    if (opts->mode == MODEL_GEN_PIN) {
        int len = opts->length;
        if (len < 4 || len > 24 || (size_t)len + 1U > out_cap) return false;
        for (int i = 0; i < len; i++) {
            out_buf[i] = (char)('0' + (char)randombytes_uniform(10U));
        }
        out_buf[len] = '\0';
        if (out_entropy_bits) *out_entropy_bits = ((uint32_t)len * 332U) / 100U;
        return true;
    }

    if (opts->mode == MODEL_GEN_PASSPHRASE) {
        int words = opts->word_count;
        if (words < 3 || words > 12) return false;
        char sep = opts->separator;
        if (sep == '\0' || vault_is_ascii_ctrl(sep)) sep = '-';

        size_t pos = 0U;
        uint32_t num_word_idx = opts->include_number ? randombytes_uniform((uint32_t)words) : UINT32_MAX;
        for (int w = 0; w < words; w++) {
            if (w > 0) {
                if (pos + 2U >= out_cap) return false;
                out_buf[pos++] = sep;
            }
            const char *word = k_passphrase_words[randombytes_uniform(256U)];
            size_t wl = strlen(word);
            if (pos + wl + 5U >= out_cap) return false;
            memcpy(out_buf + pos, word, wl);
            if (opts->capitalize && out_buf[pos] >= 'a' && out_buf[pos] <= 'z') {
                out_buf[pos] = (char)(out_buf[pos] - 'a' + 'A');
            }
            pos += wl;
            if ((uint32_t)w == num_word_idx) {
                uint32_t d = randombytes_uniform(100U);
                int n = snprintf(out_buf + pos, out_cap - pos, "%02" PRIu32, d);
                if (n <= 0 || (size_t)n >= out_cap - pos) return false;
                pos += (size_t)n;
            }
        }
        out_buf[pos] = '\0';
        if (out_entropy_bits) {
            *out_entropy_bits = (uint32_t)words * 8U + (opts->include_number ? 6U : 0U);
        }
        return true;
    }

    /* Random character password */
    int len = opts->length;
    if (len < 8 || len > 128 || (size_t)len + 1U > out_cap) return false;

    const char *k_lo = opts->exclude_ambiguous ? "abcdefghijkmnopqrstuvwxyz" : "abcdefghijklmnopqrstuvwxyz";
    const char *k_up = opts->exclude_ambiguous ? "ABCDEFGHJKLMNPQRSTUVWXYZ" : "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char *k_dg = opts->exclude_ambiguous ? "23456789" : "0123456789";
    static const char k_sy[] = "!@#$%^&*()-_=+[]{}";

    char pool[128];
    size_t plen = 0U;
    const char *req[4];
    size_t req_len[4];
    size_t req_cnt = 0U;

    bool do_lo = opts->use_lower || (!opts->use_upper && !opts->use_digits && !opts->use_symbols);
    if (do_lo) {
        size_t l = strlen(k_lo);
        memcpy(pool + plen, k_lo, l);
        plen += l;
        req[req_cnt] = k_lo; req_len[req_cnt++] = l;
    }
    if (opts->use_upper) {
        size_t l = strlen(k_up);
        memcpy(pool + plen, k_up, l);
        plen += l;
        req[req_cnt] = k_up; req_len[req_cnt++] = l;
    }
    if (opts->use_digits) {
        size_t l = strlen(k_dg);
        memcpy(pool + plen, k_dg, l);
        plen += l;
        req[req_cnt] = k_dg; req_len[req_cnt++] = l;
    }
    if (opts->use_symbols) {
        size_t l = sizeof(k_sy) - 1U;
        memcpy(pool + plen, k_sy, l);
        plen += l;
        req[req_cnt] = k_sy; req_len[req_cnt++] = l;
    }

    int idx = 0;
    for (size_t r = 0U; r < req_cnt && idx < len; r++) {
        out_buf[idx++] = req[r][randombytes_uniform((uint32_t)req_len[r])];
    }
    while (idx < len) {
        out_buf[idx++] = pool[randombytes_uniform((uint32_t)plen)];
    }
    for (int i = len - 1; i > 0; i--) {
        uint32_t j = randombytes_uniform((uint32_t)(i + 1));
        char tmp = out_buf[i];
        out_buf[i] = out_buf[j];
        out_buf[j] = tmp;
    }
    out_buf[len] = '\0';
    if (out_entropy_bits && plen >= 2U) {
        uint32_t l2 = int_log2_floor((uint32_t)plen);
        uint32_t base = UINT32_C(1) << l2;
        uint32_t frac = (((uint32_t)plen - base) * 100U) / base;
        *out_entropy_bits = ((l2 * 100U + frac) * (uint32_t)len) / 100U;
    }
    return true;
}

void model_eval_password_strength(const char *pw,
                                  uint32_t *out_entropy_bits,
                                  uint32_t *out_score,
                                  const char **out_tier) {
    if (!pw || pw[0] == '\0') {
        if (out_entropy_bits) *out_entropy_bits = 0U;
        if (out_score) *out_score = 0U;
        if (out_tier) *out_tier = "empty";
        return;
    }

    size_t len = strlen(pw);
    bool has_lower = false, has_upper = false, has_digit = false, has_sym = false, has_nonascii = false;
    bool all_same = true;
    size_t seq_runs = 0U;

    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)pw[i];
        if (c >= 'a' && c <= 'z') has_lower = true;
        else if (c >= 'A' && c <= 'Z') has_upper = true;
        else if (c >= '0' && c <= '9') has_digit = true;
        else if (c >= 0x80U) has_nonascii = true;
        else has_sym = true;

        if (i > 0U) {
            if (c != (unsigned char)pw[i - 1U]) all_same = false;
            int diff = (int)c - (int)(unsigned char)pw[i - 1U];
            if (diff == 1 || diff == -1 || diff == 0) seq_runs++;
        }
    }

    uint32_t pool = 0U;
    if (has_lower) pool += 26U;
    if (has_upper) pool += 26U;
    if (has_digit) pool += 10U;
    if (has_sym) pool += 32U;
    if (has_nonascii) pool += 64U;
    if (pool < 2U) pool = 2U;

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

    uint32_t score = (bits >= 110U) ? 100U : ((bits * 100U) / 110U);
    if (len < 8U && score > 30U) score = 30U;
    else if (len < 12U && score > 58U) score = 58U;

    const char *tier = "weak";
    if (score >= 80U) tier = "strong";
    else if (score >= 60U) tier = "good";
    else if (score >= 38U) tier = "fair";

    if (out_entropy_bits) *out_entropy_bits = bits;
    if (out_score) *out_score = score;
    if (out_tier) *out_tier = tier;
}

static bool append_schema_json(BjBuf *b) {
    if (!bj_buf_fmt(b, "{\"schemaVersion\":%u,\"limits\":{", MODEL_SCHEMA_VERSION)) return false;
    if (!bj_buf_fmt(b,
                    "\"title\":%u,\"username\":%u,\"url\":%u,\"folder\":%u,"
                    "\"collection\":%u,\"password\":%u,\"notes\":%u,\"totp\":%u,"
                    "\"longNotes\":%u,\"extMeta\":%u,\"extSec\":%u,"
                    "\"sections\":%u,\"fieldsPerSection\":%u,\"sectionTitle\":%u,"
                    "\"fieldLabel\":%u,\"fieldValue\":%u,\"tags\":%u,\"tagLength\":%u,"
                    "\"extraUrls\":%u,\"pwHistory\":%u",
                    MODEL_TITLE_MAX, MODEL_USER_MAX, MODEL_URL_MAX, MODEL_FOLDER_MAX,
                    MODEL_COLLECTION_MAX, MODEL_PASSWORD_MAX, MODEL_NOTES_SUMMARY_MAX, MODEL_TOTP_MAX,
                    MODEL_LONG_NOTES_MAX, MODEL_EXT_META_MAX, MODEL_EXT_SEC_MAX,
                    MODEL_SECTIONS_MAX, MODEL_FIELDS_PER_SEC_MAX, MODEL_SEC_TITLE_MAX,
                    MODEL_FIELD_LABEL_MAX, MODEL_FIELD_VALUE_MAX, MODEL_TAGS_MAX, MODEL_TAG_MAX,
                    MODEL_EXTRA_URLS_MAX, MODEL_PW_HISTORY_MAX)) {
        return false;
    }

    if (!bj_buf_cstr(b, "},\"fieldTypes\":[")) return false;
    for (size_t i = 0U; i < sizeof(k_field_types) / sizeof(k_field_types[0]); i++) {
        if (i > 0U && !bj_buf_ch(b, ',')) return false;
        if (!bj_buf_json_str(b, k_field_types[i])) return false;
    }

    if (!bj_buf_cstr(b, "],\"categories\":[")) return false;
    size_t cat_count = sizeof(k_categories) / sizeof(k_categories[0]);
    for (size_t c = 0U; c < cat_count; c++) {
        const ModelCategoryDef *cat = &k_categories[c];
        if (c > 0U && !bj_buf_ch(b, ',')) return false;
        if (!bj_buf_cstr(b, "{\"id\":") || !bj_buf_json_str(b, cat->id) ||
            !bj_buf_cstr(b, ",\"label\":") || !bj_buf_json_str(b, cat->label) ||
            !bj_buf_cstr(b, ",\"plural\":") || !bj_buf_json_str(b, cat->plural) ||
            !bj_buf_cstr(b, ",\"icon\":") || !bj_buf_json_str(b, cat->icon) ||
            !bj_buf_cstr(b, ",\"primaryUserLabel\":") || !bj_buf_json_str(b, cat->primary_user_label) ||
            !bj_buf_cstr(b, ",\"primaryUserPlaceholder\":") || !bj_buf_json_str(b, cat->primary_user_placeholder) ||
            !bj_buf_cstr(b, ",\"primarySecretLabel\":") || !bj_buf_json_str(b, cat->primary_secret_label) ||
            !bj_buf_fmt(b, ",\"hasUrl\":%s,\"hasTotp\":%s,\"defaultSections\":[",
                        cat->has_url ? "true" : "false",
                        cat->has_totp ? "true" : "false")) {
            return false;
        }
        for (size_t s = 0U; s < cat->default_section_count; s++) {
            const ModelDefaultSectionDef *sec = &cat->default_sections[s];
            if (s > 0U && !bj_buf_ch(b, ',')) return false;
            if (!bj_buf_cstr(b, "{\"title\":") || !bj_buf_json_str(b, sec->title) ||
                !bj_buf_cstr(b, ",\"fields\":[")) {
                return false;
            }
            for (size_t f = 0U; f < sec->field_count; f++) {
                const ModelDefaultFieldDef *fld = &sec->fields[f];
                if (f > 0U && !bj_buf_ch(b, ',')) return false;
                if (!bj_buf_cstr(b, "{\"label\":") || !bj_buf_json_str(b, fld->label) ||
                    !bj_buf_cstr(b, ",\"type\":") || !bj_buf_json_str(b, fld->type) ||
                    !bj_buf_cstr(b, ",\"value\":") ||
                    !bj_buf_json_str(b, fld->default_value ? fld->default_value : "") ||
                    !bj_buf_ch(b, '}')) {
                    return false;
                }
            }
            if (!bj_buf_cstr(b, "]}")) return false;
        }
        if (!bj_buf_cstr(b, "]}")) return false;
    }
    if (!bj_buf_cstr(b,
                     "],\"lifecycleStates\":[\"active\",\"archived\",\"trashed\"],"
                     "\"queryOperators\":[\"status:\",\"type:\",\"tag:\",\"folder:\",\"vault:\",\"fav:\",\"is:\",\"has:\"],"
                     "\"generatorPolicy\":{\"randomMin\":8,\"randomMax\":128,\"randomDefault\":22,"
                     "\"passphraseMinWords\":3,\"passphraseMaxWords\":12,\"passphraseDefaultWords\":4,"
                     "\"pinMin\":4,\"pinMax\":24,\"pinDefault\":6}}")) {
        return false;
    }
    return true;
}

char *model_build_schema_json(size_t *out_len) {
    if (out_len) *out_len = 0U;
    BjBuf b = {0};
    if (!append_schema_json(&b)) {
        bj_buf_free(&b);
        return NULL;
    }
    if (out_len) *out_len = b.len;
    return b.data;
}

bool model_emit_schema_json(FILE *out) {
    if (!out) return false;
    size_t len = 0U;
    char *json = model_build_schema_json(&len);
    if (!json) return false;
    bool ok = (fwrite(json, 1U, len, out) == len);
    crypto_wipe(json, len);
    free(json);
    return ok;
}
