#define _XOPEN_SOURCE 700

#include "agent.h"
#include "clipboard.h"
#include "crypto.h"
#include "db.h"
#include "json_mini.h"
#include "model.h"
#include "registry.h"
#include "runtime.h"
#include "sandbox.h"
#include "service.h"
#include "session.h"
#include "sss.h"
#include "totp.h"
#include "transfer.h"
#include "vault.h"
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <conio.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#include <wchar.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

#define MIN_MASTER_PASS_LEN      8U
#define MAX_UNLOCK_ATTEMPTS      3
#define DEFAULT_IDLE_TIMEOUT_SEC 300
#define MAX_IDLE_TIMEOUT_SEC     86400
#define GEN_PASS_MIN             8
#define GEN_PASS_MAX             128
#define GEN_PASS_DEFAULT         24

typedef enum {
    INPUT_OK = 0,
    INPUT_EOF,
    INPUT_TOO_LONG,
    INPUT_INTERRUPTED,
    INPUT_TIMEOUT,
    INPUT_INVALID_CHAR,
    INPUT_ERROR
} InputStatus;

static volatile sig_atomic_t g_term_signal = 0;
static bool g_timed_out = false;
static int g_idle_timeout_sec = DEFAULT_IDLE_TIMEOUT_SEC;
static LockfastSession *g_active_session = NULL;
static bool g_prompt_to_stderr = false;

static FILE *cli_prompt_out(void) {
    return g_prompt_to_stderr ? stderr : stdout;
}

#ifndef _WIN32
static int g_sig_pipe[2] = {-1, -1};

static void handle_term_signal(int sig) {
    int saved_errno = errno;
    if (g_term_signal == 0) {
        g_term_signal = (sig_atomic_t)sig;
    }
    if (g_sig_pipe[1] >= 0) {
        uint8_t byte = 1;
        ssize_t wr = write(g_sig_pipe[1], &byte, 1);
        (void)wr;
    }
    errno = saved_errno;
}

static bool set_fd_cloexec_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) != 0) {
        return false;
    }
    int status_flags = fcntl(fd, F_GETFL);
    if (status_flags < 0 || fcntl(fd, F_SETFL, status_flags | O_NONBLOCK) != 0) {
        return false;
    }
    return true;
}

static bool install_signal_handlers(void) {
    if (pipe(g_sig_pipe) != 0) {
        g_sig_pipe[0] = -1;
        g_sig_pipe[1] = -1;
        return false;
    }
    if (!set_fd_cloexec_nonblock(g_sig_pipe[0]) ||
        !set_fd_cloexec_nonblock(g_sig_pipe[1])) {
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        g_sig_pipe[0] = -1;
        g_sig_pipe[1] = -1;
        return false;
    }

    struct sigaction sa_pipe;
    memset(&sa_pipe, 0, sizeof(sa_pipe));
    sa_pipe.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &sa_pipe, NULL) != 0) {
        return false;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_term_signal;
    sigfillset(&sa.sa_mask);
    sa.sa_flags = 0; /* No SA_RESTART so blocking syscalls wake cleanly */

    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0 ||
        sigaction(SIGHUP, &sa, NULL) != 0) {
        return false;
    }
    return true;
}

static bool harden_process(void) {
    umask(0077);

    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rl) != 0) {
        return false;
    }

#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return false;
    }
#endif

    return install_signal_handlers();
}

static void cleanup_signal_pipe(void) {
    if (g_sig_pipe[0] >= 0) {
        close(g_sig_pipe[0]);
        g_sig_pipe[0] = -1;
    }
    if (g_sig_pipe[1] >= 0) {
        close(g_sig_pipe[1]);
        g_sig_pipe[1] = -1;
    }
}
#else
static bool harden_process(void) {
    return true;
}

static void cleanup_signal_pipe(void) {
}
#endif

static void free_secret(void *ptr) {
    if (ptr) {
        (void)sodium_mprotect_readwrite(ptr);
        sodium_free(ptr);
    }
}

static size_t cp_display_width(uint32_t cp, bool valid) {
    if (!valid || vault_is_disallowed_cp(cp)) {
        return 1U;
    }
    if (cp >= 0x20U && cp <= 0x7EU) {
        return 1U;
    }
#ifndef _WIN32
    int w = wcwidth((wchar_t)cp);
    if (w >= 0) {
        return (size_t)w;
    }
#endif
    return 1U;
}

static size_t sanitized_display_width(const char *s) {
    size_t off = 0;
    size_t total = 0;
    uint32_t cp = 0;
    bool valid = false;

    while (vault_utf8_next_cp(s, &off, &cp, &valid)) {
        total += cp_display_width(cp, valid);
    }
    return total;
}

static void fprint_sanitized(FILE *stream, const char *s) {
    if (!s) {
        return;
    }
    size_t off = 0;
    uint32_t cp = 0;
    bool valid = false;

    while (true) {
        size_t prev = off;
        if (!vault_utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        if (!valid || vault_is_disallowed_cp(cp)) {
            fputc('?', stream);
        } else {
            fwrite(s + prev, 1U, off - prev, stream);
        }
    }
}

static void print_sanitized(const char *s) {
    fprint_sanitized(stdout, s);
}

static void print_utf8_col(const char *s, size_t col_width) {
    if (!s) {
        s = "";
    }
    size_t total_cols = sanitized_display_width(s);
    if (total_cols <= col_width) {
        print_sanitized(s);
        for (size_t i = total_cols; i < col_width; i++) {
            putchar(' ');
        }
        return;
    }

    size_t limit = (col_width > 3U) ? (col_width - 3U) : col_width;
    size_t off = 0;
    size_t used = 0;
    uint32_t cp = 0;
    bool valid = false;

    while (true) {
        size_t prev = off;
        if (!vault_utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        size_t w = cp_display_width(cp, valid);
        if (used + w > limit) {
            break;
        }
        if (!valid || vault_is_disallowed_cp(cp)) {
            putchar('?');
        } else {
            fwrite(s + prev, 1U, off - prev, stdout);
        }
        used += w;
    }

    if (col_width > 3U) {
        fputs("...", stdout);
        used += 3U;
    }
    for (size_t i = used; i < col_width; i++) {
        putchar(' ');
    }
}

#ifndef _WIN32
static int compute_poll_timeout_ms(const struct timespec *deadline, int timeout_sec) {
    if (timeout_sec <= 0) {
        return -1;
    }
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return timeout_sec * 1000;
    }

    int64_t diff_ms = (int64_t)(deadline->tv_sec - now.tv_sec) * 1000 +
                      (int64_t)(deadline->tv_nsec - now.tv_nsec) / 1000000;
    if (diff_ms <= 0) {
        return 0;
    }
    if (diff_ms > (int64_t)INT_MAX) {
        return INT_MAX;
    }
    return (int)diff_ms;
}
#endif

static InputStatus read_line(char *buf, size_t size) {
    if (!buf || size == 0) {
        return INPUT_ERROR;
    }
    buf[0] = '\0';

#ifdef _WIN32
    size_t idx = 0;
    bool overflow = false;
    bool has_nul = false;
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF) {
        if (ch == '\0') {
            has_nul = true;
            continue;
        }
        if (!overflow && idx + 1U < size) {
            buf[idx++] = (char)ch;
        } else {
            overflow = true;
        }
    }
    if (ch == EOF && idx == 0 && !overflow && !has_nul) {
        return INPUT_EOF;
    }
    if (idx > 0 && buf[idx - 1] == '\r') {
        idx--;
    }
    if (has_nul) {
        crypto_wipe(buf, size);
        return INPUT_ERROR;
    }
    if (vault_buf_has_ctrl(buf, idx)) {
        crypto_wipe(buf, size);
        return INPUT_INVALID_CHAR;
    }
    if (overflow) {
        crypto_wipe(buf, size);
        return INPUT_TOO_LONG;
    }
    buf[idx] = '\0';
    return INPUT_OK;
#else
    size_t idx = 0;
    bool overflow = false;
    bool has_nul = false;
    struct timespec deadline;
    memset(&deadline, 0, sizeof(deadline));
    if (g_idle_timeout_sec > 0 && clock_gettime(CLOCK_MONOTONIC, &deadline) == 0) {
        deadline.tv_sec += (time_t)g_idle_timeout_sec;
    }

    for (;;) {
        if (g_term_signal != 0) {
            crypto_wipe(buf, size);
            return INPUT_INTERRUPTED;
        }

        struct pollfd fds[2];
        fds[0].fd = STDIN_FILENO;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        nfds_t nfds = 1U;
        if (g_sig_pipe[0] >= 0) {
            fds[1].fd = g_sig_pipe[0];
            fds[1].events = POLLIN;
            fds[1].revents = 0;
            nfds = 2U;
        }

        int timeout_ms = compute_poll_timeout_ms(&deadline, g_idle_timeout_sec);
        int prc = poll(fds, nfds, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                if (g_term_signal != 0) {
                    crypto_wipe(buf, size);
                    return INPUT_INTERRUPTED;
                }
                continue;
            }
            crypto_wipe(buf, size);
            return INPUT_ERROR;
        }
        if (prc == 0) {
            crypto_wipe(buf, size);
            g_timed_out = true;
            return INPUT_TIMEOUT;
        }
        if (nfds == 2U && (fds[1].revents & POLLIN) != 0) {
            uint8_t drain[16];
            ssize_t rd = read(g_sig_pipe[0], drain, sizeof(drain));
            (void)rd;
            if (g_term_signal != 0) {
                crypto_wipe(buf, size);
                return INPUT_INTERRUPTED;
            }
        }
        if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0) {
            continue;
        }

        char ch = 0;
        ssize_t n = read(STDIN_FILENO, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) {
                if (g_term_signal != 0) {
                    crypto_wipe(buf, size);
                    return INPUT_INTERRUPTED;
                }
                continue;
            }
            crypto_wipe(buf, size);
            return INPUT_ERROR;
        }

        if (n == 0) {
            if (idx == 0 && !overflow && !has_nul) {
                return INPUT_EOF;
            }
            break;
        }

        if (g_active_session) {
            session_touch(g_active_session);
        }

        if (ch == '\n') {
            break;
        }

        if (ch == '\0') {
            has_nul = true;
            continue;
        }

        if (!overflow && idx + 1U < size) {
            buf[idx++] = ch;
        } else {
            overflow = true;
        }
    }

    if (idx > 0 && buf[idx - 1] == '\r') {
        idx--;
    }

    if (has_nul) {
        crypto_wipe(buf, size);
        return INPUT_ERROR;
    }

    if (vault_buf_has_ctrl(buf, idx)) {
        crypto_wipe(buf, size);
        return INPUT_INVALID_CHAR;
    }

    if (overflow) {
        crypto_wipe(buf, size);
        return INPUT_TOO_LONG;
    }

    buf[idx] = '\0';
    return INPUT_OK;
#endif
}

/* Cross-platform hidden password prompt (disables terminal echo, bypasses stdio buffers) */
static InputStatus read_password(const char *prompt, char *buf, size_t size) {
    if (!buf || size == 0) {
        return INPUT_ERROR;
    }
    buf[0] = '\0';

    fprintf(cli_prompt_out(), "%s", prompt);
    fflush(cli_prompt_out());

#ifdef _WIN32
    size_t idx = 0;
    bool overflow = false;
    int ch;
    while ((ch = _getch()) != '\r' && ch != '\n' && ch != EOF) {
        if (ch == 3) {
            fputc('\n', cli_prompt_out());
            crypto_wipe(buf, size);
            return INPUT_INTERRUPTED;
        }
        if (ch == 0 || ch == 0xE0) {
            (void)_getch();
            continue;
        }
        if (ch == '\b' || ch == 127) {
            if (idx > 0 && !overflow) {
                idx--;
            }
        } else if (ch >= 32 && ch != 127) {
            if (!overflow && idx + 1U < size) {
                buf[idx++] = (char)ch;
            } else {
                overflow = true;
            }
        }
    }
    fputc('\n', cli_prompt_out());
    if (ch == EOF && idx == 0 && !overflow) {
        return INPUT_EOF;
    }
    if (overflow) {
        crypto_wipe(buf, size);
        return INPUT_TOO_LONG;
    }
    buf[idx] = '\0';
    return INPUT_OK;
#else
    sigset_t term_sigs, orig_sigs;
    sigemptyset(&term_sigs);
    sigaddset(&term_sigs, SIGINT);
    sigaddset(&term_sigs, SIGTERM);
    sigaddset(&term_sigs, SIGHUP);

    if (sigprocmask(SIG_BLOCK, &term_sigs, &orig_sigs) != 0) {
        return INPUT_ERROR;
    }

    if (g_term_signal != 0) {
        (void)sigprocmask(SIG_SETMASK, &orig_sigs, NULL);
        crypto_wipe(buf, size);
        return INPUT_INTERRUPTED;
    }

    struct termios old_t, new_t;
    bool has_tty = (tcgetattr(STDIN_FILENO, &old_t) == 0);
    if (has_tty) {
        new_t = old_t;
        new_t.c_lflag &= ~(tcflag_t)ECHO;
        while (tcsetattr(STDIN_FILENO, TCSANOW, &new_t) != 0) {
            if (errno == EINTR) {
                continue;
            }
            while (tcsetattr(STDIN_FILENO, TCSANOW, &old_t) != 0 && errno == EINTR) {
            }
            (void)sigprocmask(SIG_SETMASK, &orig_sigs, NULL);
            crypto_wipe(buf, size);
            return INPUT_ERROR;
        }
    }

    (void)sigprocmask(SIG_SETMASK, &orig_sigs, NULL);

    InputStatus status = read_line(buf, size);

    (void)sigprocmask(SIG_BLOCK, &term_sigs, &orig_sigs);
    if (has_tty) {
        while (tcsetattr(STDIN_FILENO, TCSANOW, &old_t) != 0 && errno == EINTR) {
        }
    }
    (void)sigprocmask(SIG_SETMASK, &orig_sigs, NULL);

    fputc('\n', cli_prompt_out());
    return status;
#endif
}

static bool report_bad_input(InputStatus status, const char *label, size_t max_chars) {
    if (status == INPUT_EOF || status == INPUT_INTERRUPTED ||
        status == INPUT_TIMEOUT || status == INPUT_ERROR) {
        return false;
    }
    if (status == INPUT_INVALID_CHAR) {
        printf("%s contains disallowed control characters.\n", label);
        return true;
    }
    if (status == INPUT_TOO_LONG) {
        printf("%s too long (maximum %zu characters).\n", label, max_chars);
    }
    return true;
}

static bool present_entry_actions(const char *password, const char *totp_code) {
    if (clipboard_available()) {
        if (totp_code) {
            printf("Action: [c] Copy password  [t] Copy TOTP  [r] Reveal password  [Enter] Skip (auto-clears in %ds): ",
                   CLIPBOARD_CLEAR_SEC);
        } else {
            printf("Password action: [c] Copy to clipboard (auto-clears in %ds)  [r] Reveal  [Enter] Skip: ",
                   CLIPBOARD_CLEAR_SEC);
        }
        fflush(stdout);

        char choice[8];
        InputStatus st = read_line(choice, sizeof(choice));
        if (st != INPUT_OK) {
            return report_bad_input(st, "Choice", sizeof(choice) - 1U);
        }

        if (choice[0] == 'c' || choice[0] == 'C') {
            if (clipboard_copy_secret(password)) {
                printf("Password copied to clipboard (will auto-clear in %d seconds).\n",
                       CLIPBOARD_CLEAR_SEC);
                return true;
            }
            printf("Clipboard copy failed. Reveal password on screen? [y/N]: ");
            fflush(stdout);
            InputStatus rst = read_line(choice, sizeof(choice));
            if (rst != INPUT_OK) {
                return report_bad_input(rst, "Choice", sizeof(choice) - 1U);
            }
            if (choice[0] == 'y' || choice[0] == 'Y') {
                printf("Password: ");
                print_sanitized(password);
                printf("\n");
            }
            return true;
        }
        if (totp_code && (choice[0] == 't' || choice[0] == 'T')) {
            if (clipboard_copy_secret(totp_code)) {
                printf("TOTP code copied to clipboard (will auto-clear in %d seconds).\n",
                       CLIPBOARD_CLEAR_SEC);
            } else {
                printf("Clipboard copy failed.\n");
            }
            return true;
        }
        if (choice[0] == 'r' || choice[0] == 'R') {
            printf("Password: ");
            print_sanitized(password);
            printf("\n");
        }
        return true;
    }

    printf("Reveal password on screen? [y/N]: ");
    fflush(stdout);
    char choice[8];
    InputStatus st = read_line(choice, sizeof(choice));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Choice", sizeof(choice) - 1U);
    }
    if (choice[0] == 'y' || choice[0] == 'Y') {
        printf("Password: ");
        print_sanitized(password);
        printf("\n");
    }
    return true;
}

static bool present_secret_password(const char *password) {
    return present_entry_actions(password, NULL);
}

static bool prompt_totp_spec(char *out_totp, size_t out_cap, bool *out_keep_running) {
    char *raw = sodium_malloc(512U);
    if (!raw) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return false;
    }
    memset(raw, 0, 512U);

    for (;;) {
        InputStatus st = read_password("TOTP secret or otpauth:// URI (optional, Enter to skip): ",
                                       raw,
                                       512U);
        if (st != INPUT_OK) {
            *out_keep_running = report_bad_input(st, "TOTP", 511U);
            if (!*out_keep_running) {
                free_secret(raw);
                return false;
            }
            crypto_wipe(raw, 512U);
            continue;
        }
        if (raw[0] == '\0') {
            out_totp[0] = '\0';
            free_secret(raw);
            return true;
        }
        if (!totp_normalize_spec(raw, out_totp, out_cap)) {
            crypto_wipe(raw, 512U);
            printf("Invalid TOTP secret or otpauth:// URI. Try again or press Enter to skip.\n");
            continue;
        }
        free_secret(raw);
        return true;
    }
}

static bool handle_add(LockfastSession *session) {
    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return true;
    }
    memset(entry, 0, sizeof(*entry));

    bool keep_running = true;
    InputStatus st;

    printf("Title (e.g., GitHub): ");
    fflush(stdout);
    st = read_line(entry->title, sizeof(entry->title));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Title", sizeof(entry->title) - 1U);
        goto cleanup;
    }
    if (entry->title[0] == '\0') {
        printf("Title cannot be empty.\n");
        goto cleanup;
    }

    printf("Username / Email: ");
    fflush(stdout);
    st = read_line(entry->username, sizeof(entry->username));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Username", sizeof(entry->username) - 1U);
        goto cleanup;
    }

    printf("URL: ");
    fflush(stdout);
    st = read_line(entry->url, sizeof(entry->url));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "URL", sizeof(entry->url) - 1U);
        goto cleanup;
    }

    printf("Folder (optional): ");
    fflush(stdout);
    st = read_line(entry->folder, sizeof(entry->folder));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Folder", sizeof(entry->folder) - 1U);
        goto cleanup;
    }

    printf("Collection (optional): ");
    fflush(stdout);
    st = read_line(entry->collection, sizeof(entry->collection));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Collection", sizeof(entry->collection) - 1U);
        goto cleanup;
    }

    char choice[8];
    printf("Generate strong random password? [Y/n]: ");
    fflush(stdout);
    st = read_line(choice, sizeof(choice));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Choice", sizeof(choice) - 1U);
        goto cleanup;
    }

    bool generated = false;
    if (choice[0] == 'n' || choice[0] == 'N') {
        st = read_password("Password: ", entry->password, sizeof(entry->password));
        if (st != INPUT_OK) {
            keep_running = report_bad_input(st, "Password", sizeof(entry->password) - 1U);
            goto cleanup;
        }
    } else {
        crypto_generate_password(entry->password, 20U);
        generated = true;
    }

    printf("Notes (optional): ");
    fflush(stdout);
    st = read_line(entry->notes, sizeof(entry->notes));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Notes", sizeof(entry->notes) - 1U);
        goto cleanup;
    }

    if (!prompt_totp_spec(entry->totp, sizeof(entry->totp), &keep_running)) {
        goto cleanup;
    }

    int64_t new_id = 0;
    ServiceItemInput svc_in;
    memset(&svc_in, 0, sizeof(svc_in));
    svc_in.has_title = true;
    svc_in.title = entry->title;
    svc_in.has_username = true;
    svc_in.username = entry->username;
    svc_in.has_url = true;
    svc_in.url = entry->url;
    svc_in.has_folder = true;
    svc_in.folder = entry->folder;
    svc_in.has_collection = true;
    svc_in.collection = entry->collection;
    svc_in.has_password = true;
    svc_in.password = entry->password;
    svc_in.has_notes = true;
    svc_in.notes = entry->notes;
    svc_in.has_totp = true;
    svc_in.totp = entry->totp;
    ServiceStatus svc_st = SVC_OK;
    char svc_err[256] = {0};
    bool saved = service_save_item(session, 0, NULL, &svc_in, &new_id, NULL, 0U,
                                   &svc_st, svc_err, sizeof(svc_err));
    if (saved) {
        printf("Saved '");
        print_sanitized(entry->title);
        printf("' (#%" PRId64 ") to vault.\n", new_id);
        if (generated) {
            keep_running = present_secret_password(entry->password);
        }
    } else {
        printf("Error: %s\n", svc_err[0] != '\0' ? svc_err : "could not save entry.");
    }

    if (g_term_signal != 0 || g_timed_out) {
        keep_running = false;
    }

cleanup:
    free_secret(entry);
    return keep_running;
}

static void print_summary_table(const VaultSummary *list, size_t count) {
    printf("\n%-5s | %-22s | %-24s | %s\n", "ID", "Title", "Username", "URL");
    printf("------+------------------------+--------------------------+--------------------\n");
    for (size_t i = 0; i < count; i++) {
        printf("%-5" PRId64 " | ", list[i].id);
        print_utf8_col(list[i].title, 22U);
        printf(" | ");
        print_utf8_col(list[i].username, 24U);
        printf(" | ");
        print_sanitized(list[i].url);
        printf("\n");
    }
    printf("\n");
}

static bool handle_list(LockfastSession *session, const char *filter) {
    VaultSummary *list = NULL;
    size_t count = 0;

    bool ok = session_list_entries(session, filter, &list, &count);
    if (!ok) {
        printf("Error reading vault entries.\n");
        return g_term_signal == 0;
    }

    if (count == 0) {
        printf("No entries found.\n");
        free(list);
        return g_term_signal == 0;
    }

    print_summary_table(list, count);

    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    return g_term_signal == 0;
}

static bool handle_view(LockfastSession *session) {
    char id_buf[32];
    printf("Enter entry ID to decrypt: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1U);
    }

    int64_t id = 0;
    if (!vault_parse_entry_id(id_buf, &id)) {
        printf("Invalid entry ID.\n");
        return true;
    }

    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return true;
    }
    memset(entry, 0, sizeof(*entry));

    bool keep_running = true;
    bool ok = session_get_entry(session, id, entry);

    if (g_term_signal != 0) {
        keep_running = false;
        goto cleanup;
    }

    if (!ok) {
        printf("Entry #%" PRId64 " not found or decryption failed.\n", id);
        goto cleanup;
    }

    printf("\n--- Entry #%" PRId64 " ---\n", entry->id);
    printf("Title:    ");
    print_sanitized(entry->title);
    printf("\nUsername: ");
    print_sanitized(entry->username);
    printf("\nURL:      ");
    print_sanitized(entry->url);
    printf("\n");
    if (entry->folder[0] != '\0') {
        printf("Folder:   ");
        print_sanitized(entry->folder);
        printf("\n");
    }
    if (entry->collection[0] != '\0') {
        printf("Collection: ");
        print_sanitized(entry->collection);
        printf("\n");
    }
    if (entry->notes[0] != '\0') {
        printf("Notes:    ");
        print_sanitized(entry->notes);
        printf("\n");
    }

    char totp_code[16];
    memset(totp_code, 0, sizeof(totp_code));
    bool has_totp_code = false;
    if (entry->totp[0] != '\0') {
        uint32_t rem_sec = 0;
        time_t now = time(NULL);
        if (now >= 0 && totp_generate(entry->totp, (int64_t)now, totp_code, sizeof(totp_code), &rem_sec)) {
            size_t clen = strlen(totp_code);
            if (clen == 6U) {
                printf("TOTP:     %.3s %.3s (%us left)\n", totp_code, totp_code + 3U, rem_sec);
            } else if (clen == 8U) {
                printf("TOTP:     %.4s %.4s (%us left)\n", totp_code, totp_code + 4U, rem_sec);
            } else {
                printf("TOTP:     %s (%us left)\n", totp_code, rem_sec);
            }
            has_totp_code = true;
        } else {
            printf("TOTP:     [invalid TOTP configuration]\n");
        }
    }
    if (entry->passkey.present) {
        char pk_summary[1024];
        vault_passkey_format_summary(&entry->passkey, pk_summary, sizeof(pk_summary));
        printf("Passkey:  ");
        print_sanitized(pk_summary);
        printf("\n");
        crypto_wipe(pk_summary, sizeof(pk_summary));
    }
    printf("----------------\n");

    keep_running = present_entry_actions(entry->password, has_totp_code ? totp_code : NULL);
    crypto_wipe(totp_code, sizeof(totp_code));

cleanup:
    free_secret(entry);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

static bool prompt_edit_field(const char *label,
                              const char *current_val,
                              char *out_val,
                              size_t cap,
                              bool required,
                              bool *out_keep_running) {
    printf("%s [", label);
    print_sanitized(current_val);
    printf("] (Enter to keep): ");
    fflush(stdout);

    InputStatus st = read_line(out_val, cap);
    if (st != INPUT_OK) {
        *out_keep_running = report_bad_input(st, label, cap - 1U);
        return false;
    }
    if (out_val[0] == '\0') {
        memcpy(out_val, current_val, cap);
        if (required && out_val[0] == '\0') {
            printf("%s cannot be empty.\n", label);
            return false;
        }
    }
    return true;
}

static bool handle_edit(LockfastSession *session) {
    char id_buf[32];
    printf("Enter entry ID to edit: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1U);
    }

    int64_t id = 0;
    if (!vault_parse_entry_id(id_buf, &id)) {
        printf("Invalid entry ID.\n");
        return true;
    }

    VaultEntry *cur = sodium_malloc(sizeof(*cur));
    VaultEntry *upd = sodium_malloc(sizeof(*upd));
    if (!cur || !upd) {
        fprintf(stderr, "Error: out of locked memory.\n");
        free_secret(cur);
        free_secret(upd);
        return true;
    }
    memset(cur, 0, sizeof(*cur));
    memset(upd, 0, sizeof(*upd));

    bool keep_running = true;
    char orig_rev[DB_REVISION_CAP] = {0};
    if (!session_get_entry(session, id, cur)) {
        printf("Entry #%" PRId64 " not found or decryption failed.\n", id);
        goto cleanup;
    }
    (void)db_entry_revision(session->db, id, orig_rev);

    upd->id = cur->id;
    memcpy(&upd->passkey, &cur->passkey, sizeof(upd->passkey));

    if (!prompt_edit_field("Title", cur->title, upd->title, sizeof(upd->title), true, &keep_running) ||
        !prompt_edit_field("Username", cur->username, upd->username, sizeof(upd->username), false, &keep_running) ||
        !prompt_edit_field("URL", cur->url, upd->url, sizeof(upd->url), false, &keep_running) ||
        !prompt_edit_field("Folder", cur->folder, upd->folder, sizeof(upd->folder), false, &keep_running) ||
        !prompt_edit_field("Collection", cur->collection, upd->collection, sizeof(upd->collection), false, &keep_running)) {
        goto cleanup;
    }

    char choice[8];
    printf("Change password? [y/N]: ");
    fflush(stdout);
    st = read_line(choice, sizeof(choice));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Choice", sizeof(choice) - 1U);
        goto cleanup;
    }

    bool generated = false;
    bool pw_updated = (choice[0] == 'y' || choice[0] == 'Y');
    if (pw_updated) {
        printf("Generate strong random password? [Y/n]: ");
        fflush(stdout);
        st = read_line(choice, sizeof(choice));
        if (st != INPUT_OK) {
            keep_running = report_bad_input(st, "Choice", sizeof(choice) - 1U);
            goto cleanup;
        }
        if (choice[0] == 'n' || choice[0] == 'N') {
            st = read_password("New password: ", upd->password, sizeof(upd->password));
            if (st != INPUT_OK) {
                keep_running = report_bad_input(st, "Password", sizeof(upd->password) - 1U);
                goto cleanup;
            }
        } else {
            crypto_generate_password(upd->password, 20U);
            generated = true;
        }
    } else {
        memcpy(upd->password, cur->password, sizeof(upd->password));
    }

    if (!prompt_edit_field("Notes", cur->notes, upd->notes, sizeof(upd->notes), false, &keep_running)) {
        goto cleanup;
    }

    bool totp_updated = false;
    if (cur->totp[0] == '\0') {
        if (!prompt_totp_spec(upd->totp, sizeof(upd->totp), &keep_running)) {
            goto cleanup;
        }
        totp_updated = (upd->totp[0] != '\0');
    } else {
        printf("TOTP is configured. [k] Keep  [u] Update  [c] Clear: ");
        fflush(stdout);
        st = read_line(choice, sizeof(choice));
        if (st != INPUT_OK) {
            keep_running = report_bad_input(st, "Choice", sizeof(choice) - 1U);
            goto cleanup;
        }
        if (choice[0] == 'u' || choice[0] == 'U') {
            if (!prompt_totp_spec(upd->totp, sizeof(upd->totp), &keep_running)) {
                goto cleanup;
            }
            totp_updated = true;
        } else if (choice[0] == 'c' || choice[0] == 'C') {
            upd->totp[0] = '\0';
            totp_updated = true;
        } else {
            memcpy(upd->totp, cur->totp, sizeof(upd->totp));
        }
    }

    ServiceItemInput svc_in;
    memset(&svc_in, 0, sizeof(svc_in));
    svc_in.has_title = true;
    svc_in.title = upd->title;
    svc_in.has_username = true;
    svc_in.username = upd->username;
    svc_in.has_url = true;
    svc_in.url = upd->url;
    svc_in.has_folder = true;
    svc_in.folder = upd->folder;
    svc_in.has_collection = true;
    svc_in.collection = upd->collection;
    svc_in.has_password = pw_updated;
    svc_in.password = upd->password;
    svc_in.has_notes = (strcmp(cur->notes, upd->notes) != 0);
    svc_in.notes = upd->notes;
    svc_in.has_totp = totp_updated;
    svc_in.totp = upd->totp;

    ServiceStatus svc_st = SVC_OK;
    char svc_err[256] = {0};
    if (service_save_item(session, upd->id, orig_rev[0] != '\0' ? orig_rev : NULL,
                          &svc_in, NULL, NULL, 0U, &svc_st, svc_err, sizeof(svc_err))) {
        printf("Updated entry #%" PRId64 " ('", upd->id);
        print_sanitized(upd->title);
        printf("').\n");
        if (generated) {
            keep_running = present_secret_password(upd->password);
        }
    } else {
        printf("Error: %s\n", svc_err[0] != '\0' ? svc_err : "could not update entry.");
    }

cleanup:
    free_secret(upd);
    free_secret(cur);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

static bool handle_delete(LockfastSession *session) {
    char id_buf[32];
    printf("Enter entry ID to delete: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1U);
    }

    int64_t id = 0;
    if (!vault_parse_entry_id(id_buf, &id)) {
        printf("Invalid entry ID.\n");
        return true;
    }

    VaultSummary *summary = sodium_malloc(sizeof(*summary));
    if (!summary) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return true;
    }
    memset(summary, 0, sizeof(*summary));

    bool keep_running = true;
    if (!session_get_entry_summary(session, id, summary)) {
        printf("Entry #%" PRId64 " not found.\n", id);
        goto cleanup;
    }

    printf("Delete entry #%" PRId64 " ('", summary->id);
    print_sanitized(summary->title);
    printf("')? [y/N]: ");
    fflush(stdout);

    char confirm[8];
    st = read_line(confirm, sizeof(confirm));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Confirmation", sizeof(confirm) - 1U);
        goto cleanup;
    }

    bool confirmed = ((confirm[0] == 'y' || confirm[0] == 'Y') &&
                      (confirm[1] == '\0' || strcmp(confirm + 1, "es") == 0 ||
                       strcmp(confirm + 1, "ES") == 0));
    if (!confirmed) {
        printf("Deletion cancelled.\n");
        goto cleanup;
    }

    bool deleted = false;
    bool ok = session_delete_entry(session, id, &deleted);
    if (ok && deleted) {
        printf("Deleted entry #%" PRId64 ".\n", id);
    } else {
        printf("Entry #%" PRId64 " not found.\n", id);
    }

cleanup:
    free_secret(summary);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

static bool prompt_confirmed_password(const char *prompt1,
                                      const char *prompt2,
                                      const char *label,
                                      char *pass1,
                                      char *pass2,
                                      size_t cap,
                                      bool *out_stream_abort) {
    *out_stream_abort = false;
    for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
        InputStatus st1 = read_password(prompt1, pass1, cap);
        if (st1 != INPUT_OK) {
            if (!report_bad_input(st1, label, cap - 1U)) {
                *out_stream_abort = true;
                return false;
            }
            crypto_wipe(pass1, cap);
            continue;
        }

        if (strlen(pass1) < MIN_MASTER_PASS_LEN) {
            printf("%s must be at least %u characters.\n", label, MIN_MASTER_PASS_LEN);
            crypto_wipe(pass1, cap);
            continue;
        }

        InputStatus st2 = read_password(prompt2, pass2, cap);
        if (st2 != INPUT_OK) {
            crypto_wipe(pass1, cap);
            if (!report_bad_input(st2, label, cap - 1U)) {
                *out_stream_abort = true;
                return false;
            }
            continue;
        }

        if (strcmp(pass1, pass2) != 0) {
            printf("Passwords did not match.\n");
            crypto_wipe(pass1, cap);
            crypto_wipe(pass2, cap);
            continue;
        }

        crypto_wipe(pass2, cap);
        return true;
    }

    printf("Too many failed password attempts.\n");
    return false;
}

static bool prompt_new_master_password(char *pass1,
                                       char *pass2,
                                       size_t cap,
                                       bool *out_stream_abort) {
    return prompt_confirmed_password("Set master password: ",
                                     "Confirm master password: ",
                                     "Master password",
                                     pass1,
                                     pass2,
                                     cap,
                                     out_stream_abort);
}

static bool handle_change_master_password(LockfastSession *session,
                                         const char *vault_path,
                                         bool use_agent,
                                         const char *sock_path) {
    char *old_pass = sodium_malloc(MAX_PASS_LEN);
    char *new_pass1 = sodium_malloc(MAX_PASS_LEN);
    char *new_pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!old_pass || !new_pass1 || !new_pass2) {
        fprintf(stderr, "Error: out of locked memory.\n");
        free_secret(old_pass);
        free_secret(new_pass1);
        free_secret(new_pass2);
        return true;
    }
    memset(old_pass, 0, MAX_PASS_LEN);
    memset(new_pass1, 0, MAX_PASS_LEN);
    memset(new_pass2, 0, MAX_PASS_LEN);

    bool keep_running = true;
    InputStatus st = read_password("Current master password: ", old_pass, MAX_PASS_LEN);
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Current password", MAX_PASS_LEN - 1U);
        goto cleanup;
    }

    bool stream_abort = false;
    if (!prompt_new_master_password(new_pass1, new_pass2, MAX_PASS_LEN, &stream_abort)) {
        keep_running = !stream_abort && g_term_signal == 0 && !g_timed_out;
        goto cleanup;
    }

    uint8_t old_salt[VAULT_SALT_LEN];
    uint8_t old_vid[AGENT_VAULT_ID_LEN];
    bool have_old_vid = (use_agent &&
                         session_get_vault_salt(session, old_salt) &&
                         agent_compute_vault_id(vault_path, old_salt, old_vid));
    crypto_wipe(old_salt, sizeof(old_salt));

    printf("Re-wrapping DEK with new master password...\n");
    if (session_change_master_password(session, old_pass, new_pass1)) {
        printf("Master password updated.\n");
        if (use_agent) {
            if (have_old_vid) {
                (void)agent_lock_vault(sock_path, old_vid);
            }
            (void)session_cache_in_agent(session, vault_path, sock_path);
        }
    } else {
        printf("Failed to update master password (incorrect current password).\n");
    }
    crypto_wipe(old_vid, sizeof(old_vid));

cleanup:
    free_secret(new_pass2);
    free_secret(new_pass1);
    free_secret(old_pass);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

typedef enum {
    CMD_INTERACTIVE = 0,
    CMD_SCHEMA,
    CMD_GEN,
    CMD_LIST,
    CMD_GET,
    CMD_TOTP,
    CMD_ADD,
    CMD_EDIT,
    CMD_ITEM,
    CMD_MIGRATE,
    CMD_EXPORT,
    CMD_IMPORT,
    CMD_AGENT,
    CMD_EMERGENCY,
    CMD_VAULT,
    CMD_NAMESPACE,
    CMD_COLLECTION,
    CMD_COPY,
    CMD_MOVE
} CliCommand;

typedef enum {
    P4_NONE = 0,
    P4_VAULT_LIST,
    P4_VAULT_ENROLL,
    P4_VAULT_CREATE,
    P4_VAULT_RENAME,
    P4_VAULT_REMOVE,
    P4_NS_LIST,
    P4_NS_CREATE,
    P4_NS_RENAME,
    P4_NS_DELETE,
    P4_COLL_LIST,
    P4_COLL_SAVE,
    P4_COLL_DELETE
} P4SubCmd;

typedef enum {
    AGENT_SUB_STATUS = 0,
    AGENT_SUB_LOCK,
    AGENT_SUB_STOP
} AgentSubCmd;

typedef enum {
    EM_SUB_SETUP = 0,
    EM_SUB_STATUS,
    EM_SUB_REVOKE,
    EM_SUB_RECOVER
} EmergencySubCmd;

typedef enum {
    XFER_FMT_AUTO = 0,
    XFER_FMT_LOCKFAST,
    XFER_FMT_CSV,
    XFER_FMT_JSON_AUTO,
    XFER_FMT_ZIP_AUTO,
    XFER_FMT_BW_JSON,
    XFER_FMT_BW_ENC_JSON,
    XFER_FMT_BW_ORG_JSON,
    XFER_FMT_BW_ORG_ENC_JSON,
    XFER_FMT_PROTON_ZIP,
    XFER_FMT_PROTON_JSON,
    XFER_FMT_PROTON_PGP_ZIP,
    XFER_FMT_PROTON_PGP
} CliTransferFmt;

typedef struct {
    CliCommand      cmd;
    P4SubCmd        p4_sub;
    const char     *vault_override;
    const char     *registry_override;
    bool            show_help;
    bool            show_version;
    bool            reveal;
    bool            json_out;
    bool            no_agent;
    bool            no_sandbox;
    int             gen_len;
    const char     *target;
    const char     *extra_arg;
    const char     *item_action;
    const char     *opt_to_vault;
    const char     *opt_namespace;
    const char     *opt_kind;
    const char     *opt_vaults;
    const char     *opt_reassign;
    bool            opt_delete_file;
    const char     *opt_title;
    const char     *opt_user;
    const char     *opt_url;
    const char     *opt_folder;
    const char     *opt_collection;
    const char     *opt_password;
    const char     *opt_notes;
    const char     *opt_totp;
    const char     *opt_type;
    const char     *opt_tags;
    const char     *opt_expected_rev;
    const char     *opt_backup;
    bool            opt_gen_pass;
    bool            opt_clear_pass;
    bool            opt_clear_totp;
    bool            opt_fav_set;
    bool            opt_fav_val;
    bool            opt_arch_set;
    bool            opt_arch_val;
    bool            opt_yes;
    CliTransferFmt  xfer_fmt;
    AgentSubCmd     agent_sub;
    EmergencySubCmd em_sub;
    int             em_threshold;
    int             em_shares;
    const char     *em_label;
    bool            em_rotate_dek;
    int64_t         em_slot_id;
} CliOptions;

static bool ascii_streq_ci(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') {
            ca = (unsigned char)(ca + ('a' - 'A'));
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (unsigned char)(cb + ('a' - 'A'));
        }
        if (ca != cb) {
            return false;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static bool ends_with_ci(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t suflen = strlen(suffix);
    if (slen < suflen) {
        return false;
    }
    return ascii_streq_ci(s + (slen - suflen), suffix);
}

static void report_plaintext_export(size_t exported,
                                  const char *path,
                                  const char *kind_label) {
    printf("Exported %zu entr%s to '", exported, exported == 1U ? "y" : "ies");
    print_sanitized(path);
    printf("'.\n");
    printf("WARNING: %s files expose unencrypted passwords, TOTP secrets, and passkeys. Securely delete '",
           kind_label);
    print_sanitized(path);
    printf("' after importing elsewhere.\n");
}

static bool exec_export_file(LockfastSession *session,
                             CliTransferFmt fmt,
                             const char *path,
                             bool *out_stream_abort,
                             bool *out_success) {
    *out_stream_abort = false;
    *out_success = false;

    size_t exported = 0;
    char err[256];
    err[0] = '\0';

    if (fmt == XFER_FMT_BW_JSON || fmt == XFER_FMT_BW_ORG_JSON ||
        fmt == XFER_FMT_PROTON_ZIP || fmt == XFER_FMT_PROTON_JSON) {
        const char *label = (fmt == XFER_FMT_BW_JSON)
                                ? "Plaintext Bitwarden JSON"
                            : (fmt == XFER_FMT_BW_ORG_JSON)
                                ? "Plaintext Bitwarden Organization JSON"
                            : (fmt == XFER_FMT_PROTON_ZIP
                                ? "Plaintext Proton Pass ZIP"
                                : "Plaintext Proton Pass JSON");
        const char *fail_pfx = (fmt == XFER_FMT_BW_JSON || fmt == XFER_FMT_BW_ORG_JSON)
                                   ? "Bitwarden JSON export failed"
                                   : (fmt == XFER_FMT_PROTON_ZIP ? "Proton Pass ZIP export failed"
                                                                 : "Proton Pass JSON export failed");
        bool ok = (fmt == XFER_FMT_BW_JSON)
                      ? session_export_bitwarden_json(session, path, &exported, err, sizeof(err))
                  : (fmt == XFER_FMT_BW_ORG_JSON)
                      ? session_export_bitwarden_org_json(session, path, &exported, err, sizeof(err))
                  : (fmt == XFER_FMT_PROTON_ZIP)
                      ? session_export_proton_zip(session, path, &exported, err, sizeof(err))
                      : session_export_proton_json(session, path, &exported, err, sizeof(err));
        if (ok) {
            report_plaintext_export(exported, path, label);
            *out_success = true;
        } else {
            fprintf(stderr, "%s: ", fail_pfx);
            fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
            fprintf(stderr, "\n");
        }
        return g_term_signal == 0 && !g_timed_out;
    }

    char *pass1 = sodium_malloc(MAX_PASS_LEN);
    char *pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!pass1 || !pass2) {
        fprintf(stderr, "Error: out of locked memory.\n");
        free_secret(pass1);
        free_secret(pass2);
        return true;
    }
    memset(pass1, 0, MAX_PASS_LEN);
    memset(pass2, 0, MAX_PASS_LEN);

    bool keep_running = true;
    bool is_bw_enc = (fmt == XFER_FMT_BW_ENC_JSON || fmt == XFER_FMT_BW_ORG_ENC_JSON);
    bool is_bw_org_enc = (fmt == XFER_FMT_BW_ORG_ENC_JSON);
    bool is_proton_pgp = (fmt == XFER_FMT_PROTON_PGP_ZIP || fmt == XFER_FMT_PROTON_PGP);
    const char *p1 = is_bw_enc      ? "Set Bitwarden backup password: "
                   : is_proton_pgp  ? "Set Proton Pass PGP password: "
                                    : "Set backup password: ";
    const char *p2 = is_bw_enc      ? "Confirm Bitwarden backup password: "
                   : is_proton_pgp  ? "Confirm Proton Pass PGP password: "
                                    : "Confirm backup password: ";
    const char *plabel = is_bw_enc      ? "Bitwarden backup password"
                       : is_proton_pgp  ? "Proton Pass PGP password"
                                        : "Backup password";

    if (!prompt_confirmed_password(p1, p2, plabel, pass1, pass2, MAX_PASS_LEN, out_stream_abort)) {
        keep_running = !(*out_stream_abort) && g_term_signal == 0 && !g_timed_out;
        goto cleanup;
    }

    if (is_bw_enc) {
        printf("Encrypting Bitwarden%s backup with Argon2id...\n", is_bw_org_enc ? " Organization" : "");
        bool ok = is_bw_org_enc
                      ? session_export_bitwarden_org_json_encrypted(session, path, pass1, &exported, err, sizeof(err))
                      : session_export_bitwarden_json_encrypted(session, path, pass1, &exported, err, sizeof(err));
        if (ok) {
            printf("Exported %zu entr%s (encrypted Bitwarden%s JSON, Argon2id) to '",
                   exported,
                   exported == 1U ? "y" : "ies",
                   is_bw_org_enc ? " Organization" : "");
            print_sanitized(path);
            printf("'.\n");
            *out_success = true;
        } else {
            fprintf(stderr, "Encrypted Bitwarden JSON export failed: ");
            fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
            fprintf(stderr, "\n");
        }
    } else if (is_proton_pgp) {
        printf("Encrypting Proton Pass backup with OpenPGP (AES-256 + SHA-256 S2K)...\n");
        bool as_zip = (fmt == XFER_FMT_PROTON_PGP_ZIP);
        bool ok = as_zip
                      ? session_export_proton_pgp_zip(session, path, pass1, &exported, err, sizeof(err))
                      : session_export_proton_pgp(session, path, pass1, &exported, err, sizeof(err));
        if (ok) {
            printf("Exported %zu entr%s (encrypted Proton Pass PGP%s) to '",
                   exported,
                   exported == 1U ? "y" : "ies",
                   as_zip ? " ZIP" : "");
            print_sanitized(path);
            printf("'.\n");
            *out_success = true;
        } else {
            fprintf(stderr, "Proton Pass PGP%s export failed: ", as_zip ? " ZIP" : "");
            fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
            fprintf(stderr, "\n");
        }
    } else {
        printf("Encrypting backup with Argon2id...\n");
        if (session_export_lockfast(session, path, pass1, &exported, err, sizeof(err))) {
            printf("Exported %zu entr%s to '", exported, exported == 1U ? "y" : "ies");
            print_sanitized(path);
            printf("'.\n");
            *out_success = true;
        } else {
            fprintf(stderr, "Export failed: ");
            fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
            fprintf(stderr, "\n");
        }
    }

cleanup:
    free_secret(pass2);
    free_secret(pass1);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

static bool handle_export(LockfastSession *session) {
    char fmt_in[32];
    printf("Export format ([1] Encrypted .lockfast  [2] Encrypted Bitwarden JSON  [3] Encrypted Bitwarden Org JSON  [4] Encrypted Proton Pass PGP ZIP  [5] Encrypted Proton Pass .pgp  [6] Plaintext Bitwarden JSON  [7] Plaintext Bitwarden Org JSON  [8] Plaintext Proton Pass ZIP  [9] Plaintext Proton Pass JSON): ");
    fflush(stdout);
    InputStatus st = read_line(fmt_in, sizeof(fmt_in));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Format", sizeof(fmt_in) - 1U);
    }

    CliTransferFmt fmt;
    if (strcmp(fmt_in, "1") == 0 || ascii_streq_ci(fmt_in, "lockfast")) {
        fmt = XFER_FMT_LOCKFAST;
    } else if (strcmp(fmt_in, "2") == 0 ||
               ascii_streq_ci(fmt_in, "bitwarden-enc-json") ||
               ascii_streq_ci(fmt_in, "bw-enc-json")) {
        fmt = XFER_FMT_BW_ENC_JSON;
    } else if (strcmp(fmt_in, "3") == 0 ||
               ascii_streq_ci(fmt_in, "bitwarden-org-enc-json") ||
               ascii_streq_ci(fmt_in, "bw-org-enc-json")) {
        fmt = XFER_FMT_BW_ORG_ENC_JSON;
    } else if (strcmp(fmt_in, "4") == 0 ||
               ascii_streq_ci(fmt_in, "proton-pgp-zip") ||
               ascii_streq_ci(fmt_in, "proton-enc-zip")) {
        fmt = XFER_FMT_PROTON_PGP_ZIP;
    } else if (strcmp(fmt_in, "5") == 0 || ascii_streq_ci(fmt_in, "proton-pgp")) {
        fmt = XFER_FMT_PROTON_PGP;
    } else if (strcmp(fmt_in, "6") == 0 ||
               ascii_streq_ci(fmt_in, "bitwarden-json") ||
               ascii_streq_ci(fmt_in, "bw-json") ||
               ascii_streq_ci(fmt_in, "json")) {
        fmt = XFER_FMT_BW_JSON;
    } else if (strcmp(fmt_in, "7") == 0 ||
               ascii_streq_ci(fmt_in, "bitwarden-org-json") ||
               ascii_streq_ci(fmt_in, "bw-org-json")) {
        fmt = XFER_FMT_BW_ORG_JSON;
    } else if (strcmp(fmt_in, "8") == 0 || ascii_streq_ci(fmt_in, "proton-zip")) {
        fmt = XFER_FMT_PROTON_ZIP;
    } else if (strcmp(fmt_in, "9") == 0 || ascii_streq_ci(fmt_in, "proton-json")) {
        fmt = XFER_FMT_PROTON_JSON;
    } else {
        printf("Unknown export format.\n");
        return true;
    }

    char path[4096];
    const char *path_prompt = (fmt == XFER_FMT_BW_JSON || fmt == XFER_FMT_BW_ENC_JSON ||
                               fmt == XFER_FMT_BW_ORG_JSON || fmt == XFER_FMT_BW_ORG_ENC_JSON)
                                  ? "Bitwarden JSON output path (.json): "
                              : (fmt == XFER_FMT_PROTON_PGP_ZIP)
                                  ? "Proton Pass PGP ZIP output path (.zip): "
                              : (fmt == XFER_FMT_PROTON_PGP)
                                  ? "Proton Pass PGP output path (.pgp): "
                              : (fmt == XFER_FMT_PROTON_ZIP)
                                  ? "Proton Pass ZIP output path (.zip): "
                              : (fmt == XFER_FMT_PROTON_JSON)
                                  ? "Proton Pass JSON output path (.json): "
                                  : "Backup output path (.lockfast): ";
    printf("%s", path_prompt);
    fflush(stdout);
    st = read_line(path, sizeof(path));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Output path", sizeof(path) - 1U);
    }
    if (path[0] == '\0') {
        printf("Export cancelled.\n");
        return true;
    }

    bool stream_abort = false;
    bool success = false;
    (void)success;
    return exec_export_file(session, fmt, path, &stream_abort, &success);
}

static void report_import_outcome(bool ok,
                                  const char *path,
                                  const char *fail_pfx,
                                  const char *plaintext_desc,
                                  const TransferStats *stats,
                                  const char *err,
                                  bool *out_success) {
    if (ok) {
        printf("Imported %zu entr%s (%zu skipped).\n",
               stats->imported,
               stats->imported == 1U ? "y" : "ies",
               stats->skipped);
        if (plaintext_desc != NULL) {
            printf("WARNING: %s. Securely delete '", plaintext_desc);
            print_sanitized(path);
            printf("' now.\n");
        }
        if (err != NULL && err[0] != '\0') {
            printf("Warning: ");
            print_sanitized(err);
            printf("\n");
        }
        *out_success = true;
    } else {
        fprintf(stderr, "%s: ", fail_pfx);
        fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
        fprintf(stderr, "\n");
    }
}

static bool prompt_import_password(const char *prompt,
                                   const char *label,
                                   char **out_pass,
                                   bool *out_stream_abort,
                                   bool *out_keep_running) {
    char *pass = sodium_malloc(MAX_PASS_LEN);
    if (!pass) {
        fprintf(stderr, "Error: out of locked memory.\n");
        *out_pass = NULL;
        *out_keep_running = true;
        return false;
    }
    memset(pass, 0, MAX_PASS_LEN);

    InputStatus st = read_password(prompt, pass, MAX_PASS_LEN);
    if (st != INPUT_OK) {
        bool keep = report_bad_input(st, label, MAX_PASS_LEN - 1U);
        *out_stream_abort = !keep;
        free_secret(pass);
        *out_pass = NULL;
        *out_keep_running = keep && g_term_signal == 0 && !g_timed_out;
        return false;
    }

    *out_pass = pass;
    return true;
}

static bool import_bitwarden_encrypted_interactive(LockfastSession *session,
                                                 const char *path,
                                                 TransferStats *stats,
                                                 char *err,
                                                 size_t err_cap,
                                                 bool *out_stream_abort,
                                                 bool *out_success,
                                                 bool *out_keep_running) {
    char *pass = NULL;
    if (!prompt_import_password("Bitwarden backup password: ",
                                "Bitwarden backup password",
                                &pass,
                                out_stream_abort,
                                out_keep_running)) {
        return false;
    }
    printf("Decrypting and importing Bitwarden backup...\n");
    bool ok = session_import_bitwarden_json_encrypted(session, path, pass, stats, err, err_cap);
    free_secret(pass);
    report_import_outcome(ok, path, "Encrypted Bitwarden JSON import failed", NULL, stats, err, out_success);
    *out_keep_running = g_term_signal == 0 && !g_timed_out;
    return true;
}

static bool import_proton_pgp_interactive(LockfastSession *session,
                                            const char *path,
                                            bool as_zip,
                                            TransferStats *stats,
                                            char *err,
                                            size_t err_cap,
                                            bool *out_stream_abort,
                                            bool *out_success,
                                            bool *out_keep_running) {
    char *pass = NULL;
    if (!prompt_import_password("Proton Pass PGP password: ",
                                "Proton Pass PGP password",
                                &pass,
                                out_stream_abort,
                                out_keep_running)) {
        return false;
    }
    printf("Decrypting and importing Proton Pass PGP%s backup...\n", as_zip ? " ZIP" : "");
    bool ok = as_zip
                  ? session_import_proton_pgp_zip(session, path, pass, stats, err, err_cap)
                  : session_import_proton_pgp(session, path, pass, stats, err, err_cap);
    free_secret(pass);
    report_import_outcome(ok,
                          path,
                          as_zip ? "Proton Pass PGP ZIP import failed"
                                 : "Proton Pass PGP import failed",
                          NULL,
                          stats,
                          err,
                          out_success);
    *out_keep_running = g_term_signal == 0 && !g_timed_out;
    return true;
}

static bool exec_import_file(LockfastSession *session,
                             CliTransferFmt fmt,
                             const char *path,
                             bool *out_stream_abort,
                             bool *out_success) {
    *out_stream_abort = false;
    *out_success = false;

    TransferStats stats = {0, 0};
    char err[256];
    err[0] = '\0';

    if (fmt == XFER_FMT_LOCKFAST) {
        char *pass = NULL;
        bool keep = true;
        if (!prompt_import_password("Backup password: ",
                                    "Backup password",
                                    &pass,
                                    out_stream_abort,
                                    &keep)) {
            return keep;
        }
        printf("Decrypting and importing backup...\n");
        bool ok = session_import_lockfast(session, path, pass, &stats, err, sizeof(err));
        free_secret(pass);
        report_import_outcome(ok, path, "Import failed", NULL, &stats, err, out_success);
    } else if (fmt == XFER_FMT_CSV) {
        bool ok = session_import_csv(session, path, &stats, err, sizeof(err));
        report_import_outcome(ok,
                              path,
                              "CSV import failed",
                              "Plaintext CSV files expose unencrypted passwords",
                              &stats,
                              err,
                              out_success);
    } else if (fmt == XFER_FMT_PROTON_PGP) {
        bool keep = true;
        (void)import_proton_pgp_interactive(session,
                                            path,
                                            false,
                                            &stats,
                                            err,
                                            sizeof(err),
                                            out_stream_abort,
                                            out_success,
                                            &keep);
        return keep;
    } else if (fmt == XFER_FMT_ZIP_AUTO || fmt == XFER_FMT_PROTON_ZIP || fmt == XFER_FMT_PROTON_PGP_ZIP) {
        ProtonZipKind zkind = transfer_probe_proton_zip_file(path, err, sizeof(err));
        if (zkind == PROTON_ZIP_INVALID) {
            const char *pfx = (fmt == XFER_FMT_PROTON_PGP_ZIP)
                                  ? "Proton Pass PGP ZIP import failed"
                                  : "Proton Pass ZIP import failed";
            report_import_outcome(false, path, pfx, NULL, &stats, err, out_success);
        } else if (zkind == PROTON_ZIP_PGP) {
            if (fmt == XFER_FMT_PROTON_ZIP) {
                fprintf(stderr, "Error: '");
                fprint_sanitized(stderr, path);
                fprintf(stderr,
                        "' is a PGP-encrypted Proton Pass ZIP, not plaintext (use --format proton-pgp-zip).\n");
            } else {
                bool keep = true;
                (void)import_proton_pgp_interactive(session,
                                                    path,
                                                    true,
                                                    &stats,
                                                    err,
                                                    sizeof(err),
                                                    out_stream_abort,
                                                    out_success,
                                                    &keep);
                return keep;
            }
        } else {
            if (fmt == XFER_FMT_PROTON_PGP_ZIP) {
                fprintf(stderr, "Error: '");
                fprint_sanitized(stderr, path);
                fprintf(stderr,
                        "' is an unencrypted plaintext Proton Pass ZIP, not a PGP-encrypted ZIP (use --format proton-zip).\n");
            } else {
                bool ok = session_import_proton_zip(session, path, &stats, err, sizeof(err));
                report_import_outcome(
                    ok,
                    path,
                    "Proton Pass ZIP import failed",
                    "Plaintext Proton Pass ZIP files expose unencrypted passwords, TOTP secrets, and passkeys",
                    &stats,
                    err,
                    out_success);
            }
        }
    } else if (fmt == XFER_FMT_PROTON_JSON) {
        bool ok = session_import_proton_json(session, path, &stats, err, sizeof(err));
        report_import_outcome(
            ok,
            path,
            "Proton Pass JSON import failed",
            "Plaintext Proton Pass JSON files expose unencrypted passwords, TOTP secrets, and passkeys",
            &stats,
            err,
            out_success);
    } else if (fmt == XFER_FMT_JSON_AUTO) {
        JsonExportFormat jfmt = transfer_probe_json_file(path, err, sizeof(err));
        if (jfmt == JSON_FMT_PROTON_PASS) {
            bool ok = session_import_proton_json(session, path, &stats, err, sizeof(err));
            report_import_outcome(
                ok,
                path,
                "Proton Pass JSON import failed",
                "Plaintext Proton Pass JSON files expose unencrypted passwords, TOTP secrets, and passkeys",
                &stats,
                err,
                out_success);
        } else if (jfmt == JSON_FMT_BITWARDEN_ENCRYPTED) {
            bool keep = true;
            (void)import_bitwarden_encrypted_interactive(session,
                                                         path,
                                                         &stats,
                                                         err,
                                                         sizeof(err),
                                                         out_stream_abort,
                                                         out_success,
                                                         &keep);
            return keep;
        } else if (jfmt == JSON_FMT_BITWARDEN_ACCOUNT_RESTRICTED) {
            fprintf(stderr,
                    "Error: Account-restricted Bitwarden encrypted JSON cannot be imported; export a Password-protected JSON from Vaultwarden/Bitwarden instead.\n");
        } else if (jfmt == JSON_FMT_BITWARDEN_PLAINTEXT) {
            bool ok = session_import_bitwarden_json(session, path, &stats, err, sizeof(err));
            report_import_outcome(
                ok,
                path,
                "Bitwarden JSON import failed",
                "Plaintext Bitwarden JSON files expose unencrypted passwords, TOTP secrets, and passkeys",
                &stats,
                err,
                out_success);
        } else {
            report_import_outcome(false, path, "JSON import failed", NULL, &stats, err, out_success);
        }
    } else {
        BwJsonKind kind = transfer_probe_bitwarden_json_file(path, err, sizeof(err));
        if (kind == BW_JSON_PASSWORD_ENCRYPTED) {
            bool keep = true;
            (void)import_bitwarden_encrypted_interactive(session,
                                                         path,
                                                         &stats,
                                                         err,
                                                         sizeof(err),
                                                         out_stream_abort,
                                                         out_success,
                                                         &keep);
            return keep;
        } else if (kind == BW_JSON_ACCOUNT_RESTRICTED) {
            fprintf(stderr,
                    "Error: Account-restricted Bitwarden encrypted JSON cannot be imported; export a Password-protected JSON from Vaultwarden/Bitwarden instead.\n");
        } else if (kind == BW_JSON_PLAINTEXT) {
            if (fmt == XFER_FMT_BW_ENC_JSON || fmt == XFER_FMT_BW_ORG_ENC_JSON) {
                fprintf(stderr, "Error: '");
                fprint_sanitized(stderr, path);
                fprintf(stderr, "' is plaintext Bitwarden JSON, not password-protected encrypted JSON.\n");
            } else {
                bool ok = session_import_bitwarden_json(session, path, &stats, err, sizeof(err));
                report_import_outcome(
                    ok,
                    path,
                    "Bitwarden JSON import failed",
                    "Plaintext Bitwarden JSON files expose unencrypted passwords, TOTP secrets, and passkeys",
                    &stats,
                    err,
                    out_success);
            }
        } else {
            report_import_outcome(false, path, "Bitwarden JSON import failed", NULL, &stats, err, out_success);
        }
    }

    return g_term_signal == 0 && !g_timed_out;
}

static bool handle_import(LockfastSession *session) {
    char fmt_in[32];
    printf("Import format ([1] Encrypted .lockfast  [2] Plaintext CSV  [3] JSON (auto-detects Bitwarden/Proton)  [4] Proton Pass ZIP (auto-detects PGP/plaintext)  [5] Encrypted Proton Pass .pgp  [6] Plaintext Proton Pass JSON): ");
    fflush(stdout);
    InputStatus st = read_line(fmt_in, sizeof(fmt_in));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Format", sizeof(fmt_in) - 1U);
    }

    CliTransferFmt fmt;
    if (strcmp(fmt_in, "1") == 0 || ascii_streq_ci(fmt_in, "lockfast")) {
        fmt = XFER_FMT_LOCKFAST;
    } else if (strcmp(fmt_in, "2") == 0 || ascii_streq_ci(fmt_in, "csv")) {
        fmt = XFER_FMT_CSV;
    } else if (strcmp(fmt_in, "3") == 0 || ascii_streq_ci(fmt_in, "json")) {
        fmt = XFER_FMT_JSON_AUTO;
    } else if (ascii_streq_ci(fmt_in, "bitwarden-json") || ascii_streq_ci(fmt_in, "bw-json")) {
        fmt = XFER_FMT_BW_JSON;
    } else if (ascii_streq_ci(fmt_in, "bitwarden-enc-json") || ascii_streq_ci(fmt_in, "bw-enc-json")) {
        fmt = XFER_FMT_BW_ENC_JSON;
    } else if (strcmp(fmt_in, "4") == 0 || ascii_streq_ci(fmt_in, "zip")) {
        fmt = XFER_FMT_ZIP_AUTO;
    } else if (ascii_streq_ci(fmt_in, "proton-pgp-zip") || ascii_streq_ci(fmt_in, "proton-enc-zip")) {
        fmt = XFER_FMT_PROTON_PGP_ZIP;
    } else if (ascii_streq_ci(fmt_in, "proton-zip")) {
        fmt = XFER_FMT_PROTON_ZIP;
    } else if (strcmp(fmt_in, "5") == 0 || ascii_streq_ci(fmt_in, "proton-pgp")) {
        fmt = XFER_FMT_PROTON_PGP;
    } else if (strcmp(fmt_in, "6") == 0 || ascii_streq_ci(fmt_in, "proton-json")) {
        fmt = XFER_FMT_PROTON_JSON;
    } else {
        printf("Unknown import format.\n");
        return true;
    }

    char path[4096];
    printf("Input file path: ");
    fflush(stdout);
    st = read_line(path, sizeof(path));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Input path", sizeof(path) - 1U);
    }
    if (path[0] == '\0') {
        printf("Import cancelled.\n");
        return true;
    }

    bool stream_abort = false;
    bool success = false;
    (void)success;
    return exec_import_file(session, fmt, path, &stream_abort, &success);
}

static void print_usage(const char *prog) {
    printf("Usage:\n");
    printf("  %s [OPTIONS]                       Launch interactive vault session\n", prog);
    printf("  %s schema [--json]                 Emit canonical v%u item/field JSON schema\n", prog, MODEL_SCHEMA_VERSION);
    printf("  %s gen [length] [--reveal] [--json] Generate random password (%d..%d, default %d)\n",
           prog, GEN_PASS_MIN, GEN_PASS_MAX, GEN_PASS_DEFAULT);
    printf("  %s list [query] [--json]           List items matching canonical query (e.g. type:login tag:work)\n", prog);
    printf("  %s get <id|uuid|query> [--reveal] [--json]\n", prog);
    printf("                                     Copy password (or output JSON details with --json)\n");
    printf("  %s totp <id|uuid|query> [--reveal] [--json]\n", prog);
    printf("                                     Copy (or reveal) TOTP code for single match\n");
    printf("  %s add --title <T> [FIELDS] [--json]\n", prog);
    printf("                                     Create item (--category, --username, --password|--generate, --url, --folder, --collection, --tags, --totp, --notes, --favorite)\n");
    printf("  %s edit <id|uuid|query> [FIELDS] [--expected-rev REV] [--json]\n", prog);
    printf("                                     Update item atomically (supports --clear-password, --clear-totp, --no-favorite)\n");
    printf("  %s item <id|uuid|query> <archive|unarchive|trash|restore|delete> [--expected-rev REV] [--yes] [--json]\n", prog);
    printf("                                     Transition item lifecycle state or permanently delete\n");
    printf("  %s migrate [--backup PATH] [--json] Verify backup round-trip and migrate vault to ext schema v4\n", prog);
    printf("  %s export <file> [--format lockfast|bitwarden-json|bitwarden-enc-json|bitwarden-org-json|bitwarden-org-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]\n", prog);
    printf("                                     Export encrypted .lockfast (default), Bitwarden Personal/Org JSON, or Proton Pass PGP/ZIP/JSON\n");
    printf("  %s import <file> [--format lockfast|csv|bitwarden-json|bitwarden-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]\n", prog);
    printf("                                     Import .lockfast, CSV, Bitwarden JSON, or Proton Pass PGP/ZIP/JSON (auto-detected)\n");
    printf("  %s emergency setup [--threshold M] [--shares N] [--label TEXT]\n", prog);
    printf("                                     Create revocable M-of-N Shamir (or 1-of-1) recovery shares (default: 2-of-3)\n");
    printf("  %s emergency status              List active emergency recovery keyslots\n", prog);
    printf("  %s emergency revoke <id> [--rotate-dek]\n", prog);
    printf("                                     Revoke keyslot (and optionally rotate vault DEK / re-encrypt all entries)\n");
    printf("  %s emergency recover             Recover vault access from emergency shares and reset master password\n", prog);
    printf("  %s vault <list|enroll|create|rename|remove> ...\n", prog);
    printf("  %s namespace <list|create|rename|delete> ...\n", prog);
    printf("  %s collection <list|save|delete> ...\n", prog);
    printf("  %s copy|move <id|uuid> --to-vault <path|uuid> [--json]\n", prog);
    printf("  %s agent [status|lock|stop]        Query, lock, or stop lockfast-agent\n\n", prog);
    printf("Options:\n");
    printf("  --vault <path>       Path to vault database (default: $XDG_DATA_HOME/lockfast/vault.db)\n");
    printf("  --registry <path>    Path to multi-vault registry JSON\n");
    printf("  --to-vault <target>  Destination vault path or UUID for 'copy' / 'move'\n");
    printf("  --timeout <seconds>  Idle auto-lock timeout in seconds (0 disables, default: %d)\n",
           DEFAULT_IDLE_TIMEOUT_SEC);
    printf("  --reveal             Reveal/include secret values on stdout instead of clipboard\n");
    printf("  --json               Emit machine-readable JSON on stdout (exit codes: 0 ok, 1 err, 2 invalid, 3 locked, 4 not_found, 5 conflict)\n");
    printf("  --format <type>      Transfer format: lockfast, csv (import), bitwarden-json, bitwarden-enc-json, bitwarden-org-json, bitwarden-org-enc-json, proton-pgp-zip, proton-pgp, proton-zip, or proton-json\n");
    printf("  --threshold <M>      Threshold shares required for 'emergency setup' (1 or 2..%u, default: 2)\n", SSS_MAX_SHARES);
    printf("  --shares <N>         Total shares generated by 'emergency setup' (1 or 2..%u, default: 3)\n", SSS_MAX_SHARES);
    printf("  --label <text>       Label for the new emergency keyslot (max %u chars)\n", DB_KEYSLOT_LABEL_MAX - 1U);
    printf("  --rotate-dek         Rotate vault DEK and purge all keyslots during 'emergency revoke'\n");
    printf("  --no-agent           Disable lockfast-agent key caching (or set LOCKFAST_NO_AGENT=1)\n");
    printf("  --no-sandbox         Disable Linux Landlock sandbox (or set LOCKFAST_NO_SANDBOX=1)\n");
    printf("  -V, --version        Show version information and exit\n");
    printf("  -h, --help           Show this help message and exit\n");
}

static const char *parse_str_flag_val(int argc, char **argv, int *io_i, const char *flag, size_t prefix_len) {
    const char *arg = argv[*io_i];
    if (arg[prefix_len - 1U] == '=') {
        return arg + prefix_len;
    }
    if (*io_i + 1 >= argc) {
        fprintf(stderr, "Option %s requires a value.\n", flag);
        return NULL;
    }
    (*io_i)++;
    return argv[*io_i];
}

static bool parse_cli_args(int argc, char **argv, CliOptions *out_opts) {
    memset(out_opts, 0, sizeof(*out_opts));
    out_opts->cmd = CMD_INTERACTIVE;
    out_opts->gen_len = GEN_PASS_DEFAULT;
    out_opts->xfer_fmt = XFER_FMT_AUTO;
    out_opts->em_threshold = 2;
    out_opts->em_shares = 3;

    const char *env_timeout = getenv("LOCKFAST_TIMEOUT");
    if (env_timeout && env_timeout[0] != '\0') {
        int val = 0;
        if (vault_parse_nonneg_int(env_timeout, MAX_IDLE_TIMEOUT_SEC, &val)) {
            g_idle_timeout_sec = val;
        }
    }

    const char *env_no_agent = getenv("LOCKFAST_NO_AGENT");
    if (env_no_agent && strcmp(env_no_agent, "1") == 0) {
        out_opts->no_agent = true;
    }
    out_opts->no_sandbox = lockfast_sandbox_disabled_by_env();

    const char *pos[8];
    size_t pos_count = 0;
    bool has_format_flag = false;
    bool has_thresh_flag = false;
    bool has_shares_flag = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            out_opts->show_help = true;
            return true;
        }
        if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            out_opts->show_version = true;
            return true;
        }
        if (strcmp(arg, "--vault") == 0 || strncmp(arg, "--vault=", 8) == 0) {
            const char *v = parse_str_flag_val(argc, argv, &i, "--vault", 8U);
            if (!v || v[0] == '\0') {
                fprintf(stderr, "Option --vault requires a non-empty path.\n");
                return false;
            }
            out_opts->vault_override = v;
        } else if (strcmp(arg, "--registry") == 0 || strncmp(arg, "--registry=", 11) == 0) {
            const char *rv = parse_str_flag_val(argc, argv, &i, "--registry", 11U);
            if (!rv || rv[0] == '\0') {
                fprintf(stderr, "Option --registry requires a non-empty path.\n");
                return false;
            }
            out_opts->registry_override = rv;
        } else if (strcmp(arg, "--to-vault") == 0 || strncmp(arg, "--to-vault=", 11) == 0) {
            out_opts->opt_to_vault = parse_str_flag_val(argc, argv, &i, "--to-vault", 11U);
            if (!out_opts->opt_to_vault || out_opts->opt_to_vault[0] == '\0') return false;
        } else if (strcmp(arg, "--namespace") == 0 || strncmp(arg, "--namespace=", 12) == 0) {
            out_opts->opt_namespace = parse_str_flag_val(argc, argv, &i, "--namespace", 12U);
            if (!out_opts->opt_namespace) return false;
        } else if (strcmp(arg, "--kind") == 0 || strncmp(arg, "--kind=", 7) == 0) {
            out_opts->opt_kind = parse_str_flag_val(argc, argv, &i, "--kind", 7U);
            if (!out_opts->opt_kind) return false;
        } else if (strcmp(arg, "--vaults") == 0 || strncmp(arg, "--vaults=", 9) == 0) {
            out_opts->opt_vaults = parse_str_flag_val(argc, argv, &i, "--vaults", 9U);
            if (!out_opts->opt_vaults) return false;
        } else if (strcmp(arg, "--reassign") == 0 || strncmp(arg, "--reassign=", 11) == 0) {
            out_opts->opt_reassign = parse_str_flag_val(argc, argv, &i, "--reassign", 11U);
            if (!out_opts->opt_reassign) return false;
        } else if (strcmp(arg, "--delete-file") == 0) {
            out_opts->opt_delete_file = true;
        } else if (strcmp(arg, "--timeout") == 0 || strncmp(arg, "--timeout=", 10) == 0) {
            const char *tv = parse_str_flag_val(argc, argv, &i, "--timeout", 10U);
            int val = 0;
            if (!tv || !vault_parse_nonneg_int(tv, MAX_IDLE_TIMEOUT_SEC, &val)) {
                fprintf(stderr, "Option --timeout requires an integer between 0 and %d.\n",
                        MAX_IDLE_TIMEOUT_SEC);
                return false;
            }
            g_idle_timeout_sec = val;
        } else if (strcmp(arg, "--threshold") == 0 || strncmp(arg, "--threshold=", 12) == 0) {
            const char *tval = parse_str_flag_val(argc, argv, &i, "--threshold", 12U);
            int val = 0;
            if (!tval || !vault_parse_nonneg_int(tval, (int)SSS_MAX_SHARES, &val) || val < 1) {
                fprintf(stderr, "Option --threshold requires an integer between 1 and %u.\n",
                        SSS_MAX_SHARES);
                return false;
            }
            out_opts->em_threshold = val;
            has_thresh_flag = true;
        } else if (strcmp(arg, "--shares") == 0 || strncmp(arg, "--shares=", 9) == 0) {
            const char *sval = parse_str_flag_val(argc, argv, &i, "--shares", 9U);
            int val = 0;
            if (!sval || !vault_parse_nonneg_int(sval, (int)SSS_MAX_SHARES, &val) || val < 1) {
                fprintf(stderr, "Option --shares requires an integer between 1 and %u.\n",
                        SSS_MAX_SHARES);
                return false;
            }
            out_opts->em_shares = val;
            has_shares_flag = true;
        } else if (strcmp(arg, "--label") == 0 || strncmp(arg, "--label=", 8) == 0) {
            const char *lval = parse_str_flag_val(argc, argv, &i, "--label", 8U);
            if (!lval || lval[0] == '\0' || strlen(lval) >= DB_KEYSLOT_LABEL_MAX) {
                fprintf(stderr, "Option --label must be 1..%u bytes.\n", DB_KEYSLOT_LABEL_MAX - 1U);
                return false;
            }
            out_opts->em_label = lval;
        } else if (strcmp(arg, "--rotate-dek") == 0) {
            out_opts->em_rotate_dek = true;
        } else if (strcmp(arg, "--reveal") == 0) {
            out_opts->reveal = true;
        } else if (strcmp(arg, "--json") == 0) {
            out_opts->json_out = true;
        } else if (strcmp(arg, "--no-agent") == 0) {
            out_opts->no_agent = true;
        } else if (strcmp(arg, "--no-sandbox") == 0) {
            out_opts->no_sandbox = true;
        } else if (strcmp(arg, "--generate") == 0) {
            out_opts->opt_gen_pass = true;
        } else if (strcmp(arg, "--clear-password") == 0) {
            out_opts->opt_clear_pass = true;
        } else if (strcmp(arg, "--clear-totp") == 0) {
            out_opts->opt_clear_totp = true;
        } else if (strcmp(arg, "--favorite") == 0) {
            out_opts->opt_fav_set = true;
            out_opts->opt_fav_val = true;
        } else if (strcmp(arg, "--no-favorite") == 0) {
            out_opts->opt_fav_set = true;
            out_opts->opt_fav_val = false;
        } else if (strcmp(arg, "--archived") == 0) {
            out_opts->opt_arch_set = true;
            out_opts->opt_arch_val = true;
        } else if (strcmp(arg, "--yes") == 0) {
            out_opts->opt_yes = true;
        } else if (strcmp(arg, "--title") == 0 || strncmp(arg, "--title=", 8) == 0) {
            out_opts->opt_title = parse_str_flag_val(argc, argv, &i, "--title", 8U);
            if (!out_opts->opt_title) return false;
        } else if (strcmp(arg, "--username") == 0 || strncmp(arg, "--username=", 11) == 0) {
            out_opts->opt_user = parse_str_flag_val(argc, argv, &i, "--username", 11U);
            if (!out_opts->opt_user) return false;
        } else if (strcmp(arg, "--url") == 0 || strncmp(arg, "--url=", 6) == 0) {
            out_opts->opt_url = parse_str_flag_val(argc, argv, &i, "--url", 6U);
            if (!out_opts->opt_url) return false;
        } else if (strcmp(arg, "--folder") == 0 || strncmp(arg, "--folder=", 9) == 0) {
            out_opts->opt_folder = parse_str_flag_val(argc, argv, &i, "--folder", 9U);
            if (!out_opts->opt_folder) return false;
        } else if (strcmp(arg, "--collection") == 0 || strncmp(arg, "--collection=", 13) == 0) {
            out_opts->opt_collection = parse_str_flag_val(argc, argv, &i, "--collection", 13U);
            if (!out_opts->opt_collection) return false;
        } else if (strcmp(arg, "--password") == 0 || strncmp(arg, "--password=", 11) == 0) {
            out_opts->opt_password = parse_str_flag_val(argc, argv, &i, "--password", 11U);
            if (!out_opts->opt_password) return false;
        } else if (strcmp(arg, "--notes") == 0 || strncmp(arg, "--notes=", 8) == 0) {
            out_opts->opt_notes = parse_str_flag_val(argc, argv, &i, "--notes", 8U);
            if (!out_opts->opt_notes) return false;
        } else if (strcmp(arg, "--totp") == 0 || strncmp(arg, "--totp=", 7) == 0) {
            out_opts->opt_totp = parse_str_flag_val(argc, argv, &i, "--totp", 7U);
            if (!out_opts->opt_totp) return false;
        } else if (strcmp(arg, "--category") == 0 || strncmp(arg, "--category=", 11) == 0) {
            out_opts->opt_type = parse_str_flag_val(argc, argv, &i, "--category", 11U);
            if (!out_opts->opt_type) return false;
        } else if (strcmp(arg, "--type") == 0 || strncmp(arg, "--type=", 7) == 0) {
            out_opts->opt_type = parse_str_flag_val(argc, argv, &i, "--type", 7U);
            if (!out_opts->opt_type) return false;
        } else if (strcmp(arg, "--tags") == 0 || strncmp(arg, "--tags=", 7) == 0) {
            out_opts->opt_tags = parse_str_flag_val(argc, argv, &i, "--tags", 7U);
            if (!out_opts->opt_tags) return false;
        } else if (strcmp(arg, "--expected-rev") == 0 || strncmp(arg, "--expected-rev=", 15) == 0) {
            out_opts->opt_expected_rev = parse_str_flag_val(argc, argv, &i, "--expected-rev", 15U);
            if (!out_opts->opt_expected_rev) return false;
        } else if (strcmp(arg, "--backup") == 0 || strncmp(arg, "--backup=", 9) == 0) {
            out_opts->opt_backup = parse_str_flag_val(argc, argv, &i, "--backup", 9U);
            if (!out_opts->opt_backup) return false;
        } else if (strcmp(arg, "--format") == 0 || strncmp(arg, "--format=", 9) == 0) {
            const char *fval = parse_str_flag_val(argc, argv, &i, "--format", 9U);
            if (!fval) {
                fprintf(stderr, "Option --format requires 'lockfast', 'csv', 'bitwarden-json', 'bitwarden-enc-json', 'bitwarden-org-json', 'bitwarden-org-enc-json', 'proton-pgp-zip', 'proton-pgp', 'proton-zip', or 'proton-json'.\n");
                return false;
            }
            if (ascii_streq_ci(fval, "lockfast")) {
                out_opts->xfer_fmt = XFER_FMT_LOCKFAST;
            } else if (ascii_streq_ci(fval, "csv")) {
                out_opts->xfer_fmt = XFER_FMT_CSV;
            } else if (ascii_streq_ci(fval, "bitwarden-json") || ascii_streq_ci(fval, "bw-json")) {
                out_opts->xfer_fmt = XFER_FMT_BW_JSON;
            } else if (ascii_streq_ci(fval, "bitwarden-enc-json") || ascii_streq_ci(fval, "bw-enc-json")) {
                out_opts->xfer_fmt = XFER_FMT_BW_ENC_JSON;
            } else if (ascii_streq_ci(fval, "bitwarden-org-json") || ascii_streq_ci(fval, "bw-org-json")) {
                out_opts->xfer_fmt = XFER_FMT_BW_ORG_JSON;
            } else if (ascii_streq_ci(fval, "bitwarden-org-enc-json") || ascii_streq_ci(fval, "bw-org-enc-json")) {
                out_opts->xfer_fmt = XFER_FMT_BW_ORG_ENC_JSON;
            } else if (ascii_streq_ci(fval, "proton-pgp-zip") || ascii_streq_ci(fval, "proton-enc-zip")) {
                out_opts->xfer_fmt = XFER_FMT_PROTON_PGP_ZIP;
            } else if (ascii_streq_ci(fval, "proton-pgp")) {
                out_opts->xfer_fmt = XFER_FMT_PROTON_PGP;
            } else if (ascii_streq_ci(fval, "proton-zip")) {
                out_opts->xfer_fmt = XFER_FMT_PROTON_ZIP;
            } else if (ascii_streq_ci(fval, "proton-json")) {
                out_opts->xfer_fmt = XFER_FMT_PROTON_JSON;
            } else {
                fprintf(stderr,
                        "Invalid format '%s' (expected 'lockfast', 'csv', 'bitwarden-json', 'bitwarden-enc-json', 'bitwarden-org-json', 'bitwarden-org-enc-json', 'proton-pgp-zip', 'proton-pgp', 'proton-zip', or 'proton-json').\n",
                        fval);
                return false;
            }
            has_format_flag = true;
        } else if (arg[0] == '-') {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return false;
        } else {
            if (pos_count >= sizeof(pos) / sizeof(pos[0])) {
                fprintf(stderr, "Too many arguments.\n");
                return false;
            }
            pos[pos_count++] = arg;
        }
    }

    bool has_em_flags = has_thresh_flag || has_shares_flag ||
                        (out_opts->em_label != NULL) || out_opts->em_rotate_dek;

    if (pos_count == 0) {
        if (out_opts->reveal || out_opts->json_out || has_format_flag || has_em_flags) {
            fprintf(stderr, "Subcommand flags require a subcommand.\n");
            return false;
        }
        return true;
    }

    const char *sub = pos[0];
    if (strcmp(sub, "emergency") == 0) {
        out_opts->cmd = CMD_EMERGENCY;
        if (out_opts->reveal || has_format_flag || pos_count < 2U) {
            fprintf(stderr, "Usage: lockfast emergency <setup|status|revoke|recover> ...\n");
            return false;
        }
        const char *emsub = pos[1];
        if (strcmp(emsub, "setup") == 0) {
            out_opts->em_sub = EM_SUB_SETUP;
            if (pos_count != 2U || out_opts->em_rotate_dek) {
                fprintf(stderr, "Usage: lockfast emergency setup [--threshold M] [--shares N] [--label TEXT]\n");
                return false;
            }
            if (has_thresh_flag && !has_shares_flag && out_opts->em_threshold == 1) {
                out_opts->em_shares = 1;
            }
            bool valid_pair =
                (out_opts->em_threshold == 1 && out_opts->em_shares == 1) ||
                (out_opts->em_threshold >= (int)SSS_MIN_THRESHOLD &&
                 out_opts->em_threshold <= out_opts->em_shares &&
                 out_opts->em_shares <= (int)SSS_MAX_SHARES);
            if (!valid_pair) {
                fprintf(stderr,
                        "Emergency scheme must be 1-of-1 or M-of-N with %u <= M <= N <= %u.\n",
                        SSS_MIN_THRESHOLD,
                        SSS_MAX_SHARES);
                return false;
            }
        } else if (strcmp(emsub, "status") == 0) {
            out_opts->em_sub = EM_SUB_STATUS;
            if (pos_count != 2U || has_em_flags) {
                fprintf(stderr, "Usage: lockfast emergency status\n");
                return false;
            }
        } else if (strcmp(emsub, "revoke") == 0) {
            out_opts->em_sub = EM_SUB_REVOKE;
            if (pos_count != 3U || has_thresh_flag || has_shares_flag || out_opts->em_label != NULL ||
                !vault_parse_entry_id(pos[2], &out_opts->em_slot_id)) {
                fprintf(stderr, "Usage: lockfast emergency revoke <slot_id> [--rotate-dek]\n");
                return false;
            }
        } else if (strcmp(emsub, "recover") == 0) {
            out_opts->em_sub = EM_SUB_RECOVER;
            if (pos_count != 2U || has_em_flags) {
                fprintf(stderr, "Usage: lockfast emergency recover\n");
                return false;
            }
        } else {
            fprintf(stderr, "Unknown emergency subcommand: %s\n", emsub);
            return false;
        }
        return true;
    }

    if (has_em_flags) {
        fprintf(stderr, "Flags --threshold/--shares/--label/--rotate-dek require 'emergency'.\n");
        return false;
    }

    if (strcmp(sub, "schema") == 0) {
        out_opts->cmd = CMD_SCHEMA;
        if (has_format_flag || pos_count != 1U) {
            fprintf(stderr, "Usage: lockfast schema [--json]\n");
            return false;
        }
    } else if (strcmp(sub, "gen") == 0) {
        out_opts->cmd = CMD_GEN;
        if (has_format_flag || pos_count > 2U) {
            fprintf(stderr, "Usage: lockfast gen [length] [--reveal] [--json]\n");
            return false;
        }
        if (pos_count == 2U) {
            int len = 0;
            if (!vault_parse_nonneg_int(pos[1], GEN_PASS_MAX, &len) || len < GEN_PASS_MIN) {
                fprintf(stderr, "Password length must be between %d and %d.\n",
                        GEN_PASS_MIN, GEN_PASS_MAX);
                return false;
            }
            out_opts->gen_len = len;
        }
    } else if (strcmp(sub, "list") == 0) {
        out_opts->cmd = CMD_LIST;
        if (has_format_flag || pos_count > 2U) {
            fprintf(stderr, "Usage: lockfast list [query] [--json]\n");
            return false;
        }
        out_opts->target = (pos_count == 2U && pos[1][0] != '\0') ? pos[1] : NULL;
    } else if (strcmp(sub, "get") == 0 || strcmp(sub, "totp") == 0) {
        out_opts->cmd = (strcmp(sub, "get") == 0) ? CMD_GET : CMD_TOTP;
        if (has_format_flag || pos_count != 2U || pos[1][0] == '\0') {
            fprintf(stderr, "Usage: lockfast %s <id|uuid|query> [--reveal] [--json]\n", sub);
            return false;
        }
        out_opts->target = pos[1];
    } else if (strcmp(sub, "add") == 0) {
        out_opts->cmd = CMD_ADD;
        if (has_format_flag || pos_count > 1U) {
            fprintf(stderr, "Usage: lockfast add --title <TITLE> [FIELDS] [--json]\n");
            return false;
        }
    } else if (strcmp(sub, "edit") == 0) {
        out_opts->cmd = CMD_EDIT;
        if (has_format_flag || pos_count != 2U || pos[1][0] == '\0') {
            fprintf(stderr, "Usage: lockfast edit <id|uuid|query> [FIELDS] [--expected-rev REV] [--json]\n");
            return false;
        }
        out_opts->target = pos[1];
    } else if (strcmp(sub, "item") == 0) {
        out_opts->cmd = CMD_ITEM;
        if (has_format_flag || pos_count != 3U || pos[1][0] == '\0' || pos[2][0] == '\0') {
            fprintf(stderr, "Usage: lockfast item <id|uuid|query> <archive|unarchive|trash|restore|delete> [--expected-rev REV] [--yes] [--json]\n");
            return false;
        }
        out_opts->target = pos[1];
        out_opts->item_action = pos[2];
    } else if (strcmp(sub, "migrate") == 0) {
        out_opts->cmd = CMD_MIGRATE;
        if (has_format_flag || pos_count != 1U) {
            fprintf(stderr, "Usage: lockfast migrate [--backup PATH] [--json]\n");
            return false;
        }
    } else if (strcmp(sub, "export") == 0) {
        out_opts->cmd = CMD_EXPORT;
        if (out_opts->reveal || out_opts->xfer_fmt == XFER_FMT_CSV ||
            pos_count != 2U || pos[1][0] == '\0') {
            fprintf(stderr, "Usage: lockfast export <file> [--format lockfast|bitwarden-json|bitwarden-enc-json|bitwarden-org-json|bitwarden-org-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]\n");
            return false;
        }
        out_opts->target = pos[1];
    } else if (strcmp(sub, "import") == 0) {
        out_opts->cmd = CMD_IMPORT;
        if (out_opts->reveal || pos_count != 2U || pos[1][0] == '\0') {
            fprintf(stderr, "Usage: lockfast import <file> [--format lockfast|csv|bitwarden-json|bitwarden-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]\n");
            return false;
        }
        out_opts->target = pos[1];
    } else if (strcmp(sub, "agent") == 0) {
        out_opts->cmd = CMD_AGENT;
        if (out_opts->reveal || has_format_flag || pos_count > 2U) {
            fprintf(stderr, "Usage: lockfast agent [status|lock|stop]\n");
            return false;
        }
        if (pos_count == 1U || strcmp(pos[1], "status") == 0) {
            out_opts->agent_sub = AGENT_SUB_STATUS;
        } else if (strcmp(pos[1], "lock") == 0) {
            out_opts->agent_sub = AGENT_SUB_LOCK;
        } else if (strcmp(pos[1], "stop") == 0) {
            out_opts->agent_sub = AGENT_SUB_STOP;
        } else {
            fprintf(stderr, "Usage: lockfast agent [status|lock|stop]\n");
            return false;
        }
    } else if (strcmp(sub, "vault") == 0) {
        out_opts->cmd = CMD_VAULT;
        if (pos_count < 2U) {
            fprintf(stderr, "Usage: lockfast vault <list|enroll|create|rename|remove> ...\n");
            return false;
        }
        const char *vsub = pos[1];
        if (strcmp(vsub, "list") == 0 && pos_count == 2U) {
            out_opts->p4_sub = P4_VAULT_LIST;
        } else if (strcmp(vsub, "enroll") == 0 && pos_count == 3U) {
            out_opts->p4_sub = P4_VAULT_ENROLL;
            out_opts->target = pos[2];
        } else if (strcmp(vsub, "create") == 0 && pos_count == 3U) {
            out_opts->p4_sub = P4_VAULT_CREATE;
            out_opts->target = pos[2];
        } else if (strcmp(vsub, "rename") == 0 && pos_count == 4U) {
            out_opts->p4_sub = P4_VAULT_RENAME;
            out_opts->target = pos[2];
            out_opts->extra_arg = pos[3];
        } else if (strcmp(vsub, "remove") == 0 && pos_count == 3U) {
            out_opts->p4_sub = P4_VAULT_REMOVE;
            out_opts->target = pos[2];
        } else {
            fprintf(stderr, "Usage: lockfast vault <list|enroll|create|rename|remove> ...\n");
            return false;
        }
    } else if (strcmp(sub, "namespace") == 0) {
        out_opts->cmd = CMD_NAMESPACE;
        if (pos_count < 2U) {
            fprintf(stderr, "Usage: lockfast namespace <list|create|rename|delete> ...\n");
            return false;
        }
        const char *nsub = pos[1];
        if (strcmp(nsub, "list") == 0 && pos_count == 2U) {
            out_opts->p4_sub = P4_NS_LIST;
        } else if (strcmp(nsub, "create") == 0 && pos_count == 3U) {
            out_opts->p4_sub = P4_NS_CREATE;
            out_opts->target = pos[2];
        } else if (strcmp(nsub, "rename") == 0 && pos_count == 4U) {
            out_opts->p4_sub = P4_NS_RENAME;
            out_opts->target = pos[2];
            out_opts->extra_arg = pos[3];
        } else if (strcmp(nsub, "delete") == 0 && pos_count == 3U) {
            out_opts->p4_sub = P4_NS_DELETE;
            out_opts->target = pos[2];
        } else {
            fprintf(stderr, "Usage: lockfast namespace <list|create|rename|delete> ...\n");
            return false;
        }
    } else if (strcmp(sub, "collection") == 0) {
        out_opts->cmd = CMD_COLLECTION;
        if (pos_count < 2U) {
            fprintf(stderr, "Usage: lockfast collection <list|save|delete> ...\n");
            return false;
        }
        const char *csub = pos[1];
        if (strcmp(csub, "list") == 0 && pos_count == 2U) {
            out_opts->p4_sub = P4_COLL_LIST;
        } else if (strcmp(csub, "save") == 0 && pos_count == 3U && out_opts->opt_vaults) {
            out_opts->p4_sub = P4_COLL_SAVE;
            out_opts->target = pos[2];
        } else if (strcmp(csub, "delete") == 0 && pos_count == 3U) {
            out_opts->p4_sub = P4_COLL_DELETE;
            out_opts->target = pos[2];
        } else {
            fprintf(stderr, "Usage: lockfast collection <list|save|delete> ...\n");
            return false;
        }
    } else if (strcmp(sub, "copy") == 0 || strcmp(sub, "move") == 0) {
        out_opts->cmd = (strcmp(sub, "copy") == 0) ? CMD_COPY : CMD_MOVE;
        if (pos_count != 2U || !out_opts->opt_to_vault || out_opts->opt_to_vault[0] == '\0') {
            fprintf(stderr, "Usage: lockfast %s <id|uuid> --to-vault <path|uuid> [--json]\n", sub);
            return false;
        }
        out_opts->target = pos[1];
    } else {
        fprintf(stderr, "Unknown subcommand: %s\n", sub);
        return false;
    }

    return true;
}

static int cli_print_service_err(bool json_out, ServiceStatus svc_st, const char *err_msg) {
    const char *msg = (err_msg && err_msg[0] != '\0') ? err_msg : "Operation failed";
    if (json_out) {
        fputs("{\"ok\":false,\"code\":", stdout);
        bj_fprint_json_str(stdout, service_status_code_str(svc_st));
        printf(",\"status\":%d,\"error\":", (int)svc_st);
        bj_fprint_json_str(stdout, msg);
        fputs("}\n", stdout);
        fflush(stdout);
    } else {
        fprintf(stderr, "Error (%s): %s\n", service_status_code_str(svc_st), msg);
    }
    return (int)svc_st;
}

static bool cli_build_meta_patch(const CliOptions *opts,
                                 BjBuf *out_buf,
                                 bool *out_has_patch,
                                 char *err_buf,
                                 size_t err_cap) {
    *out_has_patch = false;
    if (!opts->opt_type && !opts->opt_tags && !opts->opt_fav_set && !opts->opt_arch_set) {
        return true;
    }
    memset(out_buf, 0, sizeof(*out_buf));
    if (!bj_buf_ch(out_buf, '{')) {
        snprintf(err_buf, err_cap, "Out of memory serializing metadata");
        return false;
    }
    bool first = true;

    if (opts->opt_type) {
        const char *norm = model_category_normalize(opts->opt_type);
        if (!norm) {
            bj_buf_free(out_buf);
            snprintf(err_buf, err_cap, "Unsupported category: %s", opts->opt_type);
            return false;
        }
        if (!bj_buf_cstr(out_buf, "\"itemType\":") || !bj_buf_json_str(out_buf, norm)) {
            bj_buf_free(out_buf);
            return false;
        }
        first = false;
    }
    if (opts->opt_fav_set) {
        if ((!first && !bj_buf_ch(out_buf, ',')) ||
            !bj_buf_fmt(out_buf, "\"favorite\":%s", opts->opt_fav_val ? "true" : "false")) {
            bj_buf_free(out_buf);
            return false;
        }
        first = false;
    }
    if (opts->opt_arch_set) {
        if ((!first && !bj_buf_ch(out_buf, ',')) ||
            !bj_buf_fmt(out_buf, "\"archived\":%s", opts->opt_arch_val ? "true" : "false")) {
            bj_buf_free(out_buf);
            return false;
        }
        first = false;
    }
    if (opts->opt_tags) {
        if ((!first && !bj_buf_ch(out_buf, ',')) || !bj_buf_cstr(out_buf, "\"tags\":[")) {
            bj_buf_free(out_buf);
            return false;
        }
        const char *p = opts->opt_tags;
        bool first_tag = true;
        while (*p != '\0') {
            while (*p == ',' || *p == ' ' || *p == '\t') p++;
            if (*p == '\0') break;
            const char *start = p;
            while (*p != '\0' && *p != ',') p++;
            size_t tlen = (size_t)(p - start);
            while (tlen > 0U && (start[tlen - 1U] == ' ' || start[tlen - 1U] == '\t')) tlen--;
            if (tlen > MODEL_TAG_MAX) {
                bj_buf_free(out_buf);
                snprintf(err_buf, err_cap, "Tag exceeds %u bytes", MODEL_TAG_MAX);
                return false;
            }
            if (tlen > 0U) {
                char tag_tmp[MODEL_TAG_MAX + 1U];
                memcpy(tag_tmp, start, tlen);
                tag_tmp[tlen] = '\0';
                if ((!first_tag && !bj_buf_ch(out_buf, ',')) || !bj_buf_json_str(out_buf, tag_tmp)) {
                    bj_buf_free(out_buf);
                    return false;
                }
                first_tag = false;
            }
        }
        if (!bj_buf_ch(out_buf, ']')) {
            bj_buf_free(out_buf);
            return false;
        }
    }
    if (!bj_buf_ch(out_buf, '}')) {
        bj_buf_free(out_buf);
        return false;
    }
    *out_has_patch = true;
    return true;
}

static void cli_emit_ext_array_or_empty(const char *ext_meta, const char *key) {
    if (ext_meta) {
        const char *val = NULL;
        size_t vl = 0U;
        if (bjson_member(ext_meta, strlen(ext_meta), key, &val, &vl) && vl >= 2U && val[0] == '[') {
            fwrite(val, 1U, vl, stdout);
            return;
        }
    }
    fputs("[]", stdout);
}

static void cli_emit_sections_json(const char *ext_sec, bool reveal) {
    fputs("[", stdout);
    if (!ext_sec) {
        fputs("]", stdout);
        return;
    }
    const char *secs = NULL;
    size_t sl = 0U;
    if (!bjson_member(ext_sec, strlen(ext_sec), "sections", &secs, &sl) || sl < 2U || secs[0] != '[') {
        fputs("]", stdout);
        return;
    }
    for (size_t s = 0U; s < MODEL_SECTIONS_MAX; s++) {
        const char *sec_el = NULL;
        size_t sec_l = 0U;
        if (!bjson_arr_get(secs, sl, s, &sec_el, &sec_l)) break;
        if (s > 0U) putchar(',');
        const char *tp = NULL, *flds = NULL;
        size_t tl = 0U, fl = 0U;
        char *title = bjson_member(sec_el, sec_l, "title", &tp, &tl) ? bjson_unquote_alloc(tp, tl) : NULL;
        fputs("{\"title\":", stdout);
        bj_fprint_json_str(stdout, title ? title : "Details");
        if (title) { crypto_wipe(title, strlen(title)); free(title); }
        fputs(",\"fields\":[", stdout);

        if (bjson_member(sec_el, sec_l, "fields", &flds, &fl)) {
            for (size_t f = 0U; f < MODEL_FIELDS_PER_SEC_MAX; f++) {
                const char *fel = NULL, *idp = NULL, *lp = NULL, *ftp = NULL, *vp = NULL;
                size_t fell = 0U, idl = 0U, ll = 0U, ftl = 0U, vl = 0U;
                if (!bjson_arr_get(flds, fl, f, &fel, &fell)) break;
                if (f > 0U) putchar(',');
                char *fid = bjson_member(fel, fell, "id", &idp, &idl) ? bjson_unquote_alloc(idp, idl) : NULL;
                char *flbl = bjson_member(fel, fell, "label", &lp, &ll) ? bjson_unquote_alloc(lp, ll) : NULL;
                char *ftype = bjson_member(fel, fell, "type", &ftp, &ftl) ? bjson_unquote_alloc(ftp, ftl) : NULL;
                char *fval = bjson_member(fel, fell, "value", &vp, &vl) ? bjson_unquote_alloc(vp, vl) : NULL;
                const char *ft = (ftype && ftype[0] != '\0') ? ftype : "text";
                bool is_secret = (strcmp(ft, "concealed") == 0 || strcmp(ft, "totp") == 0 || strcmp(ft, "sshKey") == 0);
                fputs("{\"id\":", stdout);
                bj_fprint_json_str(stdout, fid ? fid : "");
                fputs(",\"label\":", stdout);
                bj_fprint_json_str(stdout, flbl ? flbl : "Field");
                fputs(",\"type\":", stdout);
                bj_fprint_json_str(stdout, ft);
                if (is_secret && !reveal) {
                    printf(",\"masked\":true,\"valueLen\":%zu}", fval ? strlen(fval) : 0U);
                } else {
                    fputs(",\"masked\":false,\"value\":", stdout);
                    bj_fprint_json_str(stdout, fval ? fval : "");
                    putchar('}');
                }
                if (fid) { crypto_wipe(fid, strlen(fid)); free(fid); }
                if (flbl) { crypto_wipe(flbl, strlen(flbl)); free(flbl); }
                if (ftype) { crypto_wipe(ftype, strlen(ftype)); free(ftype); }
                if (fval) { crypto_wipe(fval, strlen(fval)); free(fval); }
            }
        }
        fputs("]}", stdout);
    }
    putchar(']');
}

static void cli_emit_summary_json(const ServiceItemSummary *it) {
    printf("{\"id\":%" PRId64 ",\"uuid\":", it->base.id);
    bj_fprint_json_str(stdout, it->uuid_hex);
    fputs(",\"title\":", stdout);
    bj_fprint_json_str(stdout, it->base.title);
    fputs(",\"username\":", stdout);
    bj_fprint_json_str(stdout, it->base.username);
    fputs(",\"url\":", stdout);
    bj_fprint_json_str(stdout, it->base.url);
    fputs(",\"folder\":", stdout);
    bj_fprint_json_str(stdout, it->base.folder);
    fputs(",\"collection\":", stdout);
    bj_fprint_json_str(stdout, it->base.collection);
    fputs(",\"revision\":", stdout);
    bj_fprint_json_str(stdout, it->revision);
    fputs(",\"createdAt\":", stdout);
    bj_fprint_json_str(stdout, it->created_at);
    fputs(",\"itemType\":", stdout);
    bj_fprint_json_str(stdout, it->meta.id);
    printf(",\"favorite\":%s,\"archived\":%s,\"trashedAt\":%" PRId64 ",\"updatedAt\":%" PRId64
           ",\"hasTotp\":%s,\"hasPasskey\":%s,\"tags\":",
           it->meta.favorite ? "true" : "false",
           it->meta.archived ? "true" : "false",
           it->meta.trashed_at,
           it->meta.updated_at,
           it->has_totp ? "true" : "false",
           it->has_passkey ? "true" : "false");
    cli_emit_ext_array_or_empty(it->ext_meta_json, "tags");
    fputs(",\"extraUrls\":", stdout);
    cli_emit_ext_array_or_empty(it->ext_meta_json, "extraUrls");
    putchar('}');
}

static void cli_emit_detail_json(const ServiceItemDetail *d, bool reveal) {
    uint32_t ent = 0U, score = 0U;
    const char *tier = "empty";
    model_eval_password_strength(d->entry.password, &ent, &score, &tier);

    printf("{\"ok\":true,\"item\":{\"id\":%" PRId64 ",\"uuid\":", d->entry.id);
    bj_fprint_json_str(stdout, d->uuid_hex);
    fputs(",\"title\":", stdout);
    bj_fprint_json_str(stdout, d->entry.title);
    fputs(",\"username\":", stdout);
    bj_fprint_json_str(stdout, d->entry.username);
    fputs(",\"url\":", stdout);
    bj_fprint_json_str(stdout, d->entry.url);
    fputs(",\"folder\":", stdout);
    bj_fprint_json_str(stdout, d->entry.folder);
    fputs(",\"collection\":", stdout);
    bj_fprint_json_str(stdout, d->entry.collection);
    fputs(",\"revision\":", stdout);
    bj_fprint_json_str(stdout, d->revision);
    fputs(",\"createdAt\":", stdout);
    bj_fprint_json_str(stdout, d->created_at);
    fputs(",\"itemType\":", stdout);
    bj_fprint_json_str(stdout, d->meta.id);
    printf(",\"favorite\":%s,\"archived\":%s,\"trashedAt\":%" PRId64 ",\"updatedAt\":%" PRId64,
           d->meta.favorite ? "true" : "false",
           d->meta.archived ? "true" : "false",
           d->meta.trashed_at,
           d->meta.updated_at);
    printf(",\"hasPassword\":%s,\"passwordLen\":%zu,\"entropyBits\":%u,\"strengthScore\":%u,\"strengthTier\":",
           d->entry.password[0] != '\0' ? "true" : "false",
           strlen(d->entry.password),
           ent,
           score);
    bj_fprint_json_str(stdout, tier);
    printf(",\"hasNotes\":%s,\"hasTotp\":%s,\"hasPasskey\":%s",
           d->entry.notes[0] != '\0' ? "true" : "false",
           d->entry.totp[0] != '\0' ? "true" : "false",
           d->entry.passkey.present ? "true" : "false");
    fputs(",\"tags\":", stdout);
    cli_emit_ext_array_or_empty(d->ext_meta_json, "tags");
    fputs(",\"extraUrls\":", stdout);
    cli_emit_ext_array_or_empty(d->ext_meta_json, "extraUrls");
    fputs(",\"sections\":", stdout);
    cli_emit_sections_json(d->ext_sec_json, reveal);

    if (reveal) {
        char *ln = d->ext_sec_json ? bjson_get_str_alloc(d->ext_sec_json, "longNotes") : NULL;
        fputs(",\"password\":", stdout);
        bj_fprint_json_str(stdout, d->entry.password);
        fputs(",\"notes\":", stdout);
        bj_fprint_json_str(stdout, (ln && ln[0] != '\0') ? ln : d->entry.notes);
        fputs(",\"totp\":", stdout);
        bj_fprint_json_str(stdout, d->entry.totp);
        if (ln) { crypto_wipe(ln, strlen(ln)); free(ln); }
    }
    fputs("}}\n", stdout);
    fflush(stdout);
}

static int run_cmd_agent(const CliOptions *opts) {
    if (opts->no_agent) {
        fprintf(stderr, "Agent communication disabled (--no-agent / LOCKFAST_NO_AGENT=1).\n");
        return 1;
    }

    char sock_path[108];
    if (!agent_default_socket_path(sock_path, sizeof(sock_path))) {
        fprintf(stderr,
                "Error: cannot resolve agent socket path (ensure XDG_RUNTIME_DIR is set or set LOCKFAST_AGENT_SOCK).\n");
        return 1;
    }

    if (opts->agent_sub == AGENT_SUB_STATUS) {
        AgentStatusInfo info;
        if (!agent_ping(sock_path, &info)) {
            fprintf(stderr, "lockfast-agent is not running.\n");
            return 1;
        }
        printf("lockfast-agent running (PID %u): cached_vaults=%u max_slots=%u idle_timeout=%us max_ttl=%us\n",
               info.daemon_pid, info.cached_count, info.max_slots, info.idle_timeout_sec, info.max_ttl_sec);
        return 0;
    }
    if (opts->agent_sub == AGENT_SUB_LOCK) {
        if (!agent_lock_all(sock_path)) {
            fprintf(stderr, "Failed to lock lockfast-agent (is it running?).\n");
            return 1;
        }
        printf("All cached vault keys wiped.\n");
        return 0;
    }
    if (!agent_shutdown(sock_path)) {
        fprintf(stderr, "Failed to stop lockfast-agent (is it running?).\n");
        return 1;
    }
    printf("lockfast-agent stopped.\n");
    return 0;
}

static bool unlock_existing_vault(LockfastSession *session,
                                  char *pass1,
                                  char *opt_keep_pw,
                                  int *out_exit_code);

static bool cli_resolve_registry_path(const CliOptions *opts, char *out_path, size_t cap) {
    if (opts && opts->registry_override && opts->registry_override[0] != '\0') {
        int n = snprintf(out_path, cap, "%s", opts->registry_override);
        return n > 0 && (size_t)n < cap;
    }
    const char *env_reg = getenv("LOCKFAST_REGISTRY");
    if (env_reg && env_reg[0] != '\0') {
        int n = snprintf(out_path, cap, "%s", env_reg);
        return n > 0 && (size_t)n < cap;
    }
    return registry_default_path(out_path, cap);
}

static bool cli_write_vault_display_name(LockfastSession *sess,
                                         const char *uuid_str,
                                         const char *display_name) {
    if (!sess || !sess->unlocked || !sess->db || !display_name || display_name[0] == '\0') return false;
    if (!model_validate_single_line(display_name, "Vault name", REGISTRY_NAME_MAX - 1U, false, NULL, 0U)) {
        return false;
    }
    char *existing = NULL;
    bool present = false;
    (void)db_ext_get_vault_meta(sess->db, sess->dek, &existing, &present);

    BjBuf patch = {0};
    bool ok = bj_buf_cstr(&patch, "{\"displayName\":") &&
              bj_buf_json_str(&patch, display_name) &&
              bj_buf_ch(&patch, '}');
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

    uint8_t u16[16];
    const uint8_t *use_u = NULL;
    if (uuid_str && model_uuid_parse(uuid_str, u16)) {
        use_u = u16;
    }
    bool saved = db_ext_set_vault_meta_with_uuid(sess->db, sess->dek, use_u, DB_EXT_SCHEMA_V4, merged);
    crypto_wipe(u16, sizeof(u16));
    crypto_wipe(merged, strlen(merged));
    free(merged);
    return saved;
}

static const RegistryVault *cli_find_vault_by_id_or_path(const RegistryState *reg, const char *id_or_path) {
    if (!reg || !id_or_path || id_or_path[0] == '\0') return NULL;
    const RegistryVault *by_u = registry_find_vault_by_uuid(reg, id_or_path);
    if (by_u) return by_u;
    char canon[REGISTRY_PATH_MAX];
    if (registry_canonical_path(id_or_path, canon, sizeof(canon), NULL, 0U)) {
        const RegistryVault *by_c = registry_find_vault_by_path(reg, canon);
        if (by_c) return by_c;
    }
    return registry_find_vault_by_path(reg, id_or_path);
}

static int run_cmd_p4_registry(const CliOptions *opts) {
    char reg_path[REGISTRY_PATH_MAX];
    if (!cli_resolve_registry_path(opts, reg_path, sizeof(reg_path))) {
        return cli_print_service_err(opts->json_out, SVC_ERR, "Cannot resolve vault registry path");
    }

    char reg_dir[4096] = {0};
    char v_dir[4096] = {0};
    char sock_path[108];
    char sock_dir[128] = {0};
    bool use_agent = (!opts->no_agent && agent_default_socket_path(sock_path, sizeof(sock_path)));

    char target_vault_path[REGISTRY_PATH_MAX];
    target_vault_path[0] = '\0';
    if (opts->p4_sub == P4_VAULT_CREATE && opts->target) {
        if (strchr(opts->target, '/') != NULL) {
            snprintf(target_vault_path, sizeof(target_vault_path), "%s", opts->target);
        } else {
            char def_vp[4096] = {0};
            const char *base_src = reg_path;
            if (!opts->registry_override && !getenv("LOCKFAST_REGISTRY") &&
                db_default_vault_path(def_vp, sizeof(def_vp))) {
                base_src = def_vp;
            }
            char bdir[4096];
            if (!lockfast_sandbox_parent_dir(base_src, bdir, sizeof(bdir))) {
                return cli_print_service_err(opts->json_out, SVC_ERR, "Cannot determine vault directory");
            }
            size_t tlen = strlen(opts->target);
            bool has_ext = (tlen >= 3U && strcmp(opts->target + tlen - 3U, ".db") == 0);
            bool safe_slug = true;
            for (size_t i = 0U; i < tlen; i++) {
                unsigned char c = (unsigned char)opts->target[i];
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) {
                    safe_slug = false;
                    break;
                }
            }
            int wn = 0;
            if (safe_slug && tlen > 0U && tlen <= 60U) {
                wn = snprintf(target_vault_path, sizeof(target_vault_path),
                              has_ext ? "%s/%s" : "%s/%s.db", bdir, opts->target);
            } else {
                uint32_t rnd = randombytes_random();
                wn = snprintf(target_vault_path, sizeof(target_vault_path),
                              "%s/vault-%08" PRIx32 ".db", bdir, rnd);
            }
            if (wn <= 0 || (size_t)wn >= sizeof(target_vault_path)) {
                return cli_print_service_err(opts->json_out, SVC_INVALID, "Vault path too long");
            }
        }
    } else if (opts->p4_sub == P4_VAULT_ENROLL && opts->target) {
        snprintf(target_vault_path, sizeof(target_vault_path), "%s", opts->target);
    }

    if (!opts->no_sandbox) {
        (void)lockfast_sandbox_parent_dir(reg_path, reg_dir, sizeof(reg_dir));
        if (target_vault_path[0] != '\0') {
            (void)lockfast_sandbox_parent_dir(target_vault_path, v_dir, sizeof(v_dir));
        } else if (opts->target && strchr(opts->target, '/') != NULL) {
            (void)lockfast_sandbox_parent_dir(opts->target, v_dir, sizeof(v_dir));
        }
        const char *sdir = (use_agent && lockfast_sandbox_parent_dir(sock_path, sock_dir, sizeof(sock_dir)))
                               ? sock_dir : NULL;
        const char *rw[2] = {reg_dir[0] ? reg_dir : NULL,
                             (v_dir[0] && strcmp(v_dir, reg_dir) != 0) ? v_dir : NULL};
        if (lockfast_sandbox_apply_client_multi(rw, 2U, sdir, NULL) == SANDBOX_ERROR) {
            return cli_print_service_err(opts->json_out, SVC_ERR, "Failed to apply Landlock sandbox");
        }
    }

    RegistryState reg;
    memset(&reg, 0, sizeof(reg));
    bool created_reg = false;
    char err_buf[256] = {0};
    RegistryStatus rst = registry_load_or_init(reg_path, &reg, &created_reg, err_buf, sizeof(err_buf));
    if (rst != REGISTRY_STATUS_OK) {
        return cli_print_service_err(opts->json_out, SVC_ERR,
                                     err_buf[0] ? err_buf : "Vault registry is corrupt or unreadable");
    }

    int rc = 0;
    if (opts->p4_sub == P4_VAULT_LIST) {
        if (opts->json_out) {
            fputs("{\"ok\":true,\"vaults\":[", stdout);
            for (size_t i = 0U; i < reg.vault_count; i++) {
                if (i > 0U) putchar(',');
                const char *bn = strrchr(reg.vaults[i].path, '/');
                bn = bn ? (bn + 1) : reg.vaults[i].path;
                fputs("{\"uuid\":", stdout);
                bj_fprint_json_str(stdout, reg.vaults[i].uuid);
                fputs(",\"namespaceId\":", stdout);
                bj_fprint_json_str(stdout, reg.vaults[i].namespace_id);
                fputs(",\"filename\":", stdout);
                bj_fprint_json_str(stdout, bn);
                fputs(",\"path\":", stdout);
                bj_fprint_json_str(stdout, reg.vaults[i].path);
                printf(",\"enrolledAt\":%" PRId64 "}", reg.vaults[i].enrolled_at);
            }
            fputs("]}\n", stdout);
            fflush(stdout);
        } else {
            printf("Enrolled vaults (%zu):\n", reg.vault_count);
            for (size_t i = 0U; i < reg.vault_count; i++) {
                printf("  %s  ns=%s  path=%s\n",
                       reg.vaults[i].uuid, reg.vaults[i].namespace_id, reg.vaults[i].path);
            }
        }
    } else if (opts->p4_sub == P4_VAULT_CREATE) {
        struct stat st_chk;
        if (lstat(target_vault_path, &st_chk) == 0) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, "Target vault file already exists");
            goto done;
        }
        char *pw1 = sodium_malloc(MAX_PASS_LEN);
        char *pw2 = sodium_malloc(MAX_PASS_LEN);
        if (!pw1 || !pw2) {
            free_secret(pw2);
            free_secret(pw1);
            rc = cli_print_service_err(opts->json_out, SVC_ERR, "Out of locked memory");
            goto done;
        }
        memset(pw1, 0, MAX_PASS_LEN);
        memset(pw2, 0, MAX_PASS_LEN);
        bool fatal = false;
        if (!prompt_new_master_password(pw1, pw2, MAX_PASS_LEN, &fatal)) {
            free_secret(pw2);
            free_secret(pw1);
            rc = cli_print_service_err(opts->json_out, SVC_ERR, "Aborted creating vault");
            goto done;
        }
        free_secret(pw2);

        LockfastSession sess;
        session_init(&sess, g_idle_timeout_sec);
        bool init_f = false;
        if (!session_open(&sess, target_vault_path, &init_f) || init_f || !session_create(&sess, pw1)) {
            free_secret(pw1);
            session_lock(&sess);
            rc = cli_print_service_err(opts->json_out, SVC_ERR, "Failed initializing vault database");
            goto done;
        }
        free_secret(pw1);

        char assigned_u[REGISTRY_UUID_CAP] = {0};
        bool added = false;
        if (!registry_enroll_vault(&reg, target_vault_path, NULL, opts->opt_namespace,
                                   assigned_u, &added, err_buf, sizeof(err_buf)) ||
            !registry_save(reg_path, &reg, err_buf, sizeof(err_buf))) {
            session_lock(&sess);
            (void)unlink(target_vault_path);
            rc = cli_print_service_err(opts->json_out, SVC_ERR, err_buf[0] ? err_buf : "Enroll failed");
            goto done;
        }
        const char *bn_end = NULL;
        char dname[REGISTRY_NAME_MAX] = {0};
        snprintf(dname, sizeof(dname), "%s", opts->target);
        bn_end = strrchr(dname, '/');
        if (bn_end) {
            snprintf(dname, sizeof(dname), "%s", bn_end + 1);
        }
        size_t dl = strlen(dname);
        if (dl > 3U && strcmp(dname + dl - 3U, ".db") == 0) dname[dl - 3U] = '\0';
        (void)cli_write_vault_display_name(&sess, assigned_u, dname);
        if (use_agent) {
            (void)session_cache_in_agent(&sess, target_vault_path, sock_path);
        }
        session_lock(&sess);

        if (opts->json_out) {
            fputs("{\"ok\":true,\"uuid\":", stdout);
            bj_fprint_json_str(stdout, assigned_u);
            fputs(",\"path\":", stdout);
            bj_fprint_json_str(stdout, target_vault_path);
            fputs(",\"displayName\":", stdout);
            bj_fprint_json_str(stdout, dname);
            fputs("}\n", stdout);
        } else {
            printf("Created and enrolled vault %s (%s)\n", assigned_u, target_vault_path);
        }
    } else if (opts->p4_sub == P4_VAULT_ENROLL) {
        char canon[REGISTRY_PATH_MAX];
        if (!registry_canonical_path(target_vault_path, canon, sizeof(canon), err_buf, sizeof(err_buf))) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
            goto done;
        }
        sqlite3 *chk = NULL;
        bool init_f = false;
        char existing_u[REGISTRY_UUID_CAP] = {0};
        if (!db_open(canon, &chk) || !db_is_initialized(chk, &init_f) || !init_f) {
            if (chk) db_close(chk);
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, "Target is not an initialized Lockfast vault");
            goto done;
        }
        uint8_t u16[16];
        bool has_u = false;
        if (db_ext_get_schema_version(chk, NULL, u16, &has_u) && has_u) {
            model_uuid_format(u16, existing_u);
        }
        crypto_wipe(u16, sizeof(u16));
        db_close(chk);

        char assigned_u[REGISTRY_UUID_CAP] = {0};
        bool added = false;
        if (!registry_enroll_vault(&reg, canon, existing_u[0] ? existing_u : NULL, opts->opt_namespace,
                                   assigned_u, &added, err_buf, sizeof(err_buf)) ||
            !registry_save(reg_path, &reg, err_buf, sizeof(err_buf))) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
            goto done;
        }
        if (opts->json_out) {
            fputs("{\"ok\":true,\"uuid\":", stdout);
            bj_fprint_json_str(stdout, assigned_u);
            printf(",\"added\":%s}\n", added ? "true" : "false");
        } else {
            printf("Enrolled vault %s (%s)\n", assigned_u, canon);
        }
    } else if (opts->p4_sub == P4_VAULT_RENAME) {
        const RegistryVault *rv = cli_find_vault_by_id_or_path(&reg, opts->target);
        if (!rv) {
            rc = cli_print_service_err(opts->json_out, SVC_NOT_FOUND, "Vault not found in registry");
            goto done;
        }
        LockfastSession sess;
        session_init(&sess, g_idle_timeout_sec);
        bool init_f = false;
        if (!session_open(&sess, rv->path, &init_f) || !init_f) {
            session_lock(&sess);
            rc = cli_print_service_err(opts->json_out, SVC_LOCKED, "Vault is not initialized");
            goto done;
        }
        bool unlocked = (use_agent && session_unlock_via_agent(&sess, rv->path, sock_path));
        if (!unlocked) {
            char *pw = sodium_malloc(MAX_PASS_LEN);
            if (!pw) {
                session_lock(&sess);
                rc = cli_print_service_err(opts->json_out, SVC_ERR, "Out of locked memory");
                goto done;
            }
            memset(pw, 0, MAX_PASS_LEN);
            int uerr = (int)SVC_LOCKED;
            unlocked = unlock_existing_vault(&sess, pw, NULL, &uerr);
            free_secret(pw);
        }
        if (!unlocked) {
            session_lock(&sess);
            rc = cli_print_service_err(opts->json_out, SVC_LOCKED, "Failed unlocking vault");
            goto done;
        }
        bool wrote = cli_write_vault_display_name(&sess, rv->uuid, opts->extra_arg);
        session_lock(&sess);
        if (!wrote) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, "Invalid vault display name or write error");
            goto done;
        }
        if (opts->json_out) {
            fputs("{\"ok\":true,\"uuid\":", stdout);
            bj_fprint_json_str(stdout, rv->uuid);
            fputs(",\"displayName\":", stdout);
            bj_fprint_json_str(stdout, opts->extra_arg);
            fputs("}\n", stdout);
        } else {
            printf("Renamed vault %s\n", rv->uuid);
        }
    } else if (opts->p4_sub == P4_VAULT_REMOVE) {
        const RegistryVault *rv = cli_find_vault_by_id_or_path(&reg, opts->target);
        if (!rv) {
            rc = cli_print_service_err(opts->json_out, SVC_NOT_FOUND, "Vault not found in registry");
            goto done;
        }
        for (size_t j = 0U; j < reg.journal_count; j++) {
            if (strcmp(reg.journal[j].src_vault_uuid, rv->uuid) == 0 ||
                strcmp(reg.journal[j].dst_vault_uuid, rv->uuid) == 0) {
                rc = cli_print_service_err(opts->json_out, SVC_CONFLICT, "Vault has pending transfer journal");
                goto done;
            }
        }
        char del_path[REGISTRY_PATH_MAX];
        snprintf(del_path, sizeof(del_path), "%s", rv->path);
        char del_u[REGISTRY_UUID_CAP];
        snprintf(del_u, sizeof(del_u), "%s", rv->uuid);
        if (opts->opt_delete_file && !opts->opt_yes) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, "--delete-file requires --yes");
            goto done;
        }
        if (!registry_remove_vault(&reg, del_u, err_buf, sizeof(err_buf)) ||
            !registry_save(reg_path, &reg, err_buf, sizeof(err_buf))) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
            goto done;
        }
        if (opts->opt_delete_file) {
            struct stat lst;
            if (lstat(del_path, &lst) == 0 && S_ISREG(lst.st_mode)) (void)unlink(del_path);
        }
        if (opts->json_out) puts("{\"ok\":true}");
        else printf("Removed vault %s from registry.\n", del_u);
    } else if (opts->p4_sub == P4_NS_LIST) {
        if (opts->json_out) {
            fputs("{\"ok\":true,\"namespaces\":[", stdout);
            for (size_t i = 0U; i < reg.namespace_count; i++) {
                if (i > 0U) putchar(',');
                fputs("{\"id\":", stdout);
                bj_fprint_json_str(stdout, reg.namespaces[i].id);
                fputs(",\"name\":", stdout);
                bj_fprint_json_str(stdout, reg.namespaces[i].name);
                fputs(",\"kind\":", stdout);
                bj_fprint_json_str(stdout, reg.namespaces[i].kind);
                printf(",\"createdAt\":%" PRId64 "}", reg.namespaces[i].created_at);
            }
            fputs("]}\n", stdout);
        } else {
            for (size_t i = 0U; i < reg.namespace_count; i++) {
                printf("  %s  [%s] %s\n", reg.namespaces[i].id, reg.namespaces[i].kind, reg.namespaces[i].name);
            }
        }
    } else if (opts->p4_sub == P4_NS_CREATE) {
        char out_id[REGISTRY_UUID_CAP] = {0};
        if (!registry_create_namespace(&reg, opts->target, opts->opt_kind ? opts->opt_kind : "local",
                                       out_id, err_buf, sizeof(err_buf)) ||
            !registry_save(reg_path, &reg, err_buf, sizeof(err_buf))) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
            goto done;
        }
        if (opts->json_out) {
            fputs("{\"ok\":true,\"id\":", stdout);
            bj_fprint_json_str(stdout, out_id);
            fputs("}\n", stdout);
        } else {
            printf("Created namespace %s\n", out_id);
        }
    } else if (opts->p4_sub == P4_NS_RENAME) {
        if (!registry_rename_namespace(&reg, opts->target, opts->extra_arg, opts->opt_kind,
                                       err_buf, sizeof(err_buf)) ||
            !registry_save(reg_path, &reg, err_buf, sizeof(err_buf))) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
            goto done;
        }
        if (opts->json_out) puts("{\"ok\":true}");
        else printf("Renamed namespace %s\n", opts->target);
    } else if (opts->p4_sub == P4_NS_DELETE) {
        if (!registry_delete_namespace(&reg, opts->target, opts->opt_reassign, err_buf, sizeof(err_buf)) ||
            !registry_save(reg_path, &reg, err_buf, sizeof(err_buf))) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
            goto done;
        }
        if (opts->json_out) puts("{\"ok\":true}");
        else printf("Deleted namespace %s\n", opts->target);
    } else if (opts->p4_sub == P4_COLL_LIST) {
        if (opts->json_out) {
            fputs("{\"ok\":true,\"collections\":[", stdout);
            for (size_t i = 0U; i < reg.collection_count; i++) {
                if (i > 0U) putchar(',');
                fputs("{\"id\":", stdout);
                bj_fprint_json_str(stdout, reg.collections[i].id);
                fputs(",\"name\":", stdout);
                bj_fprint_json_str(stdout, reg.collections[i].name);
                fputs(",\"vaultUuids\":[", stdout);
                for (size_t k = 0U; k < reg.collections[i].vault_count; k++) {
                    if (k > 0U) putchar(',');
                    bj_fprint_json_str(stdout, reg.collections[i].vault_uuids[k]);
                }
                fputs("]}", stdout);
            }
            fputs("]}\n", stdout);
        } else {
            for (size_t i = 0U; i < reg.collection_count; i++) {
                printf("  %s  %s (%zu vaults)\n", reg.collections[i].id, reg.collections[i].name, reg.collections[i].vault_count);
            }
        }
    } else if (opts->p4_sub == P4_COLL_SAVE) {
        char vuuids[REGISTRY_MAX_COLL_VAULTS][REGISTRY_UUID_CAP];
        const char *vptrs[REGISTRY_MAX_COLL_VAULTS];
        size_t vcnt = 0U;
        const char *p = opts->opt_vaults;
        while (*p != '\0' && vcnt < REGISTRY_MAX_COLL_VAULTS) {
            while (*p == ',' || *p == ' ') p++;
            if (*p == '\0') break;
            char tok[REGISTRY_PATH_MAX];
            size_t t = 0U;
            while (*p != '\0' && *p != ',' && t + 1U < sizeof(tok)) tok[t++] = *p++;
            tok[t] = '\0';
            const RegistryVault *rv = cli_find_vault_by_id_or_path(&reg, tok);
            const char *resolved_uuid = rv ? rv->uuid : tok;
            size_t ulen = strlen(resolved_uuid);
            if (ulen == 0U || ulen >= REGISTRY_UUID_CAP) {
                rc = cli_print_service_err(opts->json_out, SVC_INVALID, "Invalid vault UUID in --vaults");
                goto done;
            }
            memcpy(vuuids[vcnt], resolved_uuid, ulen + 1U);
            vptrs[vcnt] = vuuids[vcnt];
            vcnt++;
        }
        char out_id[REGISTRY_UUID_CAP] = {0};
        if (!registry_upsert_collection(&reg, opts->em_label, opts->target, "folder",
                                        vptrs, vcnt, out_id, err_buf, sizeof(err_buf)) ||
            !registry_save(reg_path, &reg, err_buf, sizeof(err_buf))) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
            goto done;
        }
        if (opts->json_out) {
            fputs("{\"ok\":true,\"id\":", stdout);
            bj_fprint_json_str(stdout, out_id);
            fputs("}\n", stdout);
        } else {
            printf("Saved collection %s\n", out_id);
        }
    } else if (opts->p4_sub == P4_COLL_DELETE) {
        if (!registry_delete_collection(&reg, opts->target, err_buf, sizeof(err_buf)) ||
            !registry_save(reg_path, &reg, err_buf, sizeof(err_buf))) {
            rc = cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
            goto done;
        }
        if (opts->json_out) puts("{\"ok\":true}");
        else printf("Deleted collection %s\n", opts->target);
    }

done:
    registry_free(&reg);
    return rc;
}

static int run_cmd_p4_transfer(const CliOptions *opts) {
    char reg_path[REGISTRY_PATH_MAX];
    if (!cli_resolve_registry_path(opts, reg_path, sizeof(reg_path))) {
        return cli_print_service_err(opts->json_out, SVC_ERR, "Cannot resolve vault registry path");
    }

    char def_vp[REGISTRY_PATH_MAX];
    const char *raw_src = opts->vault_override;
    if (!raw_src) {
        if (!db_default_vault_path(def_vp, sizeof(def_vp))) {
            return cli_print_service_err(opts->json_out, SVC_ERR, "Cannot resolve default vault");
        }
        raw_src = def_vp;
    }

    RegistryState reg;
    memset(&reg, 0, sizeof(reg));
    bool created_reg = false;
    char err_buf[256] = {0};
    if (registry_load_or_init(reg_path, &reg, &created_reg, err_buf, sizeof(err_buf)) != REGISTRY_STATUS_OK) {
        return cli_print_service_err(opts->json_out, SVC_ERR, err_buf);
    }

    const RegistryVault *dst_rv = cli_find_vault_by_id_or_path(&reg, opts->opt_to_vault);
    const char *raw_dst = dst_rv ? dst_rv->path : opts->opt_to_vault;
    size_t src_len = strlen(raw_src);
    size_t dst_len = raw_dst ? strlen(raw_dst) : 0U;
    if (src_len == 0U || src_len >= REGISTRY_PATH_MAX || dst_len == 0U || dst_len >= REGISTRY_PATH_MAX) {
        registry_free(&reg);
        return cli_print_service_err(opts->json_out, SVC_INVALID, "Invalid source or destination vault path");
    }
    char src_path[REGISTRY_PATH_MAX];
    char dst_path[REGISTRY_PATH_MAX];
    memcpy(src_path, raw_src, src_len + 1U);
    memcpy(dst_path, raw_dst, dst_len + 1U);

    char sock_path[108];
    bool use_agent = (!opts->no_agent && agent_default_socket_path(sock_path, sizeof(sock_path)));

    if (!opts->no_sandbox) {
        char d1[4096] = {0}, d2[4096] = {0}, d3[4096] = {0}, sdir[128] = {0};
        (void)lockfast_sandbox_parent_dir(src_path, d1, sizeof(d1));
        (void)lockfast_sandbox_parent_dir(dst_path, d2, sizeof(d2));
        (void)lockfast_sandbox_parent_dir(reg_path, d3, sizeof(d3));
        const char *sd = (use_agent && lockfast_sandbox_parent_dir(sock_path, sdir, sizeof(sdir))) ? sdir : NULL;
        const char *rw[3] = {d1[0] ? d1 : NULL, d2[0] ? d2 : NULL, d3[0] ? d3 : NULL};
        if (lockfast_sandbox_apply_client_multi(rw, 3U, sd, NULL) == SANDBOX_ERROR) {
            registry_free(&reg);
            return cli_print_service_err(opts->json_out, SVC_ERR, "Failed applying Landlock sandbox");
        }
    }

    char canon_src[REGISTRY_PATH_MAX], canon_dst[REGISTRY_PATH_MAX];
    if (!registry_canonical_path(src_path, canon_src, sizeof(canon_src), err_buf, sizeof(err_buf)) ||
        !registry_canonical_path(dst_path, canon_dst, sizeof(canon_dst), err_buf, sizeof(err_buf))) {
        registry_free(&reg);
        return cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
    }
    if (strcmp(canon_src, canon_dst) == 0) {
        registry_free(&reg);
        return cli_print_service_err(opts->json_out, SVC_INVALID, "Source and destination vaults must differ");
    }

    LockfastSession src_s, dst_s;
    session_init(&src_s, g_idle_timeout_sec);
    session_init(&dst_s, g_idle_timeout_sec);
    bool s_init = false, d_init = false;
    if (!session_open(&src_s, canon_src, &s_init) || !s_init ||
        !session_open(&dst_s, canon_dst, &d_init) || !d_init) {
        session_lock(&src_s);
        session_lock(&dst_s);
        registry_free(&reg);
        return cli_print_service_err(opts->json_out, SVC_LOCKED, "Both source and destination vaults must exist and be initialized");
    }

    int rc = 0;
    if (!(use_agent && session_unlock_via_agent(&src_s, canon_src, sock_path))) {
        char *pw = sodium_malloc(MAX_PASS_LEN);
        if (!pw) { rc = (int)SVC_ERR; goto out; }
        memset(pw, 0, MAX_PASS_LEN);
        fprintf(cli_prompt_out(), "Source vault (%s)\n", canon_src);
        bool ok = unlock_existing_vault(&src_s, pw, NULL, &rc);
        free_secret(pw);
        if (!ok) { rc = (int)SVC_LOCKED; goto out; }
    }
    if (!(use_agent && session_unlock_via_agent(&dst_s, canon_dst, sock_path))) {
        char *pw = sodium_malloc(MAX_PASS_LEN);
        if (!pw) { rc = (int)SVC_ERR; goto out; }
        memset(pw, 0, MAX_PASS_LEN);
        fprintf(cli_prompt_out(), "Destination vault (%s)\n", canon_dst);
        bool ok = unlock_existing_vault(&dst_s, pw, NULL, &rc);
        free_secret(pw);
        if (!ok) { rc = (int)SVC_LOCKED; goto out; }
    }

    char src_u[REGISTRY_UUID_CAP] = {0}, dst_u[REGISTRY_UUID_CAP] = {0};
    bool added = false;
    if (!registry_enroll_vault(&reg, canon_src, NULL, NULL, src_u, &added, err_buf, sizeof(err_buf)) ||
        !registry_enroll_vault(&reg, canon_dst, NULL, NULL, dst_u, &added, err_buf, sizeof(err_buf))) {
        rc = cli_print_service_err(opts->json_out, SVC_ERR, err_buf);
        goto out;
    }

    int64_t item_id = 0;
    ServiceStatus sst = SVC_OK;
    if (!service_resolve_item_id(&src_s, opts->target, &item_id, &sst, err_buf, sizeof(err_buf))) {
        rc = cli_print_service_err(opts->json_out, sst, err_buf);
        goto out;
    }
    ServiceItemDetail det;
    memset(&det, 0, sizeof(det));
    if (!service_get_item(&src_s, item_id, &det, &sst, err_buf, sizeof(err_buf))) {
        rc = cli_print_service_err(opts->json_out, sst, err_buf);
        goto out;
    }
    const int64_t ids_arr[1] = {item_id};
    char uuid_copy[REGISTRY_UUID_CAP];
    snprintf(uuid_copy, sizeof(uuid_copy), "%s", det.uuid_hex);
    const char *uuid_ptrs[1] = {uuid_copy};
    service_detail_free(&det);

    char op_id[REGISTRY_UUID_CAP] = {0};
    if (!registry_journal_begin(&reg, (opts->cmd == CMD_MOVE) ? "move" : "copy",
                                src_u, dst_u, ids_arr, uuid_ptrs, 1U,
                                op_id, err_buf, sizeof(err_buf)) ||
        !registry_save(reg_path, &reg, err_buf, sizeof(err_buf))) {
        rc = cli_print_service_err(opts->json_out, SVC_ERR, err_buf);
        goto out;
    }

    RegistryTransferResult xres;
    if (!registry_execute_transfer(&reg, reg_path, op_id, &src_s, &dst_s, 0,
                                   &xres, &sst, err_buf, sizeof(err_buf))) {
        rc = cli_print_service_err(opts->json_out, sst, err_buf);
        goto out;
    }
    if (opts->json_out) {
        fputs("{\"ok\":true,\"opId\":", stdout);
        bj_fprint_json_str(stdout, xres.op_id);
        printf(",\"completedItems\":%zu,\"copiedItems\":%zu,\"deletedSourceItems\":%zu}\n",
               xres.completed_items, xres.copied_items, xres.deleted_source_items);
    } else {
        printf("%s item %s successfully.\n", (opts->cmd == CMD_MOVE) ? "Moved" : "Copied", uuid_copy);
    }

out:
    session_lock(&src_s);
    session_lock(&dst_s);
    registry_free(&reg);
    return rc;
}

static int run_cmd_schema(void) {
    if (!model_emit_schema_json(stdout)) {
        return 1;
    }
    putchar('\n');
    fflush(stdout);
    return 0;
}

static int run_cmd_gen(const CliOptions *opts) {
    char *gen = sodium_malloc((size_t)opts->gen_len + 1U);
    if (!gen) {
        return cli_print_service_err(opts->json_out, SVC_ERR, "Out of locked memory");
    }

    ModelGenOptions mopt;
    model_gen_options_default(&mopt);
    mopt.length = opts->gen_len;
    uint32_t ent = 0U, score = 0U;
    const char *tier = "strong";
    if (!model_generate_secret(&mopt, gen, (size_t)opts->gen_len + 1U, &ent)) {
        free_secret(gen);
        return cli_print_service_err(opts->json_out, SVC_ERR, "Password generation failed");
    }
    uint32_t eval_ent = 0U;
    model_eval_password_strength(gen, &eval_ent, &score, &tier);
    if (ent == 0U) ent = eval_ent;

    int rc = 0;
    if (opts->json_out) {
        fputs("{\"ok\":true", stdout);
        if (opts->reveal) {
            fputs(",\"password\":", stdout);
            bj_fprint_json_str(stdout, gen);
        } else {
            bool copied = clipboard_copy_secret(gen);
            printf(",\"copied\":%s", copied ? "true" : "false");
            if (!copied) rc = 1;
        }
        printf(",\"entropyBits\":%u,\"strengthScore\":%u,\"strengthTier\":", ent, score);
        bj_fprint_json_str(stdout, tier);
        fputs("}\n", stdout);
        fflush(stdout);
    } else if (opts->reveal) {
        printf("%s\n", gen);
    } else if (clipboard_copy_secret(gen)) {
        printf("Generated password copied to clipboard (will auto-clear in %d seconds).\n",
               CLIPBOARD_CLEAR_SEC);
    } else {
        fprintf(stderr, "Error: clipboard unavailable or copy failed (pass --reveal to print).\n");
        rc = 1;
    }

    free_secret(gen);
    return rc;
}

static void format_keyslot_time(int64_t ts, char *out, size_t cap) {
    if (ts <= 0) {
        snprintf(out, cap, "-");
        return;
    }
    time_t t = (time_t)ts;
    struct tm tm_utc;
#ifdef _WIN32
    if (gmtime_s(&tm_utc, &t) != 0 ||
        strftime(out, cap, "%Y-%m-%d %H:%M UTC", &tm_utc) == 0) {
        snprintf(out, cap, "-");
    }
#else
    if (gmtime_r(&t, &tm_utc) == NULL ||
        strftime(out, cap, "%Y-%m-%d %H:%M UTC", &tm_utc) == 0) {
        snprintf(out, cap, "-");
    }
#endif
}

static int run_cmd_emergency_setup(LockfastSession *session, const CliOptions *opts) {
    char label[DB_KEYSLOT_LABEL_MAX];
    if (opts->em_label != NULL) {
        if (strlen(opts->em_label) >= sizeof(label) || vault_str_has_ctrl(opts->em_label)) {
            fprintf(stderr, "Error: invalid emergency keyslot label.\n");
            return 1;
        }
        snprintf(label, sizeof(label), "%s", opts->em_label);
    } else {
        snprintf(label, sizeof(label), "Emergency %d-of-%d", opts->em_threshold, opts->em_shares);
    }

    uint8_t *rec_key = sodium_malloc(SSS_SECRET_LEN);
    char *str_buf = sodium_malloc(SSS_SHARE_STR_MAX);
    SssShare *shares = sodium_malloc(SSS_MAX_SHARES * sizeof(SssShare));
    if (!rec_key || !str_buf || !shares) {
        fprintf(stderr, "Fatal: out of locked memory.\n");
        free_secret(rec_key);
        free_secret(str_buf);
        free_secret(shares);
        return 1;
    }
    memset(rec_key, 0, SSS_SECRET_LEN);
    memset(str_buf, 0, SSS_SHARE_STR_MAX);
    memset(shares, 0, SSS_MAX_SHARES * sizeof(SssShare));
    randombytes_buf(rec_key, SSS_SECRET_LEN);

    int rc = 1;
    int64_t slot_id = 0;

    if (opts->em_threshold == 1 && opts->em_shares == 1) {
        if (!sss_recovery_key_encode(rec_key, str_buf, SSS_SHARE_STR_MAX) ||
            !session_add_keyslot(session,
                                 rec_key,
                                 KEYSLOT_TYPE_RECOVERY,
                                 1U,
                                 1U,
                                 label,
                                 &slot_id)) {
            fprintf(stderr, "Error: failed to register recovery keyslot (max %u slots).\n",
                    DB_MAX_KEYSLOTS);
            goto cleanup;
        }
        printf("Created emergency recovery keyslot #%" PRId64 " ('", slot_id);
        print_sanitized(label);
        printf("', 1-of-1).\n");
        printf("Recovery key: %s\n", str_buf);
        printf("Store this key offline in a secure physical location.\n");
        rc = 0;
        goto cleanup;
    }

    if (!sss_split(rec_key, (uint8_t)opts->em_threshold, (uint8_t)opts->em_shares, shares) ||
        !session_add_keyslot(session,
                             rec_key,
                             KEYSLOT_TYPE_SHAMIR,
                             (uint32_t)opts->em_threshold,
                             (uint32_t)opts->em_shares,
                             label,
                             &slot_id)) {
        fprintf(stderr, "Error: failed to register Shamir recovery keyslot (max %u slots).\n",
                DB_MAX_KEYSLOTS);
        goto cleanup;
    }

    printf("Created Shamir emergency keyslot #%" PRId64 " ('", slot_id);
    print_sanitized(label);
    printf("', %d-of-%d):\n", opts->em_threshold, opts->em_shares);
    for (int i = 0; i < opts->em_shares; i++) {
        memset(str_buf, 0, SSS_SHARE_STR_MAX);
        if (!sss_share_encode(&shares[i], str_buf, SSS_SHARE_STR_MAX)) {
            fprintf(stderr, "Error: failed encoding recovery share %d.\n", i + 1);
            goto cleanup;
        }
        printf("  Share %d/%d: %s\n", i + 1, opts->em_shares, str_buf);
        crypto_wipe(str_buf, SSS_SHARE_STR_MAX);
    }
    printf("Store each share in a separate physical location; any %d share%s recover%s vault access without the master password.\n",
           opts->em_threshold,
           opts->em_threshold == 1 ? "" : "s",
           opts->em_threshold == 1 ? "s" : "");
    rc = 0;

cleanup:
    free_secret(str_buf);
    free_secret(shares);
    free_secret(rec_key);
    return rc;
}

static int run_cmd_emergency_status(LockfastSession *session) {
    KeyslotInfo *slots = NULL;
    size_t count = 0U;
    if (!session_list_keyslots(session, &slots, &count)) {
        fprintf(stderr, "Error: failed to query emergency keyslots.\n");
        return 1;
    }
    if (count == 0U) {
        printf("No active emergency recovery keyslots.\n");
        free(slots);
        return 0;
    }

    printf("%-4s | %-10s | %-8s | %-20s | %s\n", "ID", "Type", "Scheme", "Created", "Label");
    printf("-----+------------+----------+----------------------+---------------------\n");
    for (size_t i = 0U; i < count; i++) {
        const char *type_s = (slots[i].slot_type == KEYSLOT_TYPE_SHAMIR) ? "Shamir" : "Recovery";
        char scheme[16];
        snprintf(scheme, sizeof(scheme), "%u-of-%u", slots[i].threshold, slots[i].total_shares);
        char cbuf[32];
        format_keyslot_time(slots[i].created_at, cbuf, sizeof(cbuf));
        printf("%-4" PRId64 " | %-10s | %-8s | %-20s | ",
               slots[i].slot_id,
               type_s,
               scheme,
               cbuf);
        print_sanitized(slots[i].label);
        printf("\n");
    }
    free(slots);
    return 0;
}

static int run_cmd_emergency_revoke(LockfastSession *session,
                                    const CliOptions *opts,
                                    const char *vault_path,
                                    bool use_agent,
                                    const char *sock_path) {
    if (!session_revoke_keyslot(session, opts->em_slot_id)) {
        fprintf(stderr, "Error: emergency keyslot #%" PRId64 " not found.\n", opts->em_slot_id);
        return 1;
    }
    printf("Revoked emergency keyslot #%" PRId64 ".\n", opts->em_slot_id);

    if (!opts->em_rotate_dek) {
        return 0;
    }

    char *master_pw = sodium_malloc(MAX_PASS_LEN);
    if (!master_pw) {
        fprintf(stderr, "Fatal: out of locked memory.\n");
        return 1;
    }
    memset(master_pw, 0, MAX_PASS_LEN);

    InputStatus st = read_password("Current master password: ", master_pw, MAX_PASS_LEN);
    if (st != INPUT_OK) {
        (void)report_bad_input(st, "Master password", MAX_PASS_LEN - 1U);
        free_secret(master_pw);
        if (g_term_signal != 0) {
            return 128 + (int)g_term_signal;
        }
        return g_timed_out ? 0 : 1;
    }

    printf("Rotating vault DEK and re-encrypting all entries...\n");
    bool rot_ok = session_rotate_dek(session,
                                     master_pw,
                                     vault_path,
                                     use_agent ? sock_path : NULL);
    free_secret(master_pw);

    if (!rot_ok) {
        fprintf(stderr, "Error: DEK rotation failed (incorrect current master password).\n");
        return 1;
    }
    printf("Rotated vault DEK, re-encrypted all entries, removed all old keyslots, and cleared agent cache.\n");
    return 0;
}

static int run_cmd_emergency_recover(LockfastSession *session,
                                     const char *vault_path,
                                     bool use_agent,
                                     const char *sock_path) {
    KeyslotInfo *existing = NULL;
    size_t existing_cnt = 0U;
    if (!db_list_keyslots(session->db, &existing, &existing_cnt)) {
        fprintf(stderr, "Error: failed to inspect vault recovery keyslots.\n");
        return 1;
    }
    free(existing);
    if (existing_cnt == 0U) {
        fprintf(stderr, "Error: no emergency recovery keyslots configured on this vault.\n");
        return 1;
    }

    char *in_buf = sodium_malloc(256U);
    SssShare *shares = sodium_malloc(SSS_MAX_SHARES * sizeof(SssShare));
    uint8_t *rec_key = sodium_malloc(SSS_SECRET_LEN);
    uint8_t *dek = sodium_malloc(VAULT_KEY_LEN);
    char *new_pass1 = sodium_malloc(MAX_PASS_LEN);
    char *new_pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!in_buf || !shares || !rec_key || !dek || !new_pass1 || !new_pass2) {
        fprintf(stderr, "Fatal: out of locked memory.\n");
        free_secret(in_buf);
        free_secret(shares);
        free_secret(rec_key);
        free_secret(dek);
        free_secret(new_pass1);
        free_secret(new_pass2);
        return 1;
    }
    memset(in_buf, 0, 256U);
    memset(shares, 0, SSS_MAX_SHARES * sizeof(SssShare));
    memset(rec_key, 0, SSS_SECRET_LEN);
    memset(dek, 0, VAULT_KEY_LEN);
    memset(new_pass1, 0, MAX_PASS_LEN);
    memset(new_pass2, 0, MAX_PASS_LEN);

    int rc = 1;
    bool got_rec_key = false;
    uint8_t need_m = 0U;
    uint8_t total_n = 0U;
    uint32_t seen_mask = 0U;

    for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
        InputStatus st = read_password("Enter recovery share 1 (or LOCKFAST-R1 key): ", in_buf, 256U);
        if (st != INPUT_OK) {
            bool cont = report_bad_input(st, "Recovery share", 255U);
            crypto_wipe(in_buf, 256U);
            if (!cont) {
                goto cleanup;
            }
            continue;
        }
        if (sss_recovery_key_decode(in_buf, rec_key)) {
            crypto_wipe(in_buf, 256U);
            got_rec_key = true;
            need_m = 1U;
            break;
        }
        if (sss_share_decode(in_buf, &shares[0])) {
            crypto_wipe(in_buf, 256U);
            need_m = shares[0].threshold;
            total_n = shares[0].total;
            seen_mask = UINT32_C(1) << (unsigned int)(shares[0].index - 1U);
            printf("Detected %u-of-%u recovery scheme (accepted share #%u).\n",
                   (unsigned int)need_m,
                   (unsigned int)total_n,
                   (unsigned int)shares[0].index);
            break;
        }
        crypto_wipe(in_buf, 256U);
        fprintf(stderr, "Invalid recovery share checksum or format.\n");
    }

    if (!got_rec_key && need_m == 0U) {
        fprintf(stderr, "Emergency recovery aborted.\n");
        goto cleanup;
    }

    if (!got_rec_key) {
        for (size_t k = 1U; k < (size_t)need_m; k++) {
            bool accepted = false;
            char prompt[64];
            snprintf(prompt, sizeof(prompt), "Enter recovery share %zu of %u: ",
                     k + 1U, (unsigned int)need_m);

            for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
                InputStatus st = read_password(prompt, in_buf, 256U);
                if (st != INPUT_OK) {
                    bool cont = report_bad_input(st, "Recovery share", 255U);
                    crypto_wipe(in_buf, 256U);
                    if (!cont) {
                        goto cleanup;
                    }
                    continue;
                }
                if (!sss_share_decode(in_buf, &shares[k])) {
                    crypto_wipe(in_buf, 256U);
                    fprintf(stderr, "Invalid recovery share checksum or format.\n");
                    continue;
                }
                crypto_wipe(in_buf, 256U);

                if (shares[k].threshold != need_m || shares[k].total != total_n) {
                    crypto_wipe(&shares[k], sizeof(shares[k]));
                    fprintf(stderr,
                            "Share scheme mismatch (expected %u-of-%u).\n",
                            (unsigned int)need_m,
                            (unsigned int)total_n);
                    continue;
                }
                uint32_t bit = UINT32_C(1) << (unsigned int)(shares[k].index - 1U);
                if ((seen_mask & bit) != 0U) {
                    fprintf(stderr, "Duplicate share index #%u.\n",
                            (unsigned int)shares[k].index);
                    crypto_wipe(&shares[k], sizeof(shares[k]));
                    continue;
                }
                seen_mask |= bit;
                printf("Accepted share #%u.\n", (unsigned int)shares[k].index);
                accepted = true;
                break;
            }
            if (!accepted) {
                fprintf(stderr, "Emergency recovery aborted.\n");
                goto cleanup;
            }
        }

        if (!sss_combine(shares, (size_t)need_m, rec_key)) {
            fprintf(stderr, "Failed to combine recovery shares.\n");
            goto cleanup;
        }
    }

    crypto_wipe(shares, SSS_MAX_SHARES * sizeof(SssShare));

    KeyslotInfo matched;
    if (!db_unlock_with_keyslot(session->db, rec_key, dek, &matched)) {
        fprintf(stderr, "Error: recovery shares do not match any active keyslot on this vault.\n");
        goto cleanup;
    }
    crypto_wipe(rec_key, SSS_SECRET_LEN);

    printf("Authenticated via recovery keyslot #%" PRId64 " ('", matched.slot_id);
    print_sanitized(matched.label);
    printf("').\n");

    uint8_t old_salt[VAULT_SALT_LEN];
    uint8_t old_vid[AGENT_VAULT_ID_LEN];
    bool have_old_vid = (use_agent &&
                         db_get_vault_salt(session->db, old_salt) &&
                         agent_compute_vault_id(vault_path, old_salt, old_vid));
    crypto_wipe(old_salt, sizeof(old_salt));

    bool fatal = false;
    if (!prompt_new_master_password(new_pass1, new_pass2, MAX_PASS_LEN, &fatal)) {
        crypto_wipe(old_vid, sizeof(old_vid));
        goto cleanup;
    }

    printf("Resetting master password with Argon2id...\n");
    if (!db_reset_master_password_with_dek(session->db, dek, new_pass1)) {
        crypto_wipe(old_vid, sizeof(old_vid));
        fprintf(stderr, "Error: failed to update master password.\n");
        goto cleanup;
    }

    if (use_agent && sock_path != NULL) {
        if (have_old_vid) {
            (void)agent_lock_vault(sock_path, old_vid);
        } else {
            (void)agent_lock_all(sock_path);
        }
    }
    crypto_wipe(old_vid, sizeof(old_vid));

    printf("Master password updated. Vault access restored.\n");
    rc = 0;

cleanup:
    free_secret(new_pass2);
    free_secret(new_pass1);
    free_secret(dek);
    free_secret(rec_key);
    free_secret(shares);
    free_secret(in_buf);
    if (g_term_signal != 0) {
        return 128 + (int)g_term_signal;
    }
    return g_timed_out ? 0 : rc;
}

static int run_cmd_list(LockfastSession *session, const CliOptions *opts) {
    ServiceItemSummary *items = NULL;
    size_t count = 0U;
    ServiceStatus svc_st = SVC_OK;
    char err_buf[256] = {0};
    if (!service_list_items(session, opts->target, &items, &count, &svc_st, err_buf, sizeof(err_buf))) {
        return cli_print_service_err(opts->json_out, svc_st, err_buf);
    }

    if (opts->json_out) {
        fputs("{\"ok\":true,\"items\":[", stdout);
        for (size_t k = 0U; k < count; k++) {
            if (k > 0U) putchar(',');
            cli_emit_summary_json(&items[k]);
        }
        fputs("]}\n", stdout);
        fflush(stdout);
        service_list_free(items, count);
        return 0;
    }

    if (count == 0U) {
        printf("No entries found.\n");
        service_list_free(items, count);
        return 0;
    }

    printf("\n%-5s | %-15s | %-22s | %-24s | %s\n", "ID", "Category", "Title", "Username", "URL");
    printf("------+-----------------+------------------------+--------------------------+--------------------\n");
    for (size_t k = 0U; k < count; k++) {
        printf("%-5" PRId64 " | ", items[k].base.id);
        print_utf8_col(items[k].meta.id, 15U);
        printf(" | ");
        print_utf8_col(items[k].base.title, 22U);
        printf(" | ");
        print_utf8_col(items[k].base.username, 24U);
        printf(" | ");
        print_sanitized(items[k].base.url);
        printf("\n");
    }
    printf("\n");
    service_list_free(items, count);
    return 0;
}

static int run_cmd_add(LockfastSession *session, const CliOptions *opts) {
    if (!opts->opt_title || opts->opt_title[0] == '\0') {
        return cli_print_service_err(opts->json_out, SVC_INVALID, "Option --title is required");
    }
    char err_buf[256] = {0};
    BjBuf meta_buf = {0};
    bool has_meta = false;
    if (!cli_build_meta_patch(opts, &meta_buf, &has_meta, err_buf, sizeof(err_buf))) {
        return cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
    }

    char *gen_pw = NULL;
    const char *pw_ptr = opts->opt_password ? opts->opt_password : "";
    if (opts->opt_gen_pass) {
        gen_pw = sodium_malloc((size_t)opts->gen_len + 1U);
        if (!gen_pw) {
            bj_buf_free(&meta_buf);
            return cli_print_service_err(opts->json_out, SVC_ERR, "Out of locked memory");
        }
        ModelGenOptions mopt;
        model_gen_options_default(&mopt);
        mopt.length = opts->gen_len;
        if (!model_generate_secret(&mopt, gen_pw, (size_t)opts->gen_len + 1U, NULL)) {
            free_secret(gen_pw);
            bj_buf_free(&meta_buf);
            return cli_print_service_err(opts->json_out, SVC_ERR, "Password generation failed");
        }
        pw_ptr = gen_pw;
    }

    ServiceItemInput in;
    memset(&in, 0, sizeof(in));
    in.has_title = true;
    in.title = opts->opt_title;
    in.has_username = true;
    in.username = opts->opt_user ? opts->opt_user : "";
    in.has_url = true;
    in.url = opts->opt_url ? opts->opt_url : "";
    in.has_folder = true;
    in.folder = opts->opt_folder ? opts->opt_folder : "";
    in.has_collection = true;
    in.collection = opts->opt_collection ? opts->opt_collection : "";
    in.has_password = true;
    in.password = pw_ptr;
    in.has_notes = true;
    in.notes = opts->opt_notes ? opts->opt_notes : "";
    in.has_totp = true;
    in.totp = opts->opt_totp ? opts->opt_totp : "";
    in.ext_meta_patch = has_meta ? meta_buf.data : NULL;

    int64_t new_id = 0;
    char rev_out[DB_REVISION_CAP] = {0};
    ServiceStatus svc_st = SVC_OK;
    bool svc_ok = service_save_item(session, 0, NULL, &in, &new_id, rev_out, sizeof(rev_out),
                                    &svc_st, err_buf, sizeof(err_buf));
    if (gen_pw) free_secret(gen_pw);
    bj_buf_free(&meta_buf);

    if (!svc_ok) {
        return cli_print_service_err(opts->json_out, svc_st, err_buf);
    }

    ServiceItemDetail detail;
    if (opts->json_out && service_get_item(session, new_id, &detail, &svc_st, err_buf, sizeof(err_buf))) {
        cli_emit_detail_json(&detail, opts->reveal);
        service_detail_free(&detail);
        return 0;
    }
    if (opts->json_out) {
        printf("{\"ok\":true,\"id\":%" PRId64 ",\"revision\":", new_id);
        bj_fprint_json_str(stdout, rev_out);
        fputs("}\n", stdout);
        fflush(stdout);
    } else {
        printf("Created item #%" PRId64 " ('", new_id);
        print_sanitized(opts->opt_title);
        printf("').\n");
    }
    return 0;
}

static int run_cmd_edit(LockfastSession *session, const CliOptions *opts) {
    int64_t id = 0;
    ServiceStatus svc_st = SVC_OK;
    char err_buf[256] = {0};
    if (!service_resolve_item_id(session, opts->target, &id, &svc_st, err_buf, sizeof(err_buf))) {
        return cli_print_service_err(opts->json_out, svc_st, err_buf);
    }

    BjBuf meta_buf = {0};
    bool has_meta = false;
    if (!cli_build_meta_patch(opts, &meta_buf, &has_meta, err_buf, sizeof(err_buf))) {
        return cli_print_service_err(opts->json_out, SVC_INVALID, err_buf);
    }

    char *gen_pw = NULL;
    ServiceItemInput in;
    memset(&in, 0, sizeof(in));
    if (opts->opt_title) { in.has_title = true; in.title = opts->opt_title; }
    if (opts->opt_user) { in.has_username = true; in.username = opts->opt_user; }
    if (opts->opt_url) { in.has_url = true; in.url = opts->opt_url; }
    if (opts->opt_folder) { in.has_folder = true; in.folder = opts->opt_folder; }
    if (opts->opt_collection) { in.has_collection = true; in.collection = opts->opt_collection; }
    if (opts->opt_notes) { in.has_notes = true; in.notes = opts->opt_notes; }
    if (opts->opt_clear_pass) {
        in.has_password = true;
        in.password = "";
    } else if (opts->opt_gen_pass) {
        gen_pw = sodium_malloc((size_t)opts->gen_len + 1U);
        if (!gen_pw) {
            bj_buf_free(&meta_buf);
            return cli_print_service_err(opts->json_out, SVC_ERR, "Out of locked memory");
        }
        ModelGenOptions mopt;
        model_gen_options_default(&mopt);
        mopt.length = opts->gen_len;
        if (!model_generate_secret(&mopt, gen_pw, (size_t)opts->gen_len + 1U, NULL)) {
            free_secret(gen_pw);
            bj_buf_free(&meta_buf);
            return cli_print_service_err(opts->json_out, SVC_ERR, "Password generation failed");
        }
        in.has_password = true;
        in.password = gen_pw;
    } else if (opts->opt_password) {
        in.has_password = true;
        in.password = opts->opt_password;
    }

    if (opts->opt_clear_totp) {
        in.has_totp = true;
        in.totp = "";
    } else if (opts->opt_totp) {
        in.has_totp = true;
        in.totp = opts->opt_totp;
    }
    in.ext_meta_patch = has_meta ? meta_buf.data : NULL;

    char rev_out[DB_REVISION_CAP] = {0};
    bool svc_ok = service_save_item(session, id, opts->opt_expected_rev, &in, NULL, rev_out, sizeof(rev_out),
                                    &svc_st, err_buf, sizeof(err_buf));
    if (gen_pw) free_secret(gen_pw);
    bj_buf_free(&meta_buf);

    if (!svc_ok) {
        return cli_print_service_err(opts->json_out, svc_st, err_buf);
    }

    ServiceItemDetail detail;
    if (opts->json_out && service_get_item(session, id, &detail, &svc_st, err_buf, sizeof(err_buf))) {
        cli_emit_detail_json(&detail, opts->reveal);
        service_detail_free(&detail);
        return 0;
    }
    if (opts->json_out) {
        printf("{\"ok\":true,\"id\":%" PRId64 ",\"revision\":", id);
        bj_fprint_json_str(stdout, rev_out);
        fputs("}\n", stdout);
        fflush(stdout);
    } else {
        printf("Updated item #%" PRId64 ".\n", id);
    }
    return 0;
}

static int run_cmd_item(LockfastSession *session, const CliOptions *opts) {
    int64_t id = 0;
    ServiceStatus svc_st = SVC_OK;
    char err_buf[256] = {0};
    if (!service_resolve_item_id(session, opts->target, &id, &svc_st, err_buf, sizeof(err_buf))) {
        return cli_print_service_err(opts->json_out, svc_st, err_buf);
    }
    if (strcmp(opts->item_action, "delete") == 0 && !opts->opt_yes) {
        return cli_print_service_err(opts->json_out, SVC_INVALID,
                                     "Permanent deletion requires --yes");
    }

    char rev_out[DB_REVISION_CAP] = {0};
    if (!service_set_lifecycle(session, id, opts->opt_expected_rev, opts->item_action,
                               rev_out, sizeof(rev_out), &svc_st, err_buf, sizeof(err_buf))) {
        return cli_print_service_err(opts->json_out, svc_st, err_buf);
    }
    if (opts->json_out) {
        printf("{\"ok\":true,\"id\":%" PRId64 ",\"action\":", id);
        bj_fprint_json_str(stdout, opts->item_action);
        fputs(",\"revision\":", stdout);
        bj_fprint_json_str(stdout, rev_out);
        fputs("}\n", stdout);
        fflush(stdout);
    } else {
        printf("Item #%" PRId64 ": %s complete.\n", id, opts->item_action);
    }
    return 0;
}

static int run_cmd_migrate(LockfastSession *session,
                           const CliOptions *opts,
                           const char *vault_path,
                           const char *verified_pw) {
    char *pw = sodium_malloc(MAX_PASS_LEN);
    if (!pw) {
        return cli_print_service_err(opts->json_out, SVC_ERR, "Out of locked memory");
    }
    memset(pw, 0, MAX_PASS_LEN);
    if (verified_pw && verified_pw[0] != '\0') {
        snprintf(pw, MAX_PASS_LEN, "%s", verified_pw);
    } else {
        InputStatus ist = read_password("Confirm master password: ", pw, MAX_PASS_LEN);
        if (ist != INPUT_OK || pw[0] == '\0') {
            free_secret(pw);
            return cli_print_service_err(opts->json_out, SVC_LOCKED, "Master password confirmation required");
        }
    }

    char bk_buf[1400] = {0};
    const char *bk_path = opts->opt_backup;
    if (!bk_path || bk_path[0] == '\0') {
        uint32_t rnd = randombytes_random();
        time_t now = time(NULL);
        int bn = snprintf(bk_buf, sizeof(bk_buf), "%s.pre-v4-%" PRId64 "-%08" PRIx32 ".bk4",
                          vault_path, (int64_t)(now > 0 ? now : 0), rnd);
        if (bn > 0 && (size_t)bn < sizeof(bk_buf)) bk_path = bk_buf;
    }

    size_t backfilled = 0U;
    ServiceStatus svc_st = SVC_OK;
    char err_buf[256] = {0};
    bool svc_ok = service_migrate_v4(session, pw, bk_path, &backfilled, &svc_st, err_buf, sizeof(err_buf));
    free_secret(pw);

    if (!svc_ok) {
        return cli_print_service_err(opts->json_out, svc_st, err_buf);
    }
    if (opts->json_out) {
        printf("{\"ok\":true,\"extSchemaVersion\":4,\"backfilled\":%zu,\"backupPath\":", backfilled);
        bj_fprint_json_str(stdout, bk_path ? bk_path : "");
        fputs("}\n", stdout);
        fflush(stdout);
    } else {
        printf("Migrated vault to v4 schema (%zu items backfilled, backup: %s).\n",
               backfilled, bk_path ? bk_path : "in-memory verified");
    }
    return 0;
}

static int run_cmd_get_or_totp(LockfastSession *session, const CliOptions *opts) {
    int64_t id = 0;
    ServiceStatus svc_st = SVC_OK;
    char err_buf[256] = {0};
    if (!service_resolve_item_id(session, opts->target, &id, &svc_st, err_buf, sizeof(err_buf))) {
        return cli_print_service_err(opts->json_out, svc_st, err_buf);
    }

    if (opts->cmd == CMD_GET && opts->json_out) {
        ServiceItemDetail detail;
        if (!service_get_item(session, id, &detail, &svc_st, err_buf, sizeof(err_buf))) {
            return cli_print_service_err(true, svc_st, err_buf);
        }
        cli_emit_detail_json(&detail, opts->reveal);
        service_detail_free(&detail);
        return 0;
    }

    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        return cli_print_service_err(opts->json_out, SVC_ERR, "Out of locked memory");
    }
    memset(entry, 0, sizeof(*entry));
    if (!session_get_entry(session, id, entry)) {
        free_secret(entry);
        return cli_print_service_err(opts->json_out, SVC_NOT_FOUND, "Entry not found or decryption failed");
    }

    int rc = 1;
    if (opts->cmd == CMD_GET) {
        if (opts->reveal) {
            print_sanitized(entry->password);
            printf("\n");
            rc = 0;
        } else if (clipboard_copy_secret(entry->password)) {
            printf("Password for '");
            print_sanitized(entry->title);
            printf("' (#%" PRId64 ") copied to clipboard (will auto-clear in %d seconds).\n",
                   entry->id, CLIPBOARD_CLEAR_SEC);
            rc = 0;
        } else {
            fprintf(stderr, "Error: clipboard unavailable or copy failed (pass --reveal to print).\n");
        }
    } else {
        if (entry->totp[0] == '\0') {
            free_secret(entry);
            return cli_print_service_err(opts->json_out, SVC_NOT_FOUND, "No TOTP secret configured");
        }
        char code[16];
        memset(code, 0, sizeof(code));
        uint32_t rem_sec = 0;
        time_t now = time(NULL);
        if (now < 0 || !totp_generate(entry->totp, (int64_t)now, code, sizeof(code), &rem_sec)) {
            crypto_wipe(code, sizeof(code));
            free_secret(entry);
            return cli_print_service_err(opts->json_out, SVC_ERR, "Failed to compute TOTP code");
        }
        if (opts->json_out) {
            printf("{\"ok\":true,\"id\":%" PRId64 ",\"totpRemainingSec\":%u", entry->id, rem_sec);
            if (opts->reveal) {
                fputs(",\"code\":", stdout);
                bj_fprint_json_str(stdout, code);
            } else {
                bool copied = clipboard_copy_secret(code);
                printf(",\"copied\":%s", copied ? "true" : "false");
                if (copied) rc = 0;
                goto totp_json_end;
            }
            rc = 0;
        totp_json_end:
            fputs("}\n", stdout);
            fflush(stdout);
        } else if (opts->reveal) {
            printf("%s (%us left)\n", code, rem_sec);
            rc = 0;
        } else if (clipboard_copy_secret(code)) {
            printf("TOTP for '");
            print_sanitized(entry->title);
            printf("' copied to clipboard (%us left; auto-clears in %d seconds).\n",
                   rem_sec, CLIPBOARD_CLEAR_SEC);
            rc = 0;
        } else {
            fprintf(stderr, "Error: clipboard unavailable or copy failed (pass --reveal to print).\n");
        }
        crypto_wipe(code, sizeof(code));
    }

    free_secret(entry);
    return rc;
}

static bool unlock_existing_vault(LockfastSession *session,
                                  char *pass1,
                                  char *opt_keep_pw,
                                  int *out_exit_code) {
    bool unlocked = false;
    for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
        InputStatus st = read_password("Enter master password: ", pass1, MAX_PASS_LEN);
        if (st != INPUT_OK) {
            if (!report_bad_input(st, "Master password", MAX_PASS_LEN - 1U)) {
                if (g_term_signal != 0) {
                    *out_exit_code = 128 + (int)g_term_signal;
                } else if (g_timed_out) {
                    *out_exit_code = 0;
                } else {
                    *out_exit_code = (int)SVC_LOCKED;
                }
                return false;
            }
            crypto_wipe(pass1, MAX_PASS_LEN);
            continue;
        }

        unlocked = session_unlock(session, pass1);
        if (unlocked && opt_keep_pw) {
            snprintf(opt_keep_pw, MAX_PASS_LEN, "%s", pass1);
        }
        crypto_wipe(pass1, MAX_PASS_LEN);

        if (g_term_signal != 0) {
            *out_exit_code = 128 + (int)g_term_signal;
            return false;
        }
        if (unlocked) {
            return true;
        }

        int remaining = MAX_UNLOCK_ATTEMPTS - attempt - 1;
        if (remaining > 0) {
            fprintf(cli_prompt_out(),
                    "Access denied: wrong master password (%d attempt%s remaining).\n",
                    remaining, remaining == 1 ? "" : "s");
        }
    }

    fprintf(cli_prompt_out(), "Access denied: maximum unlock attempts exceeded.\n");
    *out_exit_code = (int)SVC_LOCKED;
    return false;
}

int main(int argc, char **argv) {
    (void)setlocale(LC_CTYPE, "");

    CliOptions opts;
    if (!parse_cli_args(argc, argv, &opts)) {
        print_usage(argc > 0 ? argv[0] : "lockfast");
        return 1;
    }
    if (opts.show_help) {
        print_usage(argc > 0 ? argv[0] : "lockfast");
        return 0;
    }
    if (opts.show_version) {
        printf("lockfast %s\n", LOCKFAST_VERSION);
        return 0;
    }

    g_prompt_to_stderr = opts.json_out;

    if (!harden_process()) {
        return cli_print_service_err(opts.json_out, SVC_ERR, "Failed to apply process security hardening");
    }

    if (!crypto_init()) {
        cleanup_signal_pipe();
        return cli_print_service_err(opts.json_out, SVC_ERR, "Failed to initialize libsodium");
    }

    if (opts.cmd == CMD_SCHEMA || opts.cmd == CMD_GEN) {
        if (!opts.no_sandbox &&
            lockfast_sandbox_apply_client(NULL, NULL, NULL, NULL) == SANDBOX_ERROR) {
            cleanup_signal_pipe();
            return cli_print_service_err(opts.json_out, SVC_ERR, "Failed to apply Landlock sandbox");
        }
        int cmd_rc = (opts.cmd == CMD_SCHEMA) ? run_cmd_schema() : run_cmd_gen(&opts);
        cleanup_signal_pipe();
        clipboard_reap_cleaner(false);
        return cmd_rc;
    }
    if (opts.cmd == CMD_AGENT) {
        int agent_rc = run_cmd_agent(&opts);
        cleanup_signal_pipe();
        clipboard_reap_cleaner(false);
        return agent_rc;
    }
    if (opts.cmd == CMD_VAULT || opts.cmd == CMD_NAMESPACE || opts.cmd == CMD_COLLECTION) {
        int p4_rc = run_cmd_p4_registry(&opts);
        cleanup_signal_pipe();
        clipboard_reap_cleaner(false);
        return p4_rc;
    }
    if (opts.cmd == CMD_COPY || opts.cmd == CMD_MOVE) {
        int x_rc = run_cmd_p4_transfer(&opts);
        cleanup_signal_pipe();
        clipboard_reap_cleaner(false);
        return x_rc;
    }

    char default_vault_path[4096];
    const char *vault_path = opts.vault_override;
    if (!vault_path) {
        if (!db_default_vault_path(default_vault_path, sizeof(default_vault_path))) {
            cleanup_signal_pipe();
            return cli_print_service_err(opts.json_out, SVC_ERR, "Failed resolving vault path");
        }
        vault_path = default_vault_path;
    }

    char sock_path[108];
    bool use_agent = (!opts.no_agent && agent_default_socket_path(sock_path, sizeof(sock_path)));

    LockfastSession session;
    session_init(&session, g_idle_timeout_sec);
    bool initialized = false;
    if (!session_open(&session, vault_path, &initialized)) {
        cleanup_signal_pipe();
        return cli_print_service_err(opts.json_out, SVC_ERR, "Failed to open vault");
    }
    g_active_session = &session;

    if (!initialized && opts.cmd != CMD_INTERACTIVE) {
        g_active_session = NULL;
        session_lock(&session);
        cleanup_signal_pipe();
        return cli_print_service_err(opts.json_out, SVC_LOCKED, "Vault is not initialized");
    }

    if (opts.cmd != CMD_INTERACTIVE && !opts.no_sandbox) {
        char vault_dir[4096];
        char sock_dir[108];
        char target_dir[4096];
        const char *vdir = lockfast_sandbox_parent_dir(vault_path, vault_dir, sizeof(vault_dir))
                               ? vault_dir : NULL;
        const char *sdir = (use_agent &&
                            lockfast_sandbox_parent_dir(sock_path, sock_dir, sizeof(sock_dir)))
                               ? sock_dir : NULL;
        const char *extra_ro = NULL;
        const char *extra_rw = NULL;
        if (opts.cmd == CMD_IMPORT &&
            lockfast_sandbox_parent_dir(opts.target, target_dir, sizeof(target_dir))) {
            extra_ro = target_dir;
        } else if (opts.cmd == CMD_EXPORT &&
                   lockfast_sandbox_parent_dir(opts.target, target_dir, sizeof(target_dir))) {
            extra_rw = target_dir;
        } else if (opts.cmd == CMD_MIGRATE && opts.opt_backup &&
                   lockfast_sandbox_parent_dir(opts.opt_backup, target_dir, sizeof(target_dir))) {
            extra_rw = target_dir;
        }
        if (lockfast_sandbox_apply_client(vdir, sdir, extra_ro, extra_rw) == SANDBOX_ERROR) {
            g_active_session = NULL;
            session_lock(&session);
            cleanup_signal_pipe();
            return cli_print_service_err(opts.json_out, SVC_ERR, "Failed to apply Landlock sandbox");
        }
    }

    char *pass1 = sodium_malloc(MAX_PASS_LEN);
    char *pass2 = sodium_malloc(MAX_PASS_LEN);
    char *mig_pw = (opts.cmd == CMD_MIGRATE) ? sodium_malloc(MAX_PASS_LEN) : NULL;
    if (!pass1 || !pass2 || (opts.cmd == CMD_MIGRATE && !mig_pw)) {
        free_secret(mig_pw);
        free_secret(pass2);
        free_secret(pass1);
        g_active_session = NULL;
        session_lock(&session);
        cleanup_signal_pipe();
        return cli_print_service_err(opts.json_out, SVC_ERR, "Out of locked memory");
    }

    memset(pass1, 0, MAX_PASS_LEN);
    memset(pass2, 0, MAX_PASS_LEN);
    if (mig_pw) memset(mig_pw, 0, MAX_PASS_LEN);

    int exit_code = 0;

    if (opts.cmd == CMD_EMERGENCY && opts.em_sub == EM_SUB_RECOVER) {
        free_secret(pass2);
        free_secret(pass1);
        pass2 = NULL;
        pass1 = NULL;
        exit_code = run_cmd_emergency_recover(&session,
                                              vault_path,
                                              use_agent,
                                              use_agent ? sock_path : NULL);
        goto shutdown;
    }

    if (!initialized) {
        printf("Creating new encrypted vault (%s)\n", vault_path);
        bool fatal = false;
        if (!prompt_new_master_password(pass1, pass2, MAX_PASS_LEN, &fatal)) {
            if (g_term_signal != 0) {
                exit_code = 128 + (int)g_term_signal;
            } else if (g_timed_out) {
                exit_code = 0;
            } else {
                exit_code = 1;
            }
            goto shutdown;
        }
        free_secret(pass2);
        pass2 = NULL;

        printf("Deriving KEK and initializing DEK with Argon2id...\n");
        bool ok = session_create(&session, pass1);
        free_secret(pass1);
        pass1 = NULL;

        if (!ok || g_term_signal != 0) {
            if (!ok) {
                fprintf(stderr, "Failed to initialize vault.\n");
            }
            exit_code = (g_term_signal != 0) ? (128 + (int)g_term_signal) : 1;
            goto shutdown;
        }
        if (use_agent) {
            (void)session_cache_in_agent(&session, vault_path, sock_path);
        }
        printf("Vault initialized and unlocked.\n");
    } else {
        free_secret(pass2);
        pass2 = NULL;

        if (use_agent && session_unlock_via_agent(&session, vault_path, sock_path)) {
            free_secret(pass1);
            pass1 = NULL;
            if (opts.cmd == CMD_INTERACTIVE) {
                printf("Vault unlocked via lockfast-agent.\n");
            }
        } else {
            bool ok = unlock_existing_vault(&session, pass1, mig_pw, &exit_code);
            free_secret(pass1);
            pass1 = NULL;
            if (!ok) {
                if (opts.json_out) {
                    (void)cli_print_service_err(true, SVC_LOCKED, "Vault unlock failed");
                }
                goto shutdown;
            }
            if (use_agent) {
                (void)session_cache_in_agent(&session, vault_path, sock_path);
            }
            if (opts.cmd == CMD_INTERACTIVE) {
                printf("Vault unlocked.\n");
            }
        }
    }

    if (opts.cmd == CMD_LIST) {
        exit_code = run_cmd_list(&session, &opts);
        goto shutdown;
    }
    if (opts.cmd == CMD_GET || opts.cmd == CMD_TOTP) {
        exit_code = run_cmd_get_or_totp(&session, &opts);
        goto shutdown;
    }
    if (opts.cmd == CMD_ADD) {
        exit_code = run_cmd_add(&session, &opts);
        goto shutdown;
    }
    if (opts.cmd == CMD_EDIT) {
        exit_code = run_cmd_edit(&session, &opts);
        goto shutdown;
    }
    if (opts.cmd == CMD_ITEM) {
        exit_code = run_cmd_item(&session, &opts);
        goto shutdown;
    }
    if (opts.cmd == CMD_MIGRATE) {
        exit_code = run_cmd_migrate(&session, &opts, vault_path, mig_pw);
        free_secret(mig_pw);
        mig_pw = NULL;
        goto shutdown;
    }
    if (opts.cmd == CMD_EMERGENCY) {
        switch (opts.em_sub) {
        case EM_SUB_SETUP:
            exit_code = run_cmd_emergency_setup(&session, &opts);
            break;
        case EM_SUB_STATUS:
            exit_code = run_cmd_emergency_status(&session);
            break;
        case EM_SUB_REVOKE:
            exit_code = run_cmd_emergency_revoke(&session,
                                                 &opts,
                                                 vault_path,
                                                 use_agent,
                                                 use_agent ? sock_path : NULL);
            break;
        case EM_SUB_RECOVER:
            exit_code = 1;
            break;
        }
        goto shutdown;
    }
    if (opts.cmd == CMD_EXPORT) {
        CliTransferFmt fmt = XFER_FMT_LOCKFAST;
        if (opts.xfer_fmt == XFER_FMT_BW_JSON ||
            opts.xfer_fmt == XFER_FMT_BW_ENC_JSON ||
            opts.xfer_fmt == XFER_FMT_BW_ORG_JSON ||
            opts.xfer_fmt == XFER_FMT_BW_ORG_ENC_JSON ||
            opts.xfer_fmt == XFER_FMT_PROTON_ZIP ||
            opts.xfer_fmt == XFER_FMT_PROTON_JSON ||
            opts.xfer_fmt == XFER_FMT_PROTON_PGP_ZIP ||
            opts.xfer_fmt == XFER_FMT_PROTON_PGP) {
            fmt = opts.xfer_fmt;
        }
        bool stream_abort = false;
        bool success = false;
        (void)exec_export_file(&session, fmt, opts.target, &stream_abort, &success);
        if (g_term_signal != 0) {
            exit_code = 128 + (int)g_term_signal;
        } else if (g_timed_out) {
            exit_code = 0;
        } else {
            exit_code = success ? 0 : 1;
        }
        goto shutdown;
    }
    if (opts.cmd == CMD_IMPORT) {
        CliTransferFmt fmt = opts.xfer_fmt;
        if (fmt == XFER_FMT_AUTO) {
            if (ends_with_ci(opts.target, ".csv")) {
                fmt = XFER_FMT_CSV;
            } else if (ends_with_ci(opts.target, ".zip")) {
                fmt = XFER_FMT_ZIP_AUTO;
            } else if (ends_with_ci(opts.target, ".pgp") || ends_with_ci(opts.target, ".asc")) {
                fmt = XFER_FMT_PROTON_PGP;
            } else if (ends_with_ci(opts.target, ".json")) {
                fmt = XFER_FMT_JSON_AUTO;
            } else {
                fmt = XFER_FMT_LOCKFAST;
            }
        }
        bool stream_abort = false;
        bool success = false;
        (void)exec_import_file(&session, fmt, opts.target, &stream_abort, &success);
        if (g_term_signal != 0) {
            exit_code = 128 + (int)g_term_signal;
        } else if (g_timed_out) {
            exit_code = 0;
        } else {
            exit_code = success ? 0 : 1;
        }
        goto shutdown;
    }

    for (;;) {
        if (g_term_signal != 0 || g_timed_out) {
            break;
        }

        printf("\n[1] Add  [2] List  [3] Search  [4] View  [5] Edit  [6] Delete  [7] Gen password  [8] Change master password  [9] Export  [10] Import  [0] Lock & Exit\n> ");
        fflush(stdout);

        char cmd[16];
        InputStatus st = read_line(cmd, sizeof(cmd));
        if (st == INPUT_EOF) {
            printf("\n");
            break;
        }
        if (st == INPUT_INTERRUPTED || st == INPUT_TIMEOUT || st == INPUT_ERROR) {
            break;
        }
        if (st == INPUT_INVALID_CHAR) {
            printf("Command contains disallowed control characters.\n");
            continue;
        }
        if (st == INPUT_TOO_LONG) {
            printf("Command too long.\n");
            continue;
        }

        if (strcmp(cmd, "1") == 0) {
            if (!handle_add(&session)) {
                break;
            }
        } else if (strcmp(cmd, "2") == 0) {
            if (!handle_list(&session, NULL)) {
                break;
            }
        } else if (strcmp(cmd, "3") == 0) {
            char query[128];
            printf("Search term: ");
            fflush(stdout);
            InputStatus qst = read_line(query, sizeof(query));
            if (qst == INPUT_EOF) {
                printf("\n");
                break;
            }
            if (qst == INPUT_INTERRUPTED || qst == INPUT_TIMEOUT || qst == INPUT_ERROR) {
                break;
            }
            if (qst == INPUT_INVALID_CHAR) {
                printf("Search term contains disallowed control characters.\n");
                continue;
            }
            if (qst == INPUT_TOO_LONG) {
                printf("Search term too long (maximum %zu characters).\n", sizeof(query) - 1U);
                continue;
            }
            if (!handle_list(&session, query)) {
                break;
            }
        } else if (strcmp(cmd, "4") == 0) {
            if (!handle_view(&session)) {
                break;
            }
        } else if (strcmp(cmd, "5") == 0) {
            if (!handle_edit(&session)) {
                break;
            }
        } else if (strcmp(cmd, "6") == 0) {
            if (!handle_delete(&session)) {
                break;
            }
        } else if (strcmp(cmd, "7") == 0) {
            char *gen = sodium_malloc(33U);
            if (!gen) {
                fprintf(stderr, "Error: out of locked memory.\n");
                continue;
            }
            crypto_generate_password(gen, 24U);
            bool cont = present_secret_password(gen);
            free_secret(gen);
            if (!cont) {
                break;
            }
        } else if (strcmp(cmd, "8") == 0) {
            if (!handle_change_master_password(&session, vault_path, use_agent, sock_path)) {
                break;
            }
        } else if (strcmp(cmd, "9") == 0) {
            if (!handle_export(&session)) {
                break;
            }
        } else if (strcmp(cmd, "10") == 0) {
            if (!handle_import(&session)) {
                break;
            }
        } else if (strcmp(cmd, "0") == 0) {
            break;
        } else {
            printf("Unknown option.\n");
        }
    }

shutdown:
    free_secret(mig_pw);
    free_secret(pass2);
    free_secret(pass1);
    int sig = (int)g_term_signal;
    g_active_session = NULL;
    session_lock(&session);
    cleanup_signal_pipe();
    clipboard_reap_cleaner(false);

    if (sig != 0) {
        printf("\nInterrupted; vault locked and memory wiped.\n");
        return 128 + sig;
    }

    if (g_timed_out) {
        printf("\nIdle timeout reached; vault locked and memory wiped.\n");
        return 0;
    }

    if (opts.cmd == CMD_INTERACTIVE && exit_code == 0) {
        printf("Vault locked and memory wiped.\n");
    }
    return exit_code;
}
