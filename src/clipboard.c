#define _POSIX_C_SOURCE 200809L

#include "clipboard.h"
#include "crypto.h"
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define CLIP_PATH_BUF 4096U
#define CLIP_MAX_READ_BYTES (1024U * 1024U)
#ifndef S_ISVTX
#define CLIP_STICKY_BIT 01000U
#else
#define CLIP_STICKY_BIT ((unsigned int)S_ISVTX)
#endif

typedef enum {
    CLIP_NONE = 0,
    CLIP_WL_COPY,
    CLIP_XCLIP
} ClipBackend;

static pid_t g_clip_cleaner_pid = -1;

static bool is_safe_component_chain(const char *dir) {
    if (!dir || dir[0] != '/') {
        return false;
    }

    size_t raw_len = strlen(dir);
    while (raw_len > 1U && dir[raw_len - 1U] == '/') {
        raw_len--;
    }
    if (raw_len == 0U || raw_len >= CLIP_PATH_BUF) {
        return false;
    }

    uid_t euid = geteuid();
    char prefix[CLIP_PATH_BUF];
    memcpy(prefix, dir, raw_len);
    prefix[raw_len] = '\0';

    struct stat lst;
    struct stat st;
    if (lstat("/", &lst) != 0 || stat("/", &st) != 0 || !S_ISDIR(st.st_mode)) {
        return false;
    }
    if (st.st_uid != 0U && st.st_uid != euid) {
        return false;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0U) {
        return false;
    }

    if (raw_len == 1U) {
        return false;
    }

    size_t i = 1U;
    while (i < raw_len) {
        size_t start = i;
        while (i < raw_len && prefix[i] != '/') {
            i++;
        }
        size_t comp_len = i - start;
        if (comp_len == 0U ||
            (comp_len == 1U && prefix[start] == '.') ||
            (comp_len == 2U && prefix[start] == '.' && prefix[start + 1U] == '.')) {
            return false;
        }

        char saved = prefix[i];
        prefix[i] = '\0';
        bool is_final = (i == raw_len);

        if (lstat(prefix, &lst) != 0) {
            return false;
        }
        if (S_ISLNK(lst.st_mode)) {
            if (lst.st_uid != 0U && lst.st_uid != euid) {
                return false;
            }
        }
        if (stat(prefix, &st) != 0 || !S_ISDIR(st.st_mode)) {
            return false;
        }
        if (st.st_uid != 0U && st.st_uid != euid) {
            return false;
        }
        if (is_final) {
            if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0U) {
                return false;
            }
        } else {
            bool writable = ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0U);
            bool sticky_root = (st.st_uid == 0U && ((unsigned int)st.st_mode & CLIP_STICKY_BIT) != 0U);
            if (writable && !sticky_root) {
                return false;
            }
        }

        prefix[i] = saved;
        if (i < raw_len && prefix[i] == '/') {
            i++;
        }
    }

    return true;
}

static bool verify_safe_tool_in_dir(const char *dir, const char *cmd,
                                    char *out_path, size_t out_cap) {
    if (!dir || !cmd || cmd[0] == '\0' || strchr(cmd, '/') != NULL ||
        !out_path || out_cap == 0U) {
        return false;
    }
    if (!is_safe_component_chain(dir)) {
        return false;
    }

    size_t dir_len = strlen(dir);
    while (dir_len > 1U && dir[dir_len - 1U] == '/') {
        dir_len--;
    }
    size_t cmd_len = strlen(cmd);
    if (dir_len + 1U + cmd_len + 1U > out_cap ||
        dir_len + 1U + cmd_len + 1U > CLIP_PATH_BUF) {
        return false;
    }

    char full[CLIP_PATH_BUF];
    memcpy(full, dir, dir_len);
    full[dir_len] = '/';
    memcpy(full + dir_len + 1U, cmd, cmd_len + 1U);

    uid_t euid = geteuid();
    struct stat lst;
    struct stat st;
    if (lstat(full, &lst) != 0) {
        return false;
    }
    if (S_ISLNK(lst.st_mode) && lst.st_uid != 0U && lst.st_uid != euid) {
        return false;
    }
    if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    if (st.st_uid != 0U && st.st_uid != euid) {
        return false;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0U) {
        return false;
    }
    if (access(full, X_OK) != 0) {
        return false;
    }

    memcpy(out_path, full, dir_len + 1U + cmd_len + 1U);
    return true;
}

static bool resolve_safe_tool(const char *cmd, char *out_path, size_t out_cap) {
    if (!cmd || !out_path || out_cap == 0U) {
        return false;
    }
    out_path[0] = '\0';

    const char *path_env = getenv("PATH");
    if (path_env && path_env[0] != '\0') {
        const char *p = path_env;
        while (*p != '\0') {
            const char *colon = strchr(p, ':');
            size_t dir_len = colon ? (size_t)(colon - p) : strlen(p);
            if (dir_len > 0U && dir_len < CLIP_PATH_BUF) {
                char dir[CLIP_PATH_BUF];
                memcpy(dir, p, dir_len);
                dir[dir_len] = '\0';
                if (verify_safe_tool_in_dir(dir, cmd, out_path, out_cap)) {
                    return true;
                }
            }
            if (!colon) {
                break;
            }
            p = colon + 1;
        }
        return false;
    }

    static const char *const k_trusted_dirs[] = {
        "/usr/bin",
        "/bin",
        "/usr/local/bin"
    };
    for (size_t i = 0; i < sizeof(k_trusted_dirs) / sizeof(k_trusted_dirs[0]); i++) {
        if (verify_safe_tool_in_dir(k_trusted_dirs[i], cmd, out_path, out_cap)) {
            return true;
        }
    }
    return false;
}

static ClipBackend detect_clipboard_backend(char *write_path, size_t write_cap,
                                            char *read_path, size_t read_cap) {
    if (write_path && write_cap > 0U) {
        write_path[0] = '\0';
    }
    if (read_path && read_cap > 0U) {
        read_path[0] = '\0';
    }

    const char *wayland = getenv("WAYLAND_DISPLAY");
    char tmp_write[CLIP_PATH_BUF];
    char tmp_read[CLIP_PATH_BUF];
    if (wayland && wayland[0] != '\0' &&
        resolve_safe_tool("wl-copy", tmp_write, sizeof(tmp_write))) {
        if (write_path && write_cap > 0U) {
            snprintf(write_path, write_cap, "%s", tmp_write);
        }
        if (read_path && read_cap > 0U) {
            if (resolve_safe_tool("wl-paste", tmp_read, sizeof(tmp_read))) {
                snprintf(read_path, read_cap, "%s", tmp_read);
            } else {
                read_path[0] = '\0';
            }
        }
        return CLIP_WL_COPY;
    }

    const char *x11 = getenv("DISPLAY");
    if (x11 && x11[0] != '\0' &&
        resolve_safe_tool("xclip", tmp_write, sizeof(tmp_write))) {
        if (write_path && write_cap > 0U) {
            snprintf(write_path, write_cap, "%s", tmp_write);
        }
        if (read_path && read_cap > 0U) {
            snprintf(read_path, read_cap, "%s", tmp_write);
        }
        return CLIP_XCLIP;
    }
    return CLIP_NONE;
}

static unsigned int resolve_clipboard_clear_delay(void) {
    const char *env = getenv("LOCKFAST_CLIPBOARD_CLEAR_SEC");
    if (!env || env[0] == '\0') {
        return CLIPBOARD_CLEAR_SEC;
    }
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(env, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < 1UL || v > 300UL) {
        return CLIPBOARD_CLEAR_SEC;
    }
    return (unsigned int)v;
}

static void reset_child_signals(void) {
    struct sigaction sa_dfl;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    sa_dfl.sa_handler = SIG_DFL;
    (void)sigaction(SIGPIPE, &sa_dfl, NULL);
    (void)sigaction(SIGINT, &sa_dfl, NULL);
    (void)sigaction(SIGTERM, &sa_dfl, NULL);
    (void)sigaction(SIGHUP, &sa_dfl, NULL);

    sigset_t empty;
    sigemptyset(&empty);
    (void)sigprocmask(SIG_SETMASK, &empty, NULL);
}

static void close_fds_from(int min_fd) {
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 4096) {
        max_fd = 4096;
    }
    for (int fd = min_fd; fd < (int)max_fd; fd++) {
        (void)close(fd);
    }
}

static bool write_all_fd(int fd, const char *buf, size_t len) {
    struct sigaction sa_ign, sa_old;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    bool sigpipe_saved = (sigaction(SIGPIPE, &sa_ign, &sa_old) == 0);

    size_t written = 0;
    bool ok = true;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        written += (size_t)n;
    }

    if (sigpipe_saved) {
        (void)sigaction(SIGPIPE, &sa_old, NULL);
    }
    return ok;
}

static bool clipboard_read_digest(ClipBackend backend, const char *read_path,
                                  uint8_t out_hash[crypto_generichash_BYTES]) {
    if (!read_path || read_path[0] == '\0' || !out_hash) {
        return false;
    }

    int rpipe[2];
    if (pipe(rpipe) != 0) {
        return false;
    }
    (void)fcntl(rpipe[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(rpipe[1], F_SETFD, FD_CLOEXEC);

    pid_t rpid = fork();
    if (rpid < 0) {
        close(rpipe[0]);
        close(rpipe[1]);
        return false;
    }

    if (rpid == 0) {
        reset_child_signals();
        if (dup2(rpipe[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        close(rpipe[0]);
        close(rpipe[1]);
        close_fds_from(STDERR_FILENO + 1);

        if (backend == CLIP_WL_COPY) {
            char arg0[] = "wl-paste";
            char arg1[] = "--no-newline";
            char *argv[] = {arg0, arg1, NULL};
            execv(read_path, argv);
        } else {
            char arg0[] = "xclip";
            char arg1[] = "-selection";
            char arg2[] = "clipboard";
            char arg3[] = "-out";
            char *argv[] = {arg0, arg1, arg2, arg3, NULL};
            execv(read_path, argv);
        }
        _exit(127);
    }

    close(rpipe[1]);
    crypto_generichash_state st;
    if (crypto_generichash_init(&st, NULL, 0U, crypto_generichash_BYTES) != 0) {
        close(rpipe[0]);
        while (waitpid(rpid, NULL, 0) < 0 && errno == EINTR) {
        }
        return false;
    }

    uint8_t buf[4096];
    size_t total = 0U;
    bool overflow = false;
    bool read_err = false;
    for (;;) {
        ssize_t n = read(rpipe[0], buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            read_err = true;
            break;
        }
        if (n == 0) {
            break;
        }
        size_t chunk = (size_t)n;
        if (chunk > CLIP_MAX_READ_BYTES - total) {
            overflow = true;
            break;
        }
        total += chunk;
        if (crypto_generichash_update(&st, buf, (unsigned long long)chunk) != 0) {
            read_err = true;
            break;
        }
    }
    crypto_wipe(buf, sizeof(buf));
    close(rpipe[0]);

    int rstatus = 0;
    while (waitpid(rpid, &rstatus, 0) < 0) {
        if (errno != EINTR) {
            crypto_wipe(&st, sizeof(st));
            return false;
        }
    }

    bool ok = false;
    if (!overflow && !read_err && WIFEXITED(rstatus) && WEXITSTATUS(rstatus) == 0) {
        ok = (crypto_generichash_final(&st, out_hash, crypto_generichash_BYTES) == 0);
    }
    crypto_wipe(&st, sizeof(st));
    return ok;
}

bool clipboard_available(void) {
    return detect_clipboard_backend(NULL, 0U, NULL, 0U) != CLIP_NONE;
}

void clipboard_reap_cleaner(bool kill_existing) {
    if (g_clip_cleaner_pid <= 0) {
        return;
    }
    if (kill_existing) {
        (void)kill(-g_clip_cleaner_pid, SIGTERM);
        (void)kill(g_clip_cleaner_pid, SIGTERM);
        while (waitpid(g_clip_cleaner_pid, NULL, 0) < 0 && errno == EINTR) {
        }
        g_clip_cleaner_pid = -1;
    } else {
        pid_t rc = waitpid(g_clip_cleaner_pid, NULL, WNOHANG);
        if (rc == g_clip_cleaner_pid || (rc < 0 && errno == ECHILD)) {
            g_clip_cleaner_pid = -1;
        }
    }
}

bool clipboard_copy_secret(const char *secret) {
    if (!secret || sodium_init() < 0) {
        return false;
    }

    char write_path[CLIP_PATH_BUF];
    char read_path[CLIP_PATH_BUF];
    ClipBackend backend = detect_clipboard_backend(
        write_path, sizeof(write_path), read_path, sizeof(read_path));
    if (backend == CLIP_NONE) {
        return false;
    }

    clipboard_reap_cleaner(true);

    size_t secret_len = strlen(secret);
    uint8_t copied_hash[crypto_generichash_BYTES];
    memset(copied_hash, 0, sizeof(copied_hash));
    if (secret_len > 0U &&
        crypto_generichash(copied_hash, sizeof(copied_hash),
                           (const uint8_t *)secret, (unsigned long long)secret_len,
                           NULL, 0U) != 0) {
        crypto_wipe(copied_hash, sizeof(copied_hash));
        return false;
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        crypto_wipe(copied_hash, sizeof(copied_hash));
        return false;
    }
    (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        crypto_wipe(copied_hash, sizeof(copied_hash));
        return false;
    }

    if (pid == 0) {
        reset_child_signals();
        crypto_wipe(copied_hash, sizeof(copied_hash));
        if (dup2(pipefd[0], STDIN_FILENO) < 0) {
            _exit(127);
        }
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        close_fds_from(STDERR_FILENO + 1);

        if (backend == CLIP_WL_COPY) {
            if (secret[0] == '\0') {
                char arg0[] = "wl-copy";
                char arg1[] = "--clear";
                char *argv[] = {arg0, arg1, NULL};
                execv(write_path, argv);
            } else {
                char arg0[] = "wl-copy";
                char *argv[] = {arg0, NULL};
                execv(write_path, argv);
            }
        } else {
            char arg0[] = "xclip";
            char arg1[] = "-selection";
            char arg2[] = "clipboard";
            char arg3[] = "-in";
            char *argv[] = {arg0, arg1, arg2, arg3, NULL};
            execv(write_path, argv);
        }
        _exit(127);
    }

    close(pipefd[0]);
    bool wrote = write_all_fd(pipefd[1], secret, secret_len);
    close(pipefd[1]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            crypto_wipe(copied_hash, sizeof(copied_hash));
            return false;
        }
    }
    if (!wrote || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        crypto_wipe(copied_hash, sizeof(copied_hash));
        return false;
    }

    if (secret_len == 0U) {
        crypto_wipe(copied_hash, sizeof(copied_hash));
        return true;
    }

    unsigned int delay_sec = resolve_clipboard_clear_delay();
    pid_t cleaner = fork();
    if (cleaner == 0) {
        reset_child_signals();
        (void)setsid();
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        close_fds_from(STDERR_FILENO + 1);

        unsigned int rem = delay_sec;
        while (rem > 0U) {
            rem = sleep(rem);
        }

        uint8_t cur_hash[crypto_generichash_BYTES];
        memset(cur_hash, 0, sizeof(cur_hash));
        bool matches = false;
        if (clipboard_read_digest(backend, read_path, cur_hash)) {
            matches = (sodium_memcmp(cur_hash, copied_hash, sizeof(cur_hash)) == 0);
        }
        crypto_wipe(cur_hash, sizeof(cur_hash));
        crypto_wipe(copied_hash, sizeof(copied_hash));

        if (!matches) {
            _exit(0);
        }

        if (backend == CLIP_WL_COPY) {
            char arg0[] = "wl-copy";
            char arg1[] = "--clear";
            char *argv[] = {arg0, arg1, NULL};
            execv(write_path, argv);
        } else {
            char arg0[] = "xclip";
            char arg1[] = "-selection";
            char arg2[] = "clipboard";
            char arg3[] = "-in";
            char *argv[] = {arg0, arg1, arg2, arg3, NULL};
            execv(write_path, argv);
        }
        _exit(127);
    }

    crypto_wipe(copied_hash, sizeof(copied_hash));
    if (cleaner > 0) {
        g_clip_cleaner_pid = cleaner;
    }
    return true;
}
#else
bool clipboard_available(void) {
    return false;
}

bool clipboard_copy_secret(const char *secret) {
    (void)secret;
    return false;
}

void clipboard_reap_cleaner(bool kill_existing) {
    (void)kill_existing;
}
#endif
