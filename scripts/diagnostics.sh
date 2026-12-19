#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

mask_presence() {
    local val="${1:-}"
    if [ -n "$val" ]; then
        echo "set (redacted)"
    else
        echo "unset"
    fi
}

echo "=== Lockfast Redacted Diagnostics ==="
echo "Version:      $(git describe --tags --always --dirty 2>/dev/null || echo 'unknown')"
echo "Kernel:       $(uname -srm)"
echo "CC:           $(${CC:-gcc} --version 2>/dev/null | head -n 1 || echo 'missing')"
echo "Clang:        $(clang --version 2>/dev/null | head -n 1 || echo 'missing')"
echo "Bun:          $(bun --version 2>/dev/null || echo 'missing')"
echo "libsodium:    $(pkg-config --modversion libsodium 2>/dev/null || echo 'unknown')"
echo "sqlite3:      $(pkg-config --modversion sqlite3 2>/dev/null || echo 'unknown')"
echo "gpg:          $(gpg --version 2>/dev/null | head -n 1 || echo 'missing')"
echo "wl-copy:      $(command -v wl-copy 2>/dev/null || echo 'missing')"
echo "xclip:        $(command -v xclip 2>/dev/null || echo 'missing')"

echo "--- Policy / Environment (Secrets Redacted) ---"
echo "LOCKFAST_VAULT:        $(mask_presence "${LOCKFAST_VAULT:-}")"
echo "LOCKFAST_AGENT_SOCK:   $(mask_presence "${LOCKFAST_AGENT_SOCK:-}")"
echo "LOCKFAST_NO_AGENT:     ${LOCKFAST_NO_AGENT:-0}"
echo "LOCKFAST_NO_SANDBOX:   ${LOCKFAST_NO_SANDBOX:-0}"
echo "LOCKFAST_WEB_IDLE_SEC: ${LOCKFAST_WEB_IDLE_LOCK_SEC:-default}"
echo "LOCKFAST_WEB_HARD_SEC: ${LOCKFAST_WEB_HARD_TTL_SEC:-default}"

if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -d "${XDG_RUNTIME_DIR}/lockfast" ]; then
    echo "Runtime dir mode:      $(stat -c '%a' "${XDG_RUNTIME_DIR}/lockfast" 2>/dev/null || echo 'unreadable')"
fi

for bin in lockfast lockfast-tui lockfast-agent web/lockfast-web-bridge; do
    if [ -x "$bin" ]; then
        echo "Binary $bin: present ($(stat -c '%a' "$bin"))"
    else
        echo "Binary $bin: absent"
    fi
done
