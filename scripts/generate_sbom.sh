#!/usr/bin/env bash
set -euo pipefail

OUT="${1:-build/lockfast-sbom.cdx.json}"
mkdir -p "$(dirname "$OUT")"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo 'dev')"
SODIUM_VER="$(pkg-config --modversion libsodium 2>/dev/null || echo 'unknown')"
SQLITE_VER="$(pkg-config --modversion sqlite3 2>/dev/null || sqlite3 --version 2>/dev/null | awk '{print $1}' || echo 'unknown')"
BUN_VER="$(command -v bun >/dev/null 2>&1 && bun --version 2>/dev/null || echo 'not-installed')"
CC_NAME="$(basename "${CC:-gcc}")"
CC_VER="$("${CC:-gcc}" --version 2>/dev/null | head -n 1 | tr -d '"' || echo 'unknown')"

python3 - "$OUT" "$VERSION" "$SODIUM_VER" "$SQLITE_VER" "$BUN_VER" "$CC_NAME" "$CC_VER" <<'PY'
import hashlib, json, os, sys
from datetime import datetime, timezone

out_path, ver, sodium_v, sqlite_v, bun_v, cc_name, cc_ver = sys.argv[1:8]

artifacts = [
    "lockfast",
    "lockfast-tui",
    "lockfast-agent",
    "web/lockfast-web-bridge",
    "web/server.ts",
    "web/public/app.js",
    "web/public/styles.css",
]

hashes = []
for rel in artifacts:
    if os.path.isfile(rel):
        h = hashlib.sha256()
        with open(rel, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        hashes.append({"alg": "SHA-256", "content": h.hexdigest(), "name": rel})

sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": [
            {"vendor": "Lockfast", "name": cc_name, "version": cc_ver}
        ],
        "component": {
            "type": "application",
            "name": "lockfast",
            "version": ver,
            "licenses": [{"license": {"name": "Project-Repository-License"}}],
        },
        "properties": [
            {"name": "lockfast:web-npm-runtime-deps", "value": "0"},
        ],
    },
    "components": [
        {
            "type": "library",
            "name": "libsodium",
            "version": sodium_v,
            "purl": f"pkg:generic/libsodium@{sodium_v}",
        },
        {
            "type": "library",
            "name": "sqlite3",
            "version": sqlite_v,
            "purl": f"pkg:generic/sqlite@{sqlite_v}",
        },
        {
            "type": "platform",
            "name": "bun",
            "version": bun_v,
            "purl": f"pkg:generic/bun@{bun_v}",
        },
    ],
    "dependencies": [
        {
            "ref": f"lockfast@{ver}",
            "dependsOn": [
                f"pkg:generic/libsodium@{sodium_v}",
                f"pkg:generic/sqlite@{sqlite_v}",
                f"pkg:generic/bun@{bun_v}",
            ],
        }
    ],
}

if hashes:
    sbom["metadata"]["properties"].extend(
        [{"name": f"lockfast:sha256:{h['name']}", "value": h["content"]} for h in hashes]
    )

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(sbom, f, indent=2)
    f.write("\n")

print(f"Wrote {out_path} ({len(sbom['components'])} components, {len(hashes)} artifact hashes)")
PY
