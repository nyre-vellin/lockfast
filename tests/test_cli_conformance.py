#!/usr/bin/env python3
"""End-to-end P3 CLI conformance, schema single-source, exit-code, and Web <-> CLI cross-client parity test."""
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = str(ROOT / "lockfast")
AGENT = str(ROOT / "lockfast-agent")
SERVER = str(ROOT / "web" / "server.ts")
SCHEMA_JSON = ROOT / "web" / "shared" / "schema.json"


def pick_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_cli(env, vault_path: Path, args: list[str], stdin_text: str | None = None):
    return subprocess.run(
        [CLI, "--no-sandbox", "--vault", str(vault_path), *args],
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
    )


def wait_agent_socket(sock: Path):
    for _ in range(50):
        if sock.exists():
            return
        time.sleep(0.05)
    raise AssertionError(f"Agent socket did not appear at {sock}")


def wait_http(port: int, token: str):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/status",
        headers={"X-Lockfast-Token": token, "X-Requested-With": "lockfast-web"},
    )
    for _ in range(80):
        try:
            with urllib.request.urlopen(req, timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise AssertionError("Web server did not become ready")


def test_cli_conformance_and_cross_client(tmpdir: Path):
    tmpdir.chmod(0o700)
    data_home = tmpdir / "xdg_data"
    cfg_home = tmpdir / "xdg_config"
    rt_dir = tmpdir / "xdg_runtime"
    for p in (data_home, cfg_home, rt_dir):
        p.mkdir(mode=0o700)
    sock_path = rt_dir / "lockfast" / "agent.sock"
    vault_path = tmpdir / "vaults" / "conformance.db"
    vault_path.parent.mkdir(mode=0o700)
    pw = "P3CliMaster#" + secrets.token_hex(4)

    base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmpdir),
        "XDG_DATA_HOME": str(data_home),
        "XDG_CONFIG_HOME": str(cfg_home),
        "XDG_RUNTIME_DIR": str(rt_dir),
        "LOCKFAST_NO_SANDBOX": "1",
    }

    # 1. Verify schema JSON matches web/shared/schema.json verbatim
    sh_proc = subprocess.run([CLI, "--no-sandbox", "schema", "--json"], env=base_env,
                             capture_output=True, text=True, check=True)
    cli_schema = json.loads(sh_proc.stdout)
    disk_schema = json.loads(SCHEMA_JSON.read_text(encoding="utf-8"))
    assert cli_schema == disk_schema
    assert cli_schema["schemaVersion"] == 4 and len(cli_schema["categories"]) == 23

    # 2. Uninitialized vault returns LOCKED (exit code 3)
    uninit = run_cli(base_env, vault_path, ["list", "--json"])
    assert uninit.returncode == 3, uninit
    assert json.loads(uninit.stdout)["code"] == "vault_locked"

    # 3. Start Bun web server + create & populate vault via HTTP, then exercise CLI against same agent/vault
    port = pick_port()
    token = secrets.token_hex(24)
    env_web = {
        **base_env,
        "LOCKFAST_WEB_TOKEN": token,
        "LOCKFAST_VAULT": str(vault_path),
        "LOCKFAST_AGENT_SOCK": str(sock_path),
    }

    agent_proc = subprocess.Popen(
        [AGENT, "--foreground", "--socket", str(sock_path), "--no-sandbox",
         "--idle-timeout", "120", "--max-ttl", "300"],
        env=base_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    web_proc = None
    try:
        wait_agent_socket(sock_path)
        bun_bin = shutil.which("bun") or os.environ.get("BUN") or "/home/atlas/.bun/bin/bun"
        web_proc = subprocess.Popen(
            [bun_bin, SERVER, "--port", str(port), "--proxy-port", "0", "--idle-exit", "0"],
            cwd=str(ROOT),
            env=env_web,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_http(port, token)

        ctx = {"gen": ""}

        def api(method: str, path: str, body=None, expected: int = 200):
            hdr = {"X-Lockfast-Token": token, "X-Requested-With": "lockfast-web"}
            if ctx["gen"]:
                hdr["X-Lockfast-Context"] = ctx["gen"]
            data = None
            if body is not None:
                data = json.dumps(body).encode()
                hdr["Content-Type"] = "application/json"
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/{path}", data=data, headers=hdr, method=method)
            try:
                with urllib.request.urlopen(req, timeout=15) as r:
                    assert r.status == expected
                    return json.loads(r.read().decode())
            except urllib.error.HTTPError as e:
                assert e.code == expected, f"{path} expected {expected} got {e.code}: {e.read().decode()}"
                return json.loads(e.read().decode())

        ctx["gen"] = api("GET", "status")["context"]
        api("POST", "create", {"password": pw})
        ctx["gen"] = api("GET", "status")["context"]

        # Verify Web /api/schema equals CLI schema
        web_schema = api("GET", "schema")["schema"]
        assert web_schema == cli_schema

        # Create item in WebUI
        w_res = api("POST", "entries", {
            "title": "Web Created DB",
            "itemType": "database",
            "username": "dbadmin",
            "password": "WebDbSecret!1",
            "tags": ["prod", "db"],
            "notes": "LineA\nLineB",
        }, 201)
        web_id = w_res["id"]

        # Read via CLI --json (no --reveal: redacted; with --reveal: secret present)
        r_masked = run_cli(base_env, vault_path, ["get", str(web_id), "--json"])
        assert r_masked.returncode == 0, r_masked.stderr + r_masked.stdout
        d_masked = json.loads(r_masked.stdout)["item"]
        assert d_masked["title"] == "Web Created DB"
        assert d_masked["itemType"] == "database"
        assert "password" not in d_masked and d_masked["hasPassword"] is True
        web_uuid = d_masked["uuid"]
        rev1 = d_masked["revision"]

        r_rev = run_cli(base_env, vault_path, ["get", web_uuid, "--reveal", "--json"])
        assert r_rev.returncode == 0
        d_rev = json.loads(r_rev.stdout)["item"]
        assert d_rev["password"] == "WebDbSecret!1"
        assert d_rev["notes"] == "LineA\nLineB"

        # CLI add + exit code validations (2 invalid, 4 not found, 5 conflict)
        bad_len = run_cli(base_env, vault_path, ["add", "--title", "\u00e9" * 64, "--json"])
        assert bad_len.returncode == 2 and json.loads(bad_len.stdout)["code"] == "invalid_input"

        bad_cat = run_cli(base_env, vault_path, ["add", "--title", "BadCat", "--category", "alien", "--json"])
        assert bad_cat.returncode == 2 and json.loads(bad_cat.stdout)["code"] == "invalid_input"

        missing = run_cli(base_env, vault_path, ["get", "999999", "--json"])
        assert missing.returncode == 4 and json.loads(missing.stdout)["code"] == "not_found"

        c_add = run_cli(base_env, vault_path, [
            "add", "--title", "CLI Crypto Wallet", "--category", "crypto_wallet",
            "--username", "0xabc", "--generate", "--tags", "cold,hw", "--favorite", "--json",
        ])
        assert c_add.returncode == 0, c_add.stderr + c_add.stdout
        cli_item = json.loads(c_add.stdout)["item"]
        assert cli_item["itemType"] == "crypto_wallet" and cli_item["favorite"] is True

        # Web reads item created by CLI cleanly
        web_entries = {e["id"]: e for e in api("GET", "entries")["entries"]}
        assert cli_item["id"] in web_entries
        assert web_entries[cli_item["id"]]["itemType"] == "crypto_wallet"
        assert web_entries[cli_item["id"]]["uuid"] == cli_item["uuid"]

        # Edit in CLI using UUID and expected-rev -> verify stale rev triggers exit 5 (conflict)
        e_ok = run_cli(base_env, vault_path, [
            "edit", web_uuid, "--expected-rev", rev1, "--title", "Web DB Edited By CLI", "--json",
        ])
        assert e_ok.returncode == 0
        rev2 = json.loads(e_ok.stdout)["item"]["revision"]
        assert rev2 != rev1

        e_conflict = run_cli(base_env, vault_path, [
            "edit", web_uuid, "--expected-rev", rev1, "--title", "Stale Fail", "--json",
        ])
        assert e_conflict.returncode == 5 and json.loads(e_conflict.stdout)["code"] == "revision_conflict"

        # Lifecycle archive in CLI -> observed in WebUI
        arch = run_cli(base_env, vault_path, ["item", web_uuid, "archive", "--expected-rev", rev2, "--json"])
        assert arch.returncode == 0
        web_after = api("GET", f"entries/{web_id}")["entry"]
        assert web_after["archived"] is True and web_after["title"] == "Web DB Edited By CLI"

        # List filtering across CLI
        lst_arch = json.loads(run_cli(base_env, vault_path, ["list", "status:archived", "--json"]).stdout)["items"]
        assert len(lst_arch) == 1 and lst_arch[0]["uuid"] == web_uuid

        # Delete safety requires --yes, then succeeds
        no_yes = run_cli(base_env, vault_path, ["item", str(cli_item["id"]), "delete", "--json"])
        assert no_yes.returncode == 2
        yes_del = run_cli(base_env, vault_path, ["item", str(cli_item["id"]), "delete", "--yes", "--json"])
        assert yes_del.returncode == 0

        # CLI migrate without agent (password supplied via stdin) -> produces backup + v4
        mig = run_cli(base_env, vault_path, ["--no-agent", "migrate", "--json"], stdin_text=pw + "\n")
        assert mig.returncode == 0, mig.stderr + mig.stdout
        mig_data = json.loads(mig.stdout)
        assert mig_data["extSchemaVersion"] == 4 and Path(mig_data["backupPath"]).exists()

        # Wrong master password -> exit code 3 (locked)
        bad_pw = run_cli(base_env, vault_path, ["--no-agent", "list", "--json"], stdin_text="wrongpw1\nwrongpw2\nwrongpw3\n")
        assert bad_pw.returncode == 3 and json.loads(bad_pw.stdout)["code"] == "vault_locked"

        # P4 CLI multi-vault, namespace, collection, and cross-vault copy/move conformance
        reg_path = tmpdir / "vaults.json"
        v2_path = tmpdir / "vaults" / "second_cli.db"
        pw2 = "CliSecondPw!2"

        r_ns_cr = run_cli(base_env, vault_path, ["namespace", "create", "Work CLI", "--kind", "work", "--registry", str(reg_path), "--json"])
        assert r_ns_cr.returncode == 0, r_ns_cr.stderr + r_ns_cr.stdout
        ns_id = json.loads(r_ns_cr.stdout)["id"]
        assert run_cli(base_env, vault_path, ["namespace", "rename", ns_id, "Work Renamed", "--registry", str(reg_path), "--json"]).returncode == 0
        ns_list = json.loads(run_cli(base_env, vault_path, ["namespace", "list", "--registry", str(reg_path), "--json"]).stdout)["namespaces"]
        local_ns_id = next(n["id"] for n in ns_list if n["kind"] == "local")

        r_en1 = run_cli(base_env, vault_path, ["vault", "enroll", str(vault_path), "--registry", str(reg_path), "--json"])
        assert r_en1.returncode == 0, r_en1.stderr + r_en1.stdout
        u1 = json.loads(r_en1.stdout)["uuid"]

        r_cr2 = run_cli(base_env, vault_path, ["vault", "create", str(v2_path), "--namespace", ns_id, "--registry", str(reg_path), "--json"],
                        stdin_text=pw2 + "\n" + pw2 + "\n")
        assert r_cr2.returncode == 0, r_cr2.stderr + r_cr2.stdout
        u2 = json.loads(r_cr2.stdout)["uuid"]

        assert run_cli(base_env, vault_path, ["vault", "rename", u2, "Renamed CLI Vault", "--registry", str(reg_path), "--json"]).returncode == 0
        r_vlist = run_cli(base_env, vault_path, ["vault", "list", "--registry", str(reg_path), "--json"])
        assert r_vlist.returncode == 0 and len(json.loads(r_vlist.stdout)["vaults"]) == 2

        r_col = run_cli(base_env, vault_path, ["collection", "save", "CLI Coll", "--vaults", f"{u1},{u2}", "--registry", str(reg_path), "--json"])
        assert r_col.returncode == 0, r_col.stderr + r_col.stdout
        col_id = json.loads(r_col.stdout)["id"]
        r_clist = run_cli(base_env, vault_path, ["collection", "list", "--registry", str(reg_path), "--json"])
        assert r_clist.returncode == 0 and len(json.loads(r_clist.stdout)["collections"]) == 1

        # Cross-vault copy & move using explicit --registry and --to-vault
        r_add2 = run_cli(base_env, vault_path, ["add", "--title", "Movable CLI Item", "--username", "mv@example.com", "--generate", "--json"])
        assert r_add2.returncode == 0
        mv_uuid = json.loads(r_add2.stdout)["item"]["uuid"]

        r_copy = run_cli(base_env, vault_path, ["copy", web_uuid, "--to-vault", str(v2_path), "--registry", str(reg_path), "--json"])
        assert r_copy.returncode == 0, r_copy.stderr + r_copy.stdout
        r_move = run_cli(base_env, vault_path, ["move", mv_uuid, "--to-vault", u2, "--registry", str(reg_path), "--json"])
        assert r_move.returncode == 0, r_move.stderr + r_move.stdout

        v2_active = json.loads(run_cli(base_env, v2_path, ["list", "--json"]).stdout)["items"]
        v2_all = json.loads(run_cli(base_env, v2_path, ["list", "status:all", "--json"]).stdout)["items"]
        assert len(v2_active) == 1 and len(v2_all) == 2
        v1_mv = json.loads(run_cli(base_env, vault_path, ["get", mv_uuid, "--json"]).stdout)
        assert v1_mv["ok"] is False and v1_mv["code"] == "not_found"

        assert run_cli(base_env, vault_path, ["namespace", "delete", ns_id, "--reassign", local_ns_id, "--registry", str(reg_path), "--json"]).returncode == 0
        assert run_cli(base_env, vault_path, ["collection", "delete", col_id, "--registry", str(reg_path), "--json"]).returncode == 0
        assert run_cli(base_env, vault_path, ["vault", "remove", u2, "--delete-file", "--yes", "--registry", str(reg_path), "--json"]).returncode == 0

        print("PASS: CLI conformance, JSON exit codes 0..5, schema parity, P4 registry/copy/move, and Web <-> CLI cross-client sync")
    finally:
        if web_proc:
            web_proc.terminate()
            web_proc.wait(timeout=5)
        agent_proc.send_signal(signal.SIGTERM)
        agent_proc.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="lf_cli_conf_") as td:
        test_cli_conformance_and_cross_client(Path(td))
