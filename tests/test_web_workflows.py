"""Exercise the running HTTP service and native worker using private synthetic vaults."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


@contextlib.contextmanager
def child(argv, env):
    process = subprocess.Popen(argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=None)
    try:
        yield process
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def workflows(directory):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    tmp_monitor = directory / "tmp_monitor"
    tmp_monitor.mkdir(mode=0o700)
    token = secrets.token_hex(32)
    env = {"PATH": os.environ["PATH"], "LOCKFAST_WEB_TOKEN": token,
           "LOCKFAST_VAULT": str(directory / "first.db"),
           "LOCKFAST_AGENT_SOCK": str(directory / "agent.sock"),
           "XDG_RUNTIME_DIR": str(directory), "XDG_DATA_HOME": str(directory),
           "TMPDIR": str(tmp_monitor), "TEMP": str(tmp_monitor), "TMP": str(tmp_monitor)}
    bun = shutil.which("bun")
    assert bun, "Bun is required"
    generation = ""

    def api(method, path, body=None, expected=200, context=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            headers = {"X-Lockfast-Token": token, "X-Requested-With": "lockfast-web",
                       "X-Lockfast-Context": generation if context is None else context,
                       "Content-Type": "application/json"}
            conn.request(method, "/api/" + path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            assert response.status == expected, (method, path, response.status, expected)
            return json.loads(response.read())
        finally:
            conn.close()

    with child([ROOT / "lockfast-agent", "--foreground", "--socket", env["LOCKFAST_AGENT_SOCK"]], env), \
         child([bun, "web/server.ts", "--port", str(port)], env) as server:
        for _ in range(200):
            try:
                if (directory / "agent.sock").exists():
                    generation = api("GET", "status")["context"]
                    break
            except ConnectionRefusedError:
                pass
            assert server.poll() is None, "Server exited during startup"
            time.sleep(.05)
        assert generation, "Server startup timed out"
        password = secrets.token_hex(16)
        api("POST", "create", {"password": password})
        generation = api("GET", "status")["context"]
        def websocket_status(authenticated):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                headers = {"Origin": f"http://127.0.0.1:{port}", "Upgrade": "websocket",
                           "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
                           "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
                if authenticated:
                    headers["X-Lockfast-Token"] = token
                conn.request("GET", "/__webapp_ws", headers=headers)
                return conn.getresponse().status
            finally:
                conn.close()

        assert websocket_status(False) == 401
        assert websocket_status(True) == 101
        item = {"title": "Synthetic account", "notes": "first line\nsecond line",
                "itemType": "card", "tags": ["synthetic"], "favorite": True,
                "sections": [{"title": "Details", "fields": [
                    {"label": "Synthetic custom secret", "type": "concealed", "value": "synthetic-only"}]}]}
        api("POST", "entries", dict(item, sections=[{"title": "Bad", "fields": [
            {"label": "Oversized", "type": "text", "value": "x" * 8193}]}]), 400)
        api("POST", "entries", dict(item, tags=["tag"] * 33), 400)
        assert len(api("GET", "entries")["entries"]) == 0
        item_id = api("POST", "entries", item, 201)["id"]
        resource = "entries/" + str(item_id)
        before = api("GET", resource)["entry"]
        with sqlite3.connect(env["LOCKFAST_VAULT"]) as db:
            db.execute("CREATE TRIGGER test_fail BEFORE INSERT ON entry_ext BEGIN SELECT RAISE(ABORT,'test'); END")
        api("POST", "entries", item, 400)
        api("PUT", resource, dict(item, title="Interrupted edit", revision=before["revision"]), 400)
        api("POST", resource + "/duplicate", {}, 400)
        api("POST", "entries/bulk", {"action": "archive", "ids": [item_id]}, 400)
        assert len(api("GET", "entries")["entries"]) == 1
        unchanged = api("GET", resource)["entry"]
        assert unchanged["title"] == item["title"] and unchanged["revision"] == before["revision"]
        with sqlite3.connect(env["LOCKFAST_VAULT"]) as db:
            db.execute("DROP TRIGGER test_fail")
        edit = dict(item, revision=before["revision"], title="First vault edit")
        api("PUT", resource, edit)
        api("PUT", resource, edit, 409)
        # Patches to notes must preserve sections, category, tags and flags.
        latest = api("GET", resource)["entry"]
        api("PUT", resource, {"title": item["title"], "notes": "Changed note", "revision": latest["revision"]})
        preserved = api("GET", resource)["entry"]
        assert preserved["itemType"] == "card" and preserved["favorite"]
        assert preserved["tags"] == ["synthetic"] and len(preserved["sections"]) == 1
        revealed = api("POST", resource + "/reveal", {"field": "all-edit"})
        assert revealed["notes"] == "Changed note"
        assert revealed["sections"][0]["fields"][0]["value"] == "synthetic-only"
        second = api("POST", "entries", dict(item, title="Another item"), 201)["id"]
        with sqlite3.connect(env["LOCKFAST_VAULT"]) as db:
            db.execute(f"CREATE TRIGGER test_bulk_fail BEFORE INSERT ON entry_ext WHEN NEW.entry_id={second} BEGIN SELECT RAISE(ABORT,'test'); END")
        api("POST", "entries/bulk", {"action": "archive", "ids": [item_id, second]}, 400)
        assert not api("GET", resource)["entry"]["archived"]
        with sqlite3.connect(env["LOCKFAST_VAULT"]) as db:
            db.execute("DROP TRIGGER test_bulk_fail")
        first_generation = generation
        api("POST", "vaults", {"name": "second", "password": password}, 201)
        generation = api("GET", "status")["context"]
        second_id = api("POST", "entries", dict(item, title="Second vault", password="SecondSecret#1"), 201)["id"]
        assert second_id == item_id
        api("GET", resource, expected=409, context=first_generation)
        api("PUT", resource, dict(item, title="CrossVaultTamper"), expected=409, context=first_generation)
        api("POST", resource + "/reveal", {"field": "all-edit"}, expected=409, context=first_generation)
        api("POST", resource + "/duplicate", {}, expected=409, context=first_generation)
        api("DELETE", resource, expected=409, context=first_generation)
        sec_entry = api("GET", resource)["entry"]
        assert sec_entry["title"] == "Second vault"

        # Password change updates pwHistory; aborting entry_ext rolls back both password & pwHistory.
        api("PUT", resource, dict(item, title="Second vault", passwordMode="set", password="SecondSecret#2",
                                  revision=sec_entry["revision"]))
        after_pw = api("GET", resource)["entry"]
        rev_after_pw = api("POST", resource + "/reveal", {"field": "all-edit"})
        assert rev_after_pw["password"] == "SecondSecret#2"
        assert len(after_pw["pwHistory"]) == 1 and "value" not in after_pw["pwHistory"][0]
        assert api("POST", resource + "/reveal", {"field": "hist:0"})["value"] == "SecondSecret#1"

        second_db = Path(env["LOCKFAST_VAULT"]).with_name("second.db")
        with sqlite3.connect(second_db) as db:
            db.execute("CREATE TRIGGER test_pw_abort BEFORE UPDATE ON entry_ext BEGIN SELECT RAISE(ABORT,'pw-abort'); END")
        api("PUT", resource, dict(item, title="AbortedPW", passwordMode="set", password="SecondSecret#3",
                                  revision=after_pw["revision"]), 400)
        with sqlite3.connect(second_db) as db:
            db.execute("DROP TRIGGER test_pw_abort")
        chk_pw = api("POST", resource + "/reveal", {"field": "all-edit"})
        assert chk_pw["password"] == "SecondSecret#2"
        assert len(api("GET", resource)["entry"]["pwHistory"]) == 1

        # Full 10-item-type matrix + prefs BK4 export/import fidelity across vaults.
        api("POST", "vaults", {"name": "matrix_src", "password": password}, 201)
        generation = api("GET", "status")["context"]
        api("POST", "prefs", {"sortBy": "updated", "lockTimeoutSec": 900, "pwDefaultLen": 24})
        matrix_defs = [
            {"title": "M-Login", "itemType": "login", "username": "u@m.test", "password": "P0!", "url": "https://m.test",
             "favorite": True, "tags": ["work", "sso"], "extraUrls": ["https://sso.m.test"],
             "totp": "otpauth://totp/M?secret=JBSWY3DPEHPK3PXP&digits=8&period=45",
             "notes": "Line1\nLine2", "sections": [{"title": "AllTypes", "fields": [
                 {"label": "T", "type": "text", "value": "tv"},
                 {"label": "C", "type": "concealed", "value": "cv"},
                 {"label": "U", "type": "url", "value": "https://f.m.test"},
                 {"label": "O", "type": "totp", "value": "JBSWY3DPEHPK3PXP"},
                 {"label": "E", "type": "email", "value": "e@m.test"},
                 {"label": "D", "type": "date", "value": "2026-12-18"},
                 {"label": "M", "type": "monthYear", "value": "2029-11"},
             ]}]},
            {"title": "M-Note", "itemType": "note", "notes": "Long multi\nline note body", "tags": ["journal"]},
            {"title": "M-Card", "itemType": "card", "favorite": True, "sections": [{"title": "Card", "fields": [
                {"label": "Number", "type": "concealed", "value": "4111111111111111"},
                {"label": "Exp", "type": "monthYear", "value": "2030-09"}]}]},
            {"title": "M-Identity", "itemType": "identity", "sections": [{"title": "ID", "fields": [
                {"label": "Email", "type": "email", "value": "id@m.test"},
                {"label": "DOB", "type": "date", "value": "1990-01-02"}]}]},
            {"title": "M-Passkey", "itemType": "passkey", "username": "pk@m.test", "url": "https://pk.m.test"},
            {"title": "M-SSH", "itemType": "ssh", "sections": [{"title": "SSH", "fields": [
                {"label": "Key", "type": "concealed", "value": "OPENSSH-SYNTH-KEY"}]}]},
            {"title": "M-API", "itemType": "api", "archived": True, "password": "sk-api-synth", "sections": []},
            {"title": "M-License", "itemType": "license", "password": "LIC-SYNTH-123", "sections": []},
            {"title": "M-Wifi", "itemType": "wifi", "password": "WifiSynthPass", "sections": []},
            {"title": "M-Bank", "itemType": "bank", "trashed": True, "notes": "Bank line 1\nBank line 2",
             "sections": [{"title": "Wire", "fields": [{"label": "IBAN", "type": "concealed", "value": "DE89000"}]}]},
        ]
        src_bank_trashed_at = 0
        for spec in matrix_defs:
            created = api("POST", "entries", spec, 201)
            if spec["itemType"] == "login":
                rev0 = api("GET", "entries/" + str(created["id"]))["entry"]["revision"]
                api("PUT", "entries/" + str(created["id"]),
                    dict(spec, passwordMode="set", password="P0-Updated!", revision=rev0))
            if spec.get("trashed"):
                api("PATCH", "entries/" + str(created["id"]) + "/meta", {"trashed": True})
                src_bank_trashed_at = api("GET", "entries/" + str(created["id"]))["entry"]["trashedAt"]
                assert src_bank_trashed_at > 0

        def raw_api(method, path, payload, ctype, expected=200):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                headers = {"Origin": f"http://127.0.0.1:{port}", "X-Lockfast-Token": token,
                           "X-Requested-With": "lockfast-web",
                           "X-Lockfast-Context": generation, "Content-Type": ctype}
                conn.request(method, "/api/" + path, payload, headers)
                resp = conn.getresponse()
                data = resp.read()
                assert resp.status == expected, (method, path, resp.status, expected)
                return data
            finally:
                conn.close()

        bk4_pass = secrets.token_hex(12)
        bk4_bytes = raw_api("POST", "export", json.dumps({"format": "lockfast", "password": bk4_pass}).encode(),
                            "application/json")
        assert bk4_bytes.startswith(b"LOCKFASTBK4")
        assert list(tmp_monitor.iterdir()) == []

        # Plaintext exports reject without explicit consent and stream without temp staging once consented.
        raw_api("POST", "export", json.dumps({"format": "1p-csv"}).encode(), "application/json", expected=400)
        raw_api("POST", "export", json.dumps({"format": "1pux"}).encode(), "application/json", expected=400)
        csv_bytes = raw_api("POST", "export",
                            json.dumps({"format": "1p-csv", "confirmPlaintextExport": True}).encode(),
                            "application/json")
        assert b"Title,Url,Username" in csv_bytes
        onepux_bytes = raw_api("POST", "export",
                               json.dumps({"format": "1pux", "confirmPlaintextExport": True}).encode(),
                               "application/json")
        assert onepux_bytes.startswith(b"PK")
        assert list(tmp_monitor.iterdir()) == []

        api("POST", "vaults", {"name": "matrix_dst", "password": password}, 201)
        generation = api("GET", "status")["context"]
        boundary = "----LockfastMatrixBoundary" + secrets.token_hex(6)
        mp = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"format\"\r\n\r\nlockfast\r\n"
              f"--{boundary}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{bk4_pass}\r\n"
              f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"m.lockfast\"\r\n"
              f"Content-Type: application/octet-stream\r\n\r\n").encode() + bk4_bytes + f"\r\n--{boundary}--\r\n".encode()
        imp_res = json.loads(raw_api("POST", "import", mp, f"multipart/form-data; boundary={boundary}"))
        assert imp_res["imported"] == 10
        assert list(tmp_monitor.iterdir()) == []

        # Also test auto-detected streaming 1pux import into a clean vault with zero TMPDIR staging.
        api("POST", "vaults", {"name": "onepux_dst", "password": password}, 201)
        generation = api("GET", "status")["context"]
        b1p = "----Lockfast1PuxBoundary" + secrets.token_hex(6)
        mp_1p = (f"--{b1p}\r\nContent-Disposition: form-data; name=\"format\"\r\n\r\nauto\r\n"
                 f"--{b1p}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"out.1pux\"\r\n"
                 f"Content-Type: application/zip\r\n\r\n").encode() + onepux_bytes + f"\r\n--{b1p}--\r\n".encode()
        imp_1p = json.loads(raw_api("POST", "import", mp_1p, f"multipart/form-data; boundary={b1p}"))
        assert imp_1p["format"] == "1pux" and imp_1p["imported"] == 10
        assert list(tmp_monitor.iterdir()) == []

        # Exercise all encrypted & plaintext streaming formats without temp files before checking matrix_dst.
        for enc_fmt in ("bitwarden-enc-json", "proton-pgp", "proton-pgp-zip"):
            ebytes = raw_api("POST", "export", json.dumps({"format": enc_fmt, "password": bk4_pass}).encode(),
                             "application/json")
            assert len(ebytes) > 16
        for pt_fmt in ("bitwarden-json", "proton-json", "proton-zip"):
            raw_api("POST", "export", json.dumps({"format": pt_fmt}).encode(), "application/json", expected=400)
            pbytes = raw_api("POST", "export",
                             json.dumps({"format": pt_fmt, "confirmPlaintextExport": True}).encode(),
                             "application/json")
            assert len(pbytes) > 16
        assert list(tmp_monitor.iterdir()) == []

        api("POST", "vaults/switch", {"filename": "matrix_dst.db"})
        generation = api("GET", "status")["context"]
        restored_prefs = api("GET", "prefs")["prefs"]
        assert restored_prefs["sortBy"] == "updated" and restored_prefs["pwDefaultLen"] == 24
        restored_list = api("GET", "entries")["entries"]
        assert len(restored_list) == 10
        by_title = {row["title"]: row for row in restored_list}
        assert by_title["M-Login"]["itemType"] == "login" and by_title["M-Login"]["favorite"] is True
        assert by_title["M-API"]["archived"] is True and by_title["M-Bank"]["trashedAt"] == src_bank_trashed_at
        m_login_id = by_title["M-Login"]["id"]
        m_login_detail = api("GET", f"entries/{m_login_id}")["entry"]
        assert m_login_detail["extraUrls"] == ["https://sso.m.test"] and len(m_login_detail["pwHistory"]) == 1
        assert api("POST", f"entries/{m_login_id}/reveal", {"field": "hist:0"})["value"] == "P0!"
        m_login = api("POST", f"entries/{m_login_id}/reveal", {"field": "all-edit"})
        assert m_login["password"] == "P0-Updated!" and m_login["notes"] == "Line1\nLine2"
        assert len(m_login["sections"][0]["fields"]) == 7
        status_text = json.dumps(api("GET", "status"))
        assert "P0-Updated!" not in status_text and "SecondSecret#2" not in status_text

        # P3 schema + 23-category + 11-field types + sshKey sec:<uuid> masking/reveal + byte-limit + v4 migration
        schema_res = api("GET", "schema")["schema"]
        assert schema_res["schemaVersion"] == 4
        assert len(schema_res["categories"]) == 23
        assert len(schema_res["fieldTypes"]) == 11 and "sshKey" in schema_res["fieldTypes"]
        assert schema_res["limits"]["title"] == 127

        # Reject >127 UTF-8 bytes without truncation (64 * 2-byte 'é' = 128 bytes)
        api("POST", "entries", {"title": "\u00e9" * 64, "password": "pw"}, expected=400)

        ssh_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nLINE1\nLINE2\n-----END OPENSSH PRIVATE KEY-----"
        for cat in ("crypto_wallet", "database", "server", "passport"):
            c_res = api("POST", "entries", {
                "title": f"P3-{cat}",
                "itemType": cat,
                "username": f"{cat}@example.com",
                "password": "P3CatPassword!9",
                "tags": ["p3", cat],
                "sections": [{
                    "title": "Extended Material",
                    "fields": [
                        {"label": "Recovery Phone", "type": "phone", "value": "+1-555-0100"},
                        {"label": "Billing Addr", "type": "address", "value": "10 Main St\nSuite 2"},
                        {"label": "Linked Ref", "type": "reference", "value": "vault://item/ref-1"},
                        {"label": "Host Key", "type": "sshKey", "value": ssh_pem},
                    ],
                }],
            }, 201)
            assert c_res["id"] > 0

        p3_rows = {row["title"]: row for row in api("GET", "entries")["entries"]}
        srv_row = p3_rows["P3-server"]
        assert srv_row["itemType"] == "server" and len(srv_row["uuid"]) == 36
        srv_detail = api("GET", f"entries/{srv_row['id']}")["entry"]
        assert srv_detail["sections"][0]["fields"][3]["type"] == "sshKey"
        assert srv_detail["sections"][0]["fields"][3]["masked"] is True
        assert "OPENSSH" not in json.dumps(srv_detail)
        fld_uuid = srv_detail["sections"][0]["fields"][3]["id"]
        assert len(fld_uuid) == 36
        rev_pem = api("POST", f"entries/{srv_row['id']}/reveal", {"field": f"sec:{fld_uuid}"})["value"]
        assert rev_pem == ssh_pem

        api("POST", "migrate", {"password": "WrongPassword!9"}, expected=401)
        mig_res = api("POST", "migrate", {"password": password}, 200)
        assert mig_res["extSchemaVersion"] == 4
        bk_file = Path(mig_res["backupPath"])
        assert bk_file.exists() and (bk_file.stat().st_mode & 0o777) == 0o600
        assert api("GET", "status")["extSchemaVersion"] == 4

        api("POST", "lock", {})
        generation = api("GET", "status")["context"]
        api("GET", resource, expected=423)


def workflows_security_policies(directory):
    directory.chmod(0o700)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    token = secrets.token_hex(32)
    env = {"PATH": os.environ["PATH"], "LOCKFAST_WEB_TOKEN": token,
           "LOCKFAST_VAULT": str(directory / "sec.db"),
           "LOCKFAST_AGENT_SOCK": str(directory / "agent.sock"),
           "LOCKFAST_WEB_IDLE_LOCK_SEC": "2",
           "LOCKFAST_WEB_SESSION_IDLE_SEC": "2",
           "XDG_RUNTIME_DIR": str(directory), "XDG_DATA_HOME": str(directory)}
    bun = shutil.which("bun")
    assert bun

    def req(method, path, body=None, headers_extra=None, expected=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            headers = {"X-Requested-With": "lockfast-web", "Content-Type": "application/json"}
            if headers_extra:
                headers.update(headers_extra)
            conn.request(method, path, body, headers)
            resp = conn.getresponse()
            raw = resp.read()
            if expected is not None:
                assert resp.status == expected, (method, path, resp.status, expected, raw)
            return resp, raw
        finally:
            conn.close()

    with child([ROOT / "lockfast-agent", "--foreground", "--socket", env["LOCKFAST_AGENT_SOCK"]], env), \
         child([bun, "web/server.ts", "--port", str(port)], env) as server:
        gen = ""
        for _ in range(200):
            try:
                if (directory / "agent.sock").exists():
                    _, raw = req("GET", "/api/status", headers_extra={"X-Lockfast-Token": token}, expected=200)
                    gen = json.loads(raw)["context"]
                    break
            except ConnectionRefusedError:
                pass
            assert server.poll() is None
            time.sleep(.05)
        assert gen

        # Unauthenticated ping/bye & forged host/origin/header must fail closed.
        req("POST", "/__webapp_ping", b"{}", headers_extra={"Origin": f"http://127.0.0.1:{port}"}, expected=401)
        req("POST", "/__webapp_bye", b"{}", headers_extra={"Origin": f"http://127.0.0.1:{port}"}, expected=401)
        req("GET", "/api/status", headers_extra={"Host": f"evil.example:{port}", "X-Lockfast-Token": token}, expected=403)
        req("GET", "/api/status", headers_extra={"Origin": "https://evil.example", "X-Lockfast-Token": token}, expected=403)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", "/api/status", headers={"X-Lockfast-Token": token})
            assert conn.getresponse().status == 403
        finally:
            conn.close()

        # Issue session cookie, upgrade WebSocket with cookie, then revoke via /api/auth/logout -> WS close 4401 + cookie 401.
        auth_resp, _ = req("POST", "/api/auth", b"{}",
                           headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=200)
        set_cookie = auth_resp.getheader("Set-Cookie") or ""
        assert "lockfast_sid=" in set_cookie and "Max-Age=" in set_cookie
        cookie_kv = set_cookie.split(";", 1)[0].strip()

        ws_sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            ws_req = (
                f"GET /__webapp_ws HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Origin: http://127.0.0.1:{port}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                f"Cookie: {cookie_kv}\r\n\r\n"
            ).encode()
            ws_sock.sendall(ws_req)
            hs = ws_sock.recv(2048)
            assert b"101 Switching Protocols" in hs, hs

            req("POST", "/api/auth/logout", b"{}",
                headers_extra={"Cookie": cookie_kv, "X-Lockfast-Context": gen}, expected=200)
            frame = ws_sock.recv(64)
            assert len(frame) >= 4 and (frame[0] & 0x0F) == 0x08
            close_code = int.from_bytes(frame[2:4], "big")
            assert close_code == 4401, close_code
        finally:
            ws_sock.close()

        req("GET", "/api/status", headers_extra={"Cookie": cookie_kv}, expected=401)
        req("POST", "/__webapp_ping", b"{}",
            headers_extra={"Origin": f"http://127.0.0.1:{port}", "Cookie": cookie_kv}, expected=401)

        # Cookie idle expiration (LOCKFAST_WEB_SESSION_IDLE_SEC=2) without token must expire.
        auth2, _ = req("POST", "/api/auth", b"{}",
                       headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=200)
        cookie2 = auth2.getheader("Set-Cookie").split(";", 1)[0].strip()
        req("GET", "/api/status", headers_extra={"Cookie": cookie2}, expected=200)
        time.sleep(2.3)
        req("GET", "/api/status", headers_extra={"Cookie": cookie2}, expected=401)

        # Route-specific body size bounds (16 KiB small routes, 64 KiB auth routes).
        req("POST", "/api/settings", json.dumps({"pad": "x" * 20000}).encode(),
            headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=413)
        req("POST", "/api/unlock", json.dumps({"password": "p" * 70000}).encode(),
            headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=413)

        # Server-side idle lock: passive status/audit/totp-all/entries?passive=1/ping MUST NOT extend TTL!
        pw = secrets.token_hex(12)
        req("POST", "/api/create", json.dumps({"password": pw}).encode(),
            headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=200)
        _, sraw = req("GET", "/api/status", headers_extra={"X-Lockfast-Token": token}, expected=200)
        gen = json.loads(sraw)["context"]
        req("POST", "/api/entries", json.dumps({"title": "Idle Check", "password": "IdleSecret#1", "totp": "JBSWY3DPEHPK3PXP"}).encode(),
            headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=201)

        for _ in range(5):
            time.sleep(0.55)
            req("GET", "/api/status", headers_extra={"X-Lockfast-Token": token}, expected=200)
            req("GET", "/api/audit", headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen})
            req("GET", "/api/totp-all", headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen})
            req("GET", "/api/entries?passive=1", headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen})
            req("POST", "/__webapp_ping", b"{}",
                headers_extra={"Origin": f"http://127.0.0.1:{port}", "X-Lockfast-Token": token}, expected=204)

        _, locked_status = req("GET", "/api/status", headers_extra={"X-Lockfast-Token": token}, expected=200)
        locked_body = json.loads(locked_status)
        assert locked_body["unlocked"] is False
        req("GET", "/api/entries", headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=409)
        req("GET", "/api/entries", headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": locked_body["context"]}, expected=423)

        # Per-vault agentAllowed=false evicts DEK from lockfast-agent and keeps session private to bridge
        req("POST", "/api/unlock", json.dumps({"password": pw}).encode(),
            headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": locked_body["context"]}, expected=200)
        _, st1_raw = req("GET", "/api/status", headers_extra={"X-Lockfast-Token": token}, expected=200)
        st1 = json.loads(st1_raw)
        assert st1["unlocked"] is True and st1["agentAllowed"] is True and st1["cachedVaults"] == 1
        gen = st1["context"]

        req("POST", "/api/prefs", json.dumps({"agentAllowed": False}).encode(),
            headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=200)
        _, st2_raw = req("GET", "/api/status", headers_extra={"X-Lockfast-Token": token}, expected=200)
        st2 = json.loads(st2_raw)
        assert st2["unlocked"] is True and st2["agentAllowed"] is False and st2["cachedVaults"] == 0
        req("GET", "/api/entries", headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=200)

        req("POST", "/api/lock", b"{}",
            headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": gen}, expected=200)
        _, st3_raw = req("GET", "/api/status", headers_extra={"X-Lockfast-Token": token}, expected=200)
        st3 = json.loads(st3_raw)
        assert st3["unlocked"] is False and st3["cachedVaults"] == 0

        req("POST", "/api/unlock", json.dumps({"password": pw}).encode(),
            headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": st3["context"]}, expected=200)
        _, st4_raw = req("GET", "/api/status", headers_extra={"X-Lockfast-Token": token}, expected=200)
        st4 = json.loads(st4_raw)
        assert st4["unlocked"] is True and st4["agentAllowed"] is False and st4["cachedVaults"] == 0
        req("POST", "/api/prefs", json.dumps({"agentAllowed": True}).encode(),
            headers_extra={"X-Lockfast-Token": token, "X-Lockfast-Context": st4["context"]}, expected=200)
        _, st5_raw = req("GET", "/api/status", headers_extra={"X-Lockfast-Token": token}, expected=200)
        st5 = json.loads(st5_raw)
        assert st5["unlocked"] is True and st5["agentAllowed"] is True and st5["cachedVaults"] == 1


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="lf-web-test-") as directory:
        workflows(Path(directory))
    with tempfile.TemporaryDirectory(prefix="lf-web-sec-test-") as sec_dir:
        workflows_security_policies(Path(sec_dir))
    print("PASS: web save rollback, item revisions, vault switching, lock and P2 security policies")
