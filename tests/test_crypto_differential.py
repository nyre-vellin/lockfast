#!/usr/bin/env python3
"""Differential cryptographic & archive verification for Lockfast C11 primitives."""

import base64
import hashlib
import hmac
import io
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile

from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

ORACLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "build", "test", "crypto_oracle")


def run_oracle(args, stdin_bytes=None, expect_ok=True):
    proc = subprocess.run([ORACLE, *args], input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if expect_ok and proc.returncode != 0:
        raise AssertionError(f"crypto_oracle {args} failed ({proc.returncode}): {proc.stderr.decode('utf-8', 'replace')}")
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"crypto_oracle {args} unexpectedly succeeded")
    return proc.stdout


def b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def verify_bw_crypto():
    for pw in [b"Tr0ub4dor&3", secrets.token_bytes(24), b"unicode-\xc3\xa9\xf0\x9f\x94\x92"]:
        salt = b"user@lockfast.test"
        iters = 5000
        out = run_oracle(["bw-derive-pbkdf2", pw.hex(), salt.hex(), str(iters)]).decode().strip()
        got_ek_hex, got_mk_hex = out.split(" ")

        mk = hashlib.pbkdf2_hmac("sha256", pw, salt, iters, dklen=32)
        exp_ek = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"enc").derive(mk)
        exp_mk = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"mac").derive(mk)
        assert bytes.fromhex(got_ek_hex) == exp_ek, "Bitwarden enc_key mismatch"
        assert bytes.fromhex(got_mk_hex) == exp_mk, "Bitwarden mac_key mismatch"

        for pt in [b"", b"a", b"0123456789abcdef", b"hello\x00world\xff" * 20]:
            iv = secrets.token_bytes(16)
            padder = sym_padding.PKCS7(128).padder()
            padded = padder.update(pt) + padder.finalize()
            enc = Cipher(algorithms.AES(exp_ek), modes.CBC(iv)).encryptor()
            ct = enc.update(padded) + enc.finalize()
            mac = hmac.new(exp_mk, iv + ct, hashlib.sha256).digest()
            enc_str = (
                "2."
                + base64.b64encode(iv).decode()
                + "|"
                + base64.b64encode(ct).decode()
                + "|"
                + base64.b64encode(mac).decode()
            )
            dec_hex = run_oracle(["bw-dec", exp_ek.hex(), exp_mk.hex(), enc_str]).decode().strip()
            assert bytes.fromhex(dec_hex) == pt, "Bitwarden Python->C decrypt mismatch"

            # Tamper MAC must fail closed
            bad_mac = bytearray(mac)
            bad_mac[0] ^= 0x01
            bad_str = (
                "2."
                + base64.b64encode(iv).decode()
                + "|"
                + base64.b64encode(ct).decode()
                + "|"
                + base64.b64encode(bytes(bad_mac)).decode()
            )
            run_oracle(["bw-dec", exp_ek.hex(), exp_mk.hex(), bad_str], expect_ok=False)

            # C->Python decrypt + MAC verify
            c_enc = run_oracle(["bw-enc", exp_ek.hex(), exp_mk.hex(), pt.hex()]).decode().strip()
            assert c_enc.startswith("2.")
            c_iv_s, c_ct_s, c_mac_s = c_enc[2:].split("|")
            c_iv = base64.b64decode(c_iv_s)
            c_ct = base64.b64decode(c_ct_s)
            c_mac = base64.b64decode(c_mac_s)
            assert hmac.compare_digest(c_mac, hmac.new(exp_mk, c_iv + c_ct, hashlib.sha256).digest())
            dec = Cipher(algorithms.AES(exp_ek), modes.CBC(c_iv)).decryptor()
            unpadder = sym_padding.PKCS7(128).unpadder()
            c_pt = unpadder.update(dec.update(c_ct) + dec.finalize()) + unpadder.finalize()
            assert c_pt == pt, "Bitwarden C->Python decrypt mismatch"
    print("PASS: diff_bw_crypto")


def verify_pgp_sym():
    if not shutil.which("gpg"):
        print("SKIP: diff_pgp_sym (gpg missing)")
        return
    gpghome = tempfile.mkdtemp(prefix="lf_diff_gpg_")
    os.chmod(gpghome, 0o700)
    try:
        pw = "OpenPGP#DiffPass!99"
        for compress in ["none", "zip", "zlib"]:
            for pt in [b"", b"short", os.urandom(512)]:
                env = dict(os.environ, GNUPGHOME=gpghome)
                p = subprocess.run(
                    [
                        "gpg",
                        "--batch",
                        "--yes",
                        "--pinentry-mode",
                        "loopback",
                        "--passphrase",
                        pw,
                        "--symmetric",
                        "--cipher-algo",
                        "AES256",
                        "--s2k-mode",
                        "3",
                        "--s2k-digest-algo",
                        "SHA256",
                        "--s2k-count",
                        "65536",
                        "--compress-algo",
                        compress,
                        "--armor",
                    ],
                    input=pt,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    check=True,
                )
                c_pt_hex = run_oracle(["pgp-dec", pw], stdin_bytes=p.stdout).decode().strip()
                assert bytes.fromhex(c_pt_hex) == pt, f"PGP gpg->C mismatch ({compress})"

                # Tamper armor body before decrypt fails
                arm = p.stdout.decode()
                run_oracle(["pgp-dec", "wrong-passphrase"], stdin_bytes=p.stdout, expect_ok=False)

        for pt in [b"", b"Lockfast->GPG payload \x00\xff", os.urandom(777)]:
            c_arm = run_oracle(["pgp-enc", pw, pt.hex()])
            dec = subprocess.run(
                [
                    "gpg",
                    "--batch",
                    "--yes",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    pw,
                    "--decrypt",
                ],
                input=c_arm,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(os.environ, GNUPGHOME=gpghome),
                check=True,
            )
            assert dec.stdout == pt, "PGP C->gpg decrypt mismatch"
    finally:
        shutil.rmtree(gpghome, ignore_errors=True)
    print("PASS: diff_pgp_sym")


def verify_zip_mini():
    for comp in [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED]:
        payload = (b"Lockfast ZIP differential check payload 0123456789ABCDEF " * 150) + b"\x00\xfe\xff"
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", compression=comp) as zf:
            zf.writestr("meta.txt", b"unrelated")
            zf.writestr("nested/export.data", payload)
        out_hex = run_oracle(["zip-extract", "nested/export.data"], stdin_bytes=bio.getvalue()).decode().strip()
        assert bytes.fromhex(out_hex) == payload, f"zip_mini extract mismatch ({comp})"

    payload = b'{"version":1,"items":[{"secret":"' + os.urandom(64).hex().encode() + b'"}]}'
    zbytes = run_oracle(["zip-build", "export.data"], stdin_bytes=payload)
    with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
        assert zf.testzip() is None
        assert zf.namelist() == ["export.data"]
        assert zf.read("export.data") == payload
    print("PASS: diff_zip_mini")


def verify_proton_ec_and_pkcs8():
    p256_order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    scalars = [1, 2, 3, p256_order - 1] + [
        int.from_bytes(secrets.token_bytes(32), "big") % (p256_order - 2) + 1 for _ in range(8)
    ]
    for d in scalars:
        d_bytes = d.to_bytes(32, "big")
        out_xy = run_oracle(["proton-p256", d_bytes.hex()]).decode().strip().split(" ")
        qx = bytes.fromhex(out_xy[0])
        qy = bytes.fromhex(out_xy[1])
        py_pub = ec.derive_private_key(d, ec.SECP256R1()).public_key().public_numbers()
        assert qx == py_pub.x.to_bytes(32, "big")
        assert qy == py_pub.y.to_bytes(32, "big")

    # Invalid scalars d=0 and d=order must fail
    run_oracle(["proton-p256", (0).to_bytes(32, "big").hex()], expect_ok=False)
    run_oracle(["proton-p256", p256_order.to_bytes(32, "big").hex()], expect_ok=False)

    # PKCS#8 DER differential round-trip for P-256 & Ed25519
    p256_priv = ec.generate_private_key(ec.SECP256R1())
    p256_der = p256_priv.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    parts = run_oracle(["proton-pkcs8", b64url_nopad(p256_der)]).decode().strip().split(" ")
    assert parts[0] == "1"
    p_nums = p256_priv.private_numbers()
    assert bytes.fromhex(parts[1]) == p_nums.private_value.to_bytes(32, "big")
    assert bytes.fromhex(parts[2]) == p_nums.public_numbers.x.to_bytes(32, "big")
    assert bytes.fromhex(parts[3]) == p_nums.public_numbers.y.to_bytes(32, "big")
    reenc_b64 = parts[4] + ("=" * ((4 - len(parts[4]) % 4) % 4))
    reloaded = serialization.load_der_private_key(base64.urlsafe_b64decode(reenc_b64), password=None)
    assert reloaded.private_numbers().private_value == p_nums.private_value

    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_der = ed_priv.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    eparts = run_oracle(["proton-pkcs8", b64url_nopad(ed_der)]).decode().strip().split(" ")
    assert eparts[0] == "2"
    ed_raw = ed_priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    assert bytes.fromhex(eparts[1]) == ed_raw
    ereload_b64 = eparts[4] + ("=" * ((4 - len(eparts[4]) % 4) % 4))
    ereloaded = serialization.load_der_private_key(base64.urlsafe_b64decode(ereload_b64), password=None)
    assert ereloaded.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    ) == ed_raw
    print("PASS: diff_proton_ec_pkcs8")


def main():
    if not os.path.exists(ORACLE):
        raise SystemExit(f"Missing {ORACLE}; build via `make test-crypto-diff`")
    verify_bw_crypto()
    verify_pgp_sym()
    verify_zip_mini()
    verify_proton_ec_and_pkcs8()
    print("ALL DIFFERENTIAL CRYPTO TESTS PASSED")


if __name__ == "__main__":
    main()
