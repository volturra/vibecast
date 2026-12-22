from __future__ import annotations

import base64
import datetime
import ipaddress
import json
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import device_bundle as db  # noqa: E402


def _make_self_signed_cert() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "vibecast-test"),
            x509.NameAttribute(NameOID.COMMON_NAME, "mitmproxy"),
        ]
    )
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _wg_keypair() -> tuple[str, str]:
    priv = X25519PrivateKey.generate()
    priv_b64 = base64.b64encode(
        priv.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    ).decode("ascii")
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    return priv_b64, pub_b64


class TestDeviceBundle(unittest.TestCase):
    def test_compute_allowed_ips_default_excludes_rfc1918_10_slash_8(self) -> None:
        allowed = db.compute_allowed_ips()
        nets = [ipaddress.IPv4Network(part.strip()) for part in allowed.split(",")]
        for excluded_ip in ("10.0.10.109", "10.0.30.21", "10.0.30.40"):
            addr = ipaddress.IPv4Address(excluded_ip)
            self.assertFalse(any(addr in n for n in nets), f"{addr} should be excluded")
        for included_ip in ("1.1.1.1", "8.8.8.8", "172.16.0.1", "192.168.1.5"):
            addr = ipaddress.IPv4Address(included_ip)
            self.assertTrue(any(addr in n for n in nets), f"{addr} should be included")

    def test_compute_allowed_ips_multiple_and_empty_error(self) -> None:
        allowed = db.compute_allowed_ips(("10.0.0.0/8", "192.168.0.0/16"))
        nets = [ipaddress.IPv4Network(part.strip()) for part in allowed.split(",")]
        self.assertFalse(any(ipaddress.IPv4Address("192.168.1.10") in n for n in nets))
        self.assertFalse(any(ipaddress.IPv4Address("10.0.30.40") in n for n in nets))
        with self.assertRaises(ValueError):
            db.compute_allowed_ips(("0.0.0.0/0",))

    def test_derive_wireguard_public_key_and_validation(self) -> None:
        priv_b64, pub_b64 = _wg_keypair()
        self.assertEqual(db.derive_wireguard_public_key(priv_b64), pub_b64)
        with self.assertRaises(ValueError):
            db.derive_wireguard_public_key("not-base64!!!")
        with self.assertRaises(ValueError):
            db.derive_wireguard_public_key(base64.b64encode(b"short").decode("ascii"))

    def test_render_wireguard_client_conf(self) -> None:
        server_priv, server_pub = _wg_keypair()
        client_priv, _client_pub = _wg_keypair()
        with tempfile.TemporaryDirectory() as tmp:
            wg_json = Path(tmp) / "wireguard.conf"
            wg_json.write_text(
                json.dumps({"server_key": server_priv, "client_key": client_priv}),
                encoding="utf-8",
            )
            conf = db.render_wireguard_client_conf(wg_json, endpoint="10.0.30.21:51820")
            self.assertIn(f"PrivateKey = {client_priv}", conf)
            self.assertIn("Address = 10.0.0.1/32", conf)
            self.assertIn("DNS = 10.0.0.53", conf)
            self.assertIn(f"PublicKey = {server_pub}", conf)
            self.assertIn("Endpoint = 10.0.30.21:51820", conf)
            self.assertIn("AllowedIPs = ", conf)

            for bad_ep in ("", "10.0.30.21", "10.0.30.21:0", "10.0.30.21:99999", "10.0.30.21:51820\nbad"):
                with self.assertRaises(ValueError):
                    db.render_wireguard_client_conf(wg_json, endpoint=bad_ep)

    def test_cert_subject_hash_old_matches_openssl(self) -> None:
        cert_pem = _make_self_signed_cert()
        computed = db.cert_subject_hash_old(cert_pem)
        proc = subprocess.run(
            ["openssl", "x509", "-subject_hash_old", "-noout"],
            input=cert_pem,
            capture_output=True,
            check=True,
        )
        expected = proc.stdout.decode("ascii").strip()
        self.assertEqual(computed, expected)

    def test_build_magisk_ca_zip_layout_and_shell_syntax(self) -> None:
        cert_pem = _make_self_signed_cert()
        with tempfile.TemporaryDirectory() as tmp:
            out_zip = Path(tmp) / "module.zip"
            cert_name = db.build_magisk_ca_zip(cert_pem, out_zip)
            self.assertRegex(cert_name, r"^[0-9a-f]{8}\.0$")

            with zipfile.ZipFile(out_zip) as zf:
                names = set(zf.namelist())
                expected_entries = {
                    "META-INF/com/google/android/update-binary",
                    "META-INF/com/google/android/updater-script",
                    "module.prop",
                    "customize.sh",
                    "post-fs-data.sh",
                    "service.sh",
                    f"certs/{cert_name}",
                    f"system/etc/security/cacerts/{cert_name}",
                }
                self.assertEqual(names, expected_entries)
                self.assertEqual(zf.read(f"certs/{cert_name}"), cert_pem)
                self.assertEqual(zf.read(f"system/etc/security/cacerts/{cert_name}"), cert_pem)
                self.assertIn(b"id=vibecast_mitm_ca", zf.read("module.prop"))

                for script in (
                    "META-INF/com/google/android/update-binary",
                    "customize.sh",
                    "post-fs-data.sh",
                    "service.sh",
                ):
                    info = zf.getinfo(script)
                    mode = (info.external_attr >> 16) & 0o777
                    self.assertEqual(mode, 0o755, f"{script} should be executable")
                    proc = subprocess.run(
                        ["sh", "-n"],
                        input=zf.read(script),
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"sh -n failed for {script}: {proc.stderr.decode()}",
                    )

    def test_export_device_bundle_permissions_and_missing_error(self) -> None:
        cert_pem = _make_self_signed_cert()
        server_priv, _ = _wg_keypair()
        client_priv, _ = _wg_keypair()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mitm_dir = root / ".mitmproxy"
            out_dir = root / "bundle"

            with self.assertRaises(FileNotFoundError) as ctx:
                db.export_device_bundle(mitm_dir, "10.0.30.21:51820", out_dir)
            self.assertIn("capture.py daemon", str(ctx.exception))

            mitm_dir.mkdir()
            (mitm_dir / "mitmproxy-ca-cert.pem").write_bytes(cert_pem)
            (mitm_dir / "wireguard.conf").write_text(
                json.dumps({"server_key": server_priv, "client_key": client_priv}),
                encoding="utf-8",
            )

            result = db.export_device_bundle(mitm_dir, "10.0.30.21:51820", out_dir)
            self.assertTrue(Path(result["magisk_zip"]).is_file())
            wg_path = Path(result["wg_conf"])
            self.assertTrue(wg_path.is_file())
            mode = stat.S_IMODE(wg_path.stat().st_mode)
            self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()
