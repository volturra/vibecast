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


def _make_self_signed_cert(include_key: bool = False) -> bytes:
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
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    if include_key:
        key_bytes = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        return cert_bytes + key_bytes
    return cert_bytes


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
    def test_device_bundle_does_not_import_daemon_or_mitm_addon(self) -> None:
        probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; sys.path.insert(0, '.'); import device_bundle; "
                "assert 'daemon' not in sys.modules; "
                "assert 'mitm_addon' not in sys.modules",
            ],
            cwd=str(Path(__file__).resolve().parent.parent),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(probe.returncode, 0, probe.stderr)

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

    def test_render_wireguard_client_conf_keeps_dns_and_rejects_injection(self) -> None:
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

            # DNS (10.0.0.53) MUST stay reachable inside AllowedIPs even with 10.0.0.0/8 excluded.
            allowed_line = next(l for l in conf.splitlines() if l.startswith("AllowedIPs = "))
            nets = [ipaddress.IPv4Network(p.strip()) for p in allowed_line.split("=", 1)[1].split(",")]
            self.assertTrue(any(ipaddress.IPv4Address("10.0.0.53") in n for n in nets))
            self.assertFalse(any(ipaddress.IPv4Address("10.0.30.40") in n for n in nets))

            # Custom DNS covered by custom exclude CIDR must also stay included.
            conf2 = db.render_wireguard_client_conf(
                wg_json,
                endpoint="[::1]:51820",
                exclude_cidrs=("10.0.0.0/8", "192.168.0.0/16"),
                dns="192.168.1.53",
            )
            self.assertIn("Endpoint = [::1]:51820", conf2)
            allowed2 = next(l for l in conf2.splitlines() if l.startswith("AllowedIPs = "))
            nets2 = [ipaddress.IPv4Network(p.strip()) for p in allowed2.split("=", 1)[1].split(",")]
            self.assertTrue(any(ipaddress.IPv4Address("192.168.1.53") in n for n in nets2))
            self.assertFalse(any(ipaddress.IPv4Address("192.168.1.10") in n for n in nets2))

            for bad_ep in (
                "",
                "10.0.30.21",
                "::1:51820",
                "10.0.30.21:0",
                "10.0.30.21:99999",
                "10.0.30.21:51820\nbad",
                "10.0.30.21\x7f:51820",
            ):
                with self.assertRaises(ValueError):
                    db.render_wireguard_client_conf(wg_json, endpoint=bad_ep)

            for bad_addr in ("10.0.0.1/32\nPostUp = id", "not-an-ip", ""):
                with self.assertRaises(ValueError):
                    db.render_wireguard_client_conf(
                        wg_json, endpoint="10.0.30.21:51820", address=bad_addr
                    )
            for bad_dns in ("10.0.0.53\nPostUp = id", "10.0.0.53/32", ""):
                with self.assertRaises(ValueError):
                    db.render_wireguard_client_conf(
                        wg_json, endpoint="10.0.30.21:51820", dns=bad_dns
                    )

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

    def test_build_magisk_ca_zip_layout_hardening_and_shell_syntax(self) -> None:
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
                    f"certs_der/{cert_name}",
                    f"system/etc/security/cacerts/{cert_name}",
                }
                self.assertEqual(names, expected_entries)
                self.assertEqual(zf.read(f"certs/{cert_name}"), cert_pem)
                self.assertEqual(
                    x509.load_der_x509_certificate(zf.read(f"certs_der/{cert_name}")).public_bytes(
                        serialization.Encoding.PEM
                    ),
                    cert_pem,
                )
                self.assertEqual(zf.read(f"system/etc/security/cacerts/{cert_name}"), cert_pem)
                self.assertIn(b"id=vibecast_mitm_ca", zf.read("module.prop"))

                service_sh = zf.read("service.sh").decode("utf-8")
                self.assertIn('USER_DIR="/data/misc/user/0"', service_sh)
                self.assertIn('USER_CACERTS="$USER_DIR/cacerts-added"', service_sh)
                self.assertIn("install_user_certs", service_sh)
                self.assertIn("chown 1000:1000", service_sh)
                self.assertIn("chmod 0755", service_sh)
                self.assertIn("chmod 0644", service_sh)
                self.assertIn('[ ! -L "$USER_CACERTS" ]', service_sh)
                self.assertIn("restorecon", service_sh)
                self.assertLess(
                    service_sh.index("install_user_certs\n"),
                    service_sh.index("stage_certs || exit 0"),
                )
                self.assertIn('STAGE="/data/adb/vibecast-cacerts"', service_sh)
                self.assertNotIn("/data/local/tmp", service_sh)
                self.assertIn("mode=0755,uid=0,gid=0", service_sh)
                self.assertIn('[ ! -L "$STAGE" ]', service_sh)
                self.assertIn('STAGE_META="/data/adb/vibecast-cacerts.source-apex"', service_sh)
                self.assertNotIn('$STAGE/.source-apex', service_sh)
                self.assertIn('cmp -s "$cert" "$STAGE/${cert##*/}"', service_sh)
                self.assertIn("prune_stale_stage_certs", service_sh)
                self.assertNotIn('rm -f "$STAGE"/*.0', service_sh)
                # W4-SPEC-1: run the /proc sweep against this host's procfs; it must visit
                # live processes (procfs reports st_size 0 for every cmdline).
                loop_start = service_sh.index("for pid_dir in /proc/[0-9]*")
                loop_end = service_sh.index("\ndone\n", loop_start) + len("\ndone\n")
                sweep = 'bind_ns() { echo "$1"; }\n' + service_sh[loop_start:loop_end]
                visited = subprocess.run(
                    ["sh", "-c", sweep], capture_output=True, text=True, check=True
                ).stdout.split()
                self.assertIn("1", visited)
                self.assertIn('${NS_ID#*[}', service_sh)
                self.assertNotIn("tr -d '[]'", service_sh)
                self.assertIn("stage_has_module_certs", service_sh)
                self.assertLess(
                    service_sh.index("/apex/com.android.conscrypt@*/cacerts"),
                    service_sh.index('if [ -d "$APEX_DIR" ]'),
                )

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

    def test_export_device_bundle_atomic_permissions_and_order(self) -> None:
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
            self.assertIn("without `--no-http`", str(ctx.exception))

            mitm_dir.mkdir()
            (mitm_dir / "mitmproxy-ca-cert.pem").write_bytes(cert_pem)
            (mitm_dir / "wireguard.conf").write_text(
                json.dumps({"server_key": server_priv, "client_key": client_priv}),
                encoding="utf-8",
            )

            # Invalid endpoint must NOT leave a Magisk ZIP behind.
            with self.assertRaises(ValueError):
                db.export_device_bundle(mitm_dir, "invalid-endpoint", out_dir)
            self.assertFalse((out_dir / "vibecast-mitm-ca-magisk.zip").exists())

            # Pre-existing symlink out_dir must be refused.
            sym_out = root / "sym_bundle"
            real_dir = root / "real_dir"
            real_dir.mkdir(mode=0o755)
            sym_out.symlink_to(real_dir)
            with self.assertRaises(OSError):
                db.export_device_bundle(mitm_dir, "10.0.30.21:51820", sym_out)

            # Combined key+cert PEM must NOT leak PRIVATE KEY into the 0644 Magisk ZIP.
            combined_pem = _make_self_signed_cert(include_key=True)
            combo_zip = root / "combo.zip"
            combo_name = db.build_magisk_ca_zip(combined_pem, combo_zip)
            with zipfile.ZipFile(combo_zip) as zf:
                for entry in (f"certs/{combo_name}", f"system/etc/security/cacerts/{combo_name}"):
                    content = zf.read(entry)
                    self.assertIn(b"BEGIN CERTIFICATE", content)
                    self.assertNotIn(b"PRIVATE KEY", content)
                der_content = zf.read(f"certs_der/{combo_name}")
                self.assertNotIn(b"PRIVATE KEY", der_content)
                x509.load_der_x509_certificate(der_content)

            # Pre-existing symlink target must NOT be overwritten or chmodded.
            out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            victim = root / "victim.txt"
            victim.write_text("keep-me", encoding="utf-8")
            victim.chmod(0o644)
            wg_path = out_dir / "wg_mitm.conf"
            wg_path.symlink_to(victim)

            result = db.export_device_bundle(mitm_dir, "10.0.30.21:51820", out_dir)
            self.assertTrue(Path(result["magisk_zip"]).is_file())
            self.assertFalse(wg_path.is_symlink())
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep-me")
            self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(wg_path.stat().st_mode), 0o600)

            # Fresh out_dir must be created with mode 0700.
            fresh_out = root / "fresh_bundle"
            db.export_device_bundle(mitm_dir, "10.0.30.21:51820", fresh_out)
            self.assertEqual(stat.S_IMODE(fresh_out.stat().st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()
