from __future__ import annotations

import base64
import datetime
import ipaddress
import json
import os
import stat
import shutil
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
        computed = db._parse_cert_and_hash(cert_pem)[0]
        proc = subprocess.run(
            ["openssl", "x509", "-subject_hash_old", "-noout"],
            input=cert_pem,
            capture_output=True,
            check=True,
        )
        expected = proc.stdout.decode("ascii").strip()
        self.assertEqual(computed, expected)

    def test_removing_the_module_removes_only_its_own_user_ca(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / "cacerts-added"
            module = root / "module"
            cert_name = db.build_magisk_ca_zip(_make_self_signed_cert(), root / "module.zip")
            with zipfile.ZipFile(root / "module.zip") as zf:
                zf.extractall(module)
            script = (module / "uninstall.sh").read_text()
            self.assertIn("/data/misc/user/0/cacerts-added/", script)
            (module / "uninstall.sh").write_text(
                script.replace("/data/misc/user/0/cacerts-added", str(store))
            )
            own = (module / "certs_der" / cert_name).read_bytes()
            for installed, stays in ((own, False), (b"another CA", True)):
                store.mkdir(exist_ok=True)
                (store / cert_name).write_bytes(installed)
                (store / "0badcafe.0").write_bytes(own)
                subprocess.run(["sh", str(module / "uninstall.sh")], check=True)
                self.assertEqual((store / cert_name).exists(), stays)
                self.assertTrue((store / "0badcafe.0").exists())

    def test_module_keeps_another_ca_with_the_same_subject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            user_dir = root / "user"
            store = user_dir / "cacerts-added"
            module = root / "module"
            cert_name = db.build_magisk_ca_zip(_make_self_signed_cert(), root / "module.zip")
            with zipfile.ZipFile(root / "module.zip") as zf:
                zf.extractall(module)
            own = (module / "certs_der" / cert_name).read_bytes()
            first, second = store / cert_name, store / f"{cert_name[:-2]}.1"
            uninstall = module / "uninstall.sh"
            uninstall.write_text(
                uninstall.read_text().replace("/data/misc/user/0", str(user_dir))
            )
            script = (module / "post-fs-data.sh").read_text()
            install = (
                "chown() { :; }\nrestorecon() { :; }\n"
                + script[: script.index("\ninstall_user_certs\n")]
            )
            install = install.replace("/data/misc/user/0", str(user_dir)).replace(
                'MODDIR="${0%/*}"', f'MODDIR="{module}"'
            )

            def run_install() -> None:
                subprocess.run(["sh", "-c", install + "\ninstall_user_certs"], check=True)

            store.mkdir(parents=True)
            first.write_bytes(b"another CA")
            outside = root / "outside"
            outside.write_bytes(b"")
            (store / f"{second.name}.new").symlink_to(outside)
            run_install()
            run_install()
            self.assertEqual(outside.read_bytes(), b"")
            self.assertEqual(first.read_bytes(), b"another CA")
            self.assertEqual(second.read_bytes(), own)
            subprocess.run(["sh", str(uninstall)], check=True)
            self.assertEqual([p.name for p in store.iterdir()], [cert_name])

            # The other CA came later: Android must still find it.
            first.write_bytes(own)
            second.write_bytes(b"another CA")
            subprocess.run(["sh", str(uninstall)], check=True)
            self.assertEqual(first.read_bytes(), b"")
            self.assertEqual(second.read_bytes(), b"another CA")

    def test_stage_holds_the_stock_cas_and_the_one_of_the_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            module, stage, stock = root / "module", root / "stage", root / "stock"
            cert_name = db.build_magisk_ca_zip(_make_self_signed_cert(), root / "module.zip")
            with zipfile.ZipFile(root / "module.zip") as zf:
                zf.extractall(module)
            stock.mkdir()
            (stock / "11111111.0").write_bytes(b"stock")
            script = (module / "service.sh").read_text()
            script = (
                script[: script.index("# Android looks for CAs")]
                .replace("/data/adb/vibecast-cacerts", str(stage))
                .replace("/apex/com.android.conscrypt", str(root / "apex"))
                .replace("/system/etc/security/cacerts", str(stock))
                .replace('MODDIR="${0%/*}"', f'MODDIR="{module}"')
            )
            run = "chown() { :; }\nchcon() { :; }\nmount() { :; }\n" + script + "\nstage_certs"

            subprocess.run(["sh", "-c", run], check=True)
            self.assertEqual({p.name for p in stage.iterdir()}, {"11111111.0", cert_name})
            # A CA that the stock store no longer has goes, and one that changed is updated.
            (stage / "22222222.0").write_bytes(b"gone")
            (stage / cert_name).write_bytes(b"old")
            subprocess.run(["sh", "-c", run], check=True)
            self.assertEqual({p.name for p in stage.iterdir()}, {"11111111.0", cert_name})
            self.assertEqual(
                (stage / cert_name).read_bytes(), (module / "certs" / cert_name).read_bytes()
            )
            # Never write through a symlink.
            target = root / "target"
            shutil.move(stage, target)
            stage.symlink_to(target)
            (target / cert_name).write_bytes(b"old")
            self.assertNotEqual(subprocess.run(["sh", "-c", run], check=False).returncode, 0)
            self.assertEqual((target / cert_name).read_bytes(), b"old")

    def test_installing_over_a_module_removes_its_ca(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / "cacerts-added"
            store.mkdir()
            for name in ("modules", "modules_update"):
                cert_name = db.build_magisk_ca_zip(_make_self_signed_cert(), root / "module.zip")
                with zipfile.ZipFile(root / "module.zip") as zf:
                    zf.extractall(root / name / "ca")
            old = (root / "modules/ca/certs_der" / cert_name).read_bytes()
            new = (root / "modules_update/ca/certs_der" / cert_name).read_bytes()
            self.assertNotEqual(old, new)
            (store / cert_name).write_bytes(old)
            (store / f"{cert_name[:-2]}.1").write_bytes(b"another CA")
            for script in (root / "modules_update/ca").glob("*.sh"):
                script.write_text(
                    script.read_text()
                    .replace("/data/misc/user/0/cacerts-added", str(store))
                    .replace("/data/adb/modules/", f"{root}/modules/")
                )
            subprocess.run(
                ["sh", "-c", "set_perm_recursive() { :; }\n. \"$MODPATH/customize.sh\""],
                env={**os.environ, "MODPATH": str(root / "modules_update/ca")},
                check=True,
            )
            self.assertEqual((store / cert_name).read_bytes(), b"")
            self.assertEqual((store / f"{cert_name[:-2]}.1").read_bytes(), b"another CA")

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
                    "uninstall.sh",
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
                self.assertIn('STAGE_META="/data/adb/vibecast-cacerts.source-apex"', service_sh)
                self.assertNotIn('$STAGE/.source-apex', service_sh)
                # Run the /proc sweep against this host's procfs; it must visit
                # live processes (procfs reports st_size 0 for every cmdline).
                loop_start = service_sh.index("for pid_dir in /proc/[0-9]*")
                loop_end = service_sh.index("\ndone\n", loop_start) + len("\ndone\n")
                sweep = 'bind_ns() { echo "$1"; }\n' + service_sh[loop_start:loop_end]
                visited = subprocess.run(
                    ["sh", "-c", sweep], capture_output=True, text=True, check=True
                ).stdout.split()
                self.assertIn(str(os.getpid()), visited)
                self.assertIn('${NS_ID#*[}', service_sh)
                self.assertNotIn("tr -d '[]'", service_sh)
                self.assertLess(
                    service_sh.index("/apex/com.android.conscrypt@*/cacerts"),
                    service_sh.index('if [ -d "$APEX_DIR" ]'),
                )

                for script in (
                    "META-INF/com/google/android/update-binary",
                    "customize.sh",
                    "post-fs-data.sh",
                    "service.sh",
                    "uninstall.sh",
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

            # mitmproxy leaves its private keys readable by others.
            self.assertEqual((mitm_dir / "wireguard.conf").stat().st_mode & 0o777, 0o600)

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


class TestUninstallScriptSafety(unittest.TestCase):
    def test_uninstall_skips_symlinks_and_non_numeric_suffixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod_dir = root / "mod"
            certs_dir = mod_dir / "certs_der"
            user_dir = root / "data" / "misc" / "user" / "0"
            user_cacerts = user_dir / "cacerts-added"
            outside = root / "outside_secret"
            certs_dir.mkdir(parents=True)
            user_cacerts.mkdir(parents=True)

            cert_bytes = b"public-der-ca-bytes"
            (certs_dir / "deadbeef.0").write_bytes(cert_bytes)
            outside.write_bytes(cert_bytes)
            (user_cacerts / "deadbeef.0").symlink_to(outside)
            (user_cacerts / "deadbeef.0.new").write_bytes(cert_bytes)
            (user_cacerts / "deadbeef.1").write_bytes(cert_bytes)
            (user_cacerts / "deadbeef.2").write_bytes(b"other-ca")

            script = db._UNINSTALL_SH.replace("/data/misc/user/0", str(user_dir))
            proc = subprocess.run(
                ["sh", "-s", "--", str(mod_dir)],
                input=script,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(outside.read_bytes(), cert_bytes)
            self.assertEqual((user_cacerts / "deadbeef.0.new").read_bytes(), cert_bytes)
            # Slot .1 matches and has slot .2 after it, so it is truncated to 0 bytes.
            self.assertEqual((user_cacerts / "deadbeef.1").read_bytes(), b"")
            self.assertEqual((user_cacerts / "deadbeef.2").read_bytes(), b"other-ca")


if __name__ == "__main__":
    unittest.main()
