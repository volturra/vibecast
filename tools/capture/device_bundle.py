"""Android 14+ Magisk system-CA module and WireGuard client profile exporter.

Packages mitmproxy's generated CA certificate (``mitmproxy-ca-cert.pem``) into
a Magisk module that injects it into both ``/apex/com.android.conscrypt/cacerts``
(Android 14+) and ``/system/etc/security/cacerts``, and renders a ready-to-import
``wg_mitm.conf`` profile from mitmproxy's JSON ``wireguard.conf``.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import struct
import zipfile
from collections.abc import Sequence
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

DEFAULT_EXCLUDE_CIDRS: tuple[str, ...] = ("10.0.0.0/8",)
DEFAULT_WG_ADDRESS = "10.0.0.1/32"
DEFAULT_WG_DNS = "10.0.0.53"
DEFAULT_MODULE_ID = "vibecast_mitm_ca"

_MODULE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")

_UPDATE_BINARY = """#!/sbin/sh
umask 022
ui_print() { echo "$1"; }
require_new_magisk() {
  ui_print "*******************************"
  ui_print " Please install Magisk v20.4+! "
  ui_print "*******************************"
  exit 1
}
OUTFD=$2
ZIPFILE=$3
mount /data 2>/dev/null
[ -f /data/adb/magisk/util_functions.sh ] || require_new_magisk
. /data/adb/magisk/util_functions.sh
[ $MAGISK_VER_CODE -lt 20400 ] && require_new_magisk
install_module
exit 0
"""

_CUSTOMIZE_SH = """# Set permissions for packaged certificates.
set_perm_recursive "$MODPATH/system/etc/security/cacerts" 0 0 0755 0644
set_perm_recursive "$MODPATH/certs" 0 0 0755 0644
"""

_STAGE_HELPER_SH = """STAGE="/data/local/tmp/vibecast-cacerts"
APEX_DIR="/apex/com.android.conscrypt/cacerts"

find_stock_certs() {
  if [ -d "$APEX_DIR" ] && [ -n "$(ls "$APEX_DIR"/*.0 2>/dev/null)" ]; then
    echo "$APEX_DIR"
    return 0
  fi
  for d in /apex/com.android.conscrypt@*/cacerts; do
    if [ -d "$d" ] && [ -n "$(ls "$d"/*.0 2>/dev/null)" ]; then
      echo "$d"
      return 0
    fi
  done
  if [ -d /system/etc/security/cacerts ] && [ -n "$(ls /system/etc/security/cacerts/*.0 2>/dev/null)" ]; then
    echo "/system/etc/security/cacerts"
    return 0
  fi
  return 1
}

stage_certs() {
  STOCK_DIR="$(find_stock_certs)" || return 1
  if [ -z "$(ls "$STOCK_DIR"/*.0 2>/dev/null)" ]; then
    return 1
  fi
  mkdir -p "$STAGE"
  if ! grep -q " $STAGE tmpfs " /proc/mounts 2>/dev/null; then
    mount -t tmpfs tmpfs "$STAGE" || return 1
  fi
  cp -f "$STOCK_DIR"/*.0 "$STAGE"/ || return 1
  if [ -d "$MODDIR/certs" ]; then
    cp -f "$MODDIR/certs"/*.0 "$STAGE"/ || return 1
  fi
  if [ -z "$(ls "$STAGE"/*.0 2>/dev/null)" ]; then
    return 1
  fi
  chown -R 0:0 "$STAGE"
  chmod 0755 "$STAGE"
  chmod 0644 "$STAGE"/*.0
  chcon -R u:object_r:system_security_cacerts_file:s0 "$STAGE" 2>/dev/null || true
  return 0
}
"""

_POST_FS_DATA_SH = (
    """#!/system/bin/sh
MODDIR="${0%/*}"
"""
    + _STAGE_HELPER_SH
    + """
stage_certs || exit 0
exit 0
"""
)

_SERVICE_SH = (
    """#!/system/bin/sh
MODDIR="${0%/*}"
"""
    + _STAGE_HELPER_SH
    + """
# Wait up to 60s for Android boot to complete so zygote and APEX mounts are ready.
i=0
while [ "$i" -lt 60 ]; do
  if [ "$(getprop sys.boot_completed)" = "1" ]; then
    break
  fi
  sleep 1
  i=$((i + 1))
done

stage_certs || exit 0

if [ ! -d "$APEX_DIR" ]; then
  exit 0
fi

SEEN_NS=""

bind_ns() {
  PID="$1"
  NS_LINK="/proc/$PID/ns/mnt"
  [ -r "$NS_LINK" ] || return 0
  NS_ID="$(readlink "$NS_LINK" 2>/dev/null)" || return 0
  [ -n "$NS_ID" ] || return 0
  case " $SEEN_NS " in
    *" $NS_ID "*) return 0 ;;
  esac
  SEEN_NS="$SEEN_NS $NS_ID"
  if grep -q " $APEX_DIR " "/proc/$PID/mountinfo" 2>/dev/null; then
    if grep -q " $APEX_DIR .* tmpfs " "/proc/$PID/mountinfo" 2>/dev/null; then
      return 0
    fi
  fi
  nsenter --mount="$NS_LINK" -- /system/bin/mount --bind "$STAGE" "$APEX_DIR" 2>/dev/null || true
}

# Root/init namespace first, then zygote variants and existing app processes.
bind_ns 1
for name in zygote zygote64 webview_zygote com.google.android.apps.mediashell; do
  for pid in $(pgrep -f "$name" 2>/dev/null); do
    bind_ns "$pid"
  done
done
for pid_dir in /proc/[0-9]*; do
  pid="${pid_dir#/proc/}"
  [ -f "$pid_dir/cmdline" ] || continue
  bind_ns "$pid"
done

exit 0
"""
)


def compute_allowed_ips(exclude_cidrs: Sequence[str] = DEFAULT_EXCLUDE_CIDRS) -> str:
    """Return WireGuard ``AllowedIPs`` covering IPv4 minus ``exclude_cidrs``."""
    remaining: list[ipaddress.IPv4Network] = [ipaddress.IPv4Network("0.0.0.0/0")]
    for raw in exclude_cidrs:
        excl = ipaddress.IPv4Network(raw.strip(), strict=False)
        next_remaining: list[ipaddress.IPv4Network] = []
        for net in remaining:
            if not net.overlaps(excl):
                next_remaining.append(net)
            elif excl.supernet_of(net) or net == excl:
                continue
            else:
                next_remaining.extend(net.address_exclude(excl))
        remaining = next_remaining
    collapsed = list(ipaddress.collapse_addresses(remaining))
    if not collapsed:
        raise ValueError("exclude_cidrs covers all of 0.0.0.0/0; no AllowedIPs remain")
    return ", ".join(str(n) for n in collapsed)


def derive_wireguard_public_key(private_key_b64: str) -> str:
    """Derive a base64 WireGuard Curve25519 public key from a base64 private key."""
    try:
        raw = base64.b64decode(private_key_b64.strip(), validate=True)
    except Exception as exc:
        raise ValueError(f"invalid base64 WireGuard private key: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"WireGuard private key must be 32 bytes, got {len(raw)}")
    priv = X25519PrivateKey.from_private_bytes(raw)
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(pub_bytes).decode("ascii")


def _validate_endpoint(endpoint: str) -> str:
    ep = endpoint.strip()
    if not ep or _CONTROL_OR_SPACE_RE.search(ep):
        raise ValueError(f"invalid WireGuard endpoint: {endpoint!r}")
    host, sep, port_str = ep.rpartition(":")
    if not sep or not host:
        raise ValueError(f"endpoint must be host:port, got: {endpoint!r}")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"invalid endpoint port in {endpoint!r}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"endpoint port out of range (1-65535): {port}")
    return ep


def render_wireguard_client_conf(
    wg_json_path: Path,
    endpoint: str,
    exclude_cidrs: Sequence[str] = DEFAULT_EXCLUDE_CIDRS,
    address: str = DEFAULT_WG_ADDRESS,
    dns: str = DEFAULT_WG_DNS,
) -> str:
    """Render a WireGuard client INI profile from mitmproxy's ``wireguard.conf`` JSON."""
    ep = _validate_endpoint(endpoint)
    allowed_ips = compute_allowed_ips(exclude_cidrs)
    data = json.loads(Path(wg_json_path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{wg_json_path}: expected JSON object")
    server_key = data.get("server_key")
    client_key = data.get("client_key")
    if not isinstance(server_key, str) or not isinstance(client_key, str):
        raise ValueError(f"{wg_json_path}: missing string 'server_key' or 'client_key'")
    server_pub = derive_wireguard_public_key(server_key)
    # Validate client key shape without logging it.
    derive_wireguard_public_key(client_key)
    return (
        "[Interface]\n"
        f"PrivateKey = {client_key.strip()}\n"
        f"Address = {address.strip()}\n"
        f"DNS = {dns.strip()}\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {server_pub}\n"
        f"AllowedIPs = {allowed_ips}\n"
        f"Endpoint = {ep}\n"
    )


def cert_subject_hash_old(cert_pem: bytes) -> str:
    """Compute OpenSSL ``-subject_hash_old`` (8 lowercase hex chars) for a PEM cert."""
    cert = x509.load_pem_x509_certificate(cert_pem)
    subject_der = cert.subject.public_bytes()
    digest = hashlib.md5(subject_der).digest()  # noqa: S324 — matches OpenSSL hash name
    val = struct.unpack("<I", digest[:4])[0]
    return f"{val:08x}"


def _zip_add_bytes(zf: zipfile.ZipFile, name: str, data: bytes, mode: int = 0o644) -> None:
    info = zipfile.ZipInfo(name)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (0o100000 | mode) << 16
    zf.writestr(info, data)


def build_magisk_ca_zip(
    cert_pem: bytes,
    out_zip: Path,
    module_id: str = DEFAULT_MODULE_ID,
) -> str:
    """Write a Magisk module ZIP installing ``cert_pem`` into Android 14+ Conscrypt APEX.

    Returns the installed certificate filename (``<hash>.0``).
    """
    if not _MODULE_ID_RE.match(module_id):
        raise ValueError(f"invalid Magisk module id: {module_id!r}")
    cert_hash = cert_subject_hash_old(cert_pem)
    cert_name = f"{cert_hash}.0"

    module_prop = (
        f"id={module_id}\n"
        "name=vibecast mitmproxy System CA\n"
        "version=v1.0\n"
        "versionCode=1\n"
        "author=vibecast\n"
        "description=Installs mitmproxy CA into Android 14+ Conscrypt APEX "
        "and legacy system cert stores\n"
    )

    out_zip = Path(out_zip)
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _zip_add_bytes(
            zf,
            "META-INF/com/google/android/update-binary",
            _UPDATE_BINARY.encode("utf-8"),
            0o755,
        )
        _zip_add_bytes(
            zf,
            "META-INF/com/google/android/updater-script",
            b"#MAGISK\n",
            0o644,
        )
        _zip_add_bytes(zf, "module.prop", module_prop.encode("utf-8"), 0o644)
        _zip_add_bytes(zf, "customize.sh", _CUSTOMIZE_SH.encode("utf-8"), 0o755)
        _zip_add_bytes(zf, "post-fs-data.sh", _POST_FS_DATA_SH.encode("utf-8"), 0o755)
        _zip_add_bytes(zf, "service.sh", _SERVICE_SH.encode("utf-8"), 0o755)
        _zip_add_bytes(zf, f"certs/{cert_name}", cert_pem, 0o644)
        _zip_add_bytes(zf, f"system/etc/security/cacerts/{cert_name}", cert_pem, 0o644)
    return cert_name


def export_device_bundle(
    mitmproxy_dir: Path,
    endpoint: str,
    out_dir: Path,
    exclude_cidrs: Sequence[str] = DEFAULT_EXCLUDE_CIDRS,
    address: str = DEFAULT_WG_ADDRESS,
    dns: str = DEFAULT_WG_DNS,
) -> dict[str, str]:
    """Export ``vibecast-mitm-ca-magisk.zip`` and ``wg_mitm.conf`` into ``out_dir``."""
    mitmproxy_dir = Path(mitmproxy_dir).expanduser()
    cert_path = mitmproxy_dir / "mitmproxy-ca-cert.pem"
    wg_json_path = mitmproxy_dir / "wireguard.conf"
    missing = [str(p) for p in (cert_path, wg_json_path) if not p.is_file()]
    if missing:
        raise FileNotFoundError(
            "Missing mitmproxy material: "
            + ", ".join(missing)
            + ". Run `uv run capture.py daemon` (or `uv run mitmdump --mode wireguard`) "
            "once on the capture host first."
        )

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    magisk_zip = out_dir / "vibecast-mitm-ca-magisk.zip"
    wg_conf = out_dir / "wg_mitm.conf"

    cert_name = build_magisk_ca_zip(cert_path.read_bytes(), magisk_zip)
    wg_text = render_wireguard_client_conf(
        wg_json_path,
        endpoint=endpoint,
        exclude_cidrs=exclude_cidrs,
        address=address,
        dns=dns,
    )

    fd = os.open(wg_conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, wg_text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(wg_conf, 0o600)

    return {
        "magisk_zip": str(magisk_zip),
        "wg_conf": str(wg_conf),
        "cert_name": cert_name,
    }
