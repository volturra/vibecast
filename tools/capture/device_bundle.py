"""Android 14+ Magisk system-CA module and WireGuard client profile exporter.

Packages mitmproxy's generated CA certificate (``mitmproxy-ca-cert.pem``) into
a Magisk module that injects it into ``/apex/com.android.conscrypt/cacerts``
(Android 14+), ``/system/etc/security/cacerts`` and the user CA store (until the
module is removed), and renders a ready-to-import
``wg_mitm.conf`` profile from mitmproxy's JSON ``wireguard.conf``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import ipaddress
import json
import re
import struct
import zipfile
from collections.abc import Sequence
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from common import (
    DEFAULT_WG_ADDRESS,
    DEFAULT_WG_DNS,
    atomic_temp_file,
    atomic_write_private,
    ensure_private_dir,
    parse_host_port,
)

DEFAULT_EXCLUDE_CIDRS: tuple[str, ...] = ("10.0.0.0/8",)
MODULE_ID = "vibecast_mitm_ca"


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
set_perm_recursive "$MODPATH/certs_der" 0 0 0755 0644
# Remove the CA of the installed version from the user store: it can differ from this
# one, and no later script would know it. The next boot installs this one.
sh "$MODPATH/uninstall.sh" "/data/adb/modules/${MODPATH##*/}"
"""

_CERT_HELPER_SH = """STAGE="/data/adb/vibecast-cacerts"
STAGE_META="/data/adb/vibecast-cacerts.source-apex"
APEX_DIR="/apex/com.android.conscrypt/cacerts"

find_stock_certs() {
  for d in /apex/com.android.conscrypt@*/cacerts; do
    if [ -d "$d" ] && [ -n "$(ls "$d"/*.0 2>/dev/null)" ]; then
      echo "$d"
      return 0
    fi
  done
  if [ -d "$APEX_DIR" ] && [ -n "$(ls "$APEX_DIR"/*.0 2>/dev/null)" ]; then
    echo "$APEX_DIR"
    return 0
  fi
  if [ -d /system/etc/security/cacerts ] && [ -n "$(ls /system/etc/security/cacerts/*.0 2>/dev/null)" ]; then
    echo "/system/etc/security/cacerts"
    return 0
  fi
  return 1
}

fix_stage_perms() {
  chown -R 0:0 "$STAGE"
  chmod 0755 "$STAGE"
  chmod 0644 "$STAGE"/*.0
  chcon -R u:object_r:system_security_cacerts_file:s0 "$STAGE" 2>/dev/null || true
}

stage_has_module_certs() {
  [ -d "$MODDIR/certs" ] || return 0
  for cert in "$MODDIR/certs"/*.0; do
    [ -f "$cert" ] || continue
    cmp -s "$cert" "$STAGE/${cert##*/}" || return 1
  done
  return 0
}

prune_stale_stage_certs() {
  STOCK_DIR="$1"
  for existing in "$STAGE"/*.0; do
    [ -f "$existing" ] || continue
    base="${existing##*/}"
    if [ ! -f "$STOCK_DIR/$base" ] && [ ! -f "$MODDIR/certs/$base" ]; then
      rm -f "$existing"
    fi
  done
}

stage_certs() {
  [ ! -L "$STAGE" ] || return 1
  [ ! -L "$STAGE_META" ] || return 1
  if grep -q " $STAGE tmpfs " /proc/mounts 2>/dev/null \
    && [ -n "$(ls "$STAGE"/*.0 2>/dev/null)" ] \
    && [ -f "$STAGE_META" ] \
    && stage_has_module_certs; then
    fix_stage_perms
    return 0
  fi
  STOCK_DIR="$(find_stock_certs)" || return 1
  mkdir -p "$STAGE"
  chown 0:0 "$STAGE"
  chmod 0700 "$STAGE"
  if ! grep -q " $STAGE tmpfs " /proc/mounts 2>/dev/null; then
    mount -t tmpfs -o mode=0755,uid=0,gid=0 tmpfs "$STAGE" || return 1
  fi
  cp -f "$STOCK_DIR"/*.0 "$STAGE"/ || return 1
  if [ -d "$MODDIR/certs" ]; then
    cp -f "$MODDIR/certs"/*.0 "$STAGE"/ || return 1
  fi
  prune_stale_stage_certs "$STOCK_DIR"
  case "$STOCK_DIR" in
    /apex/com.android.conscrypt*)
      : > "$STAGE_META" || return 1
      chown 0:0 "$STAGE_META"
      chmod 0600 "$STAGE_META"
      ;;
    *)
      rm -f "$STAGE_META"
      ;;
  esac
  fix_stage_perms
  return 0
}

# Android looks for CAs with the same subject, such as those of two mitmproxy
# installations, at <hash>.0, <hash>.1 and so on. An empty file is a deleted CA.
user_cert_slot() {
  base="${1##*/}"
  n=0
  while [ "$n" -lt 10 ]; do
    slot="$USER_CACERTS/${base%.*}.$n"
    if [ ! -s "$slot" ] || cmp -s "$1" "$slot"; then
      echo "$slot"
      return 0
    fi
    n=$((n + 1))
  done
  return 1
}

install_user_certs() {
  USER_DIR="/data/misc/user/0"
  USER_CACERTS="$USER_DIR/cacerts-added"
  [ -d "$MODDIR/certs_der" ] || return 0
  [ -d "$USER_DIR" ] && [ ! -L "$USER_DIR" ] || return 0
  [ ! -L "$USER_CACERTS" ] || return 0
  mkdir -p "$USER_CACERTS" || return 0
  chown 1000:1000 "$USER_CACERTS"
  chmod 0755 "$USER_CACERTS"
  for cert in "$MODDIR/certs_der"/*.0; do
    [ -f "$cert" ] || continue
    dst="$(user_cert_slot "$cert")" || continue
    [ ! -L "$dst" ] || continue
    if ! cmp -s "$cert" "$dst"; then
      # Remove it first: cp would write through a symlink.
      rm -f "$dst.new"
      cp "$cert" "$dst.new" && mv -f "$dst.new" "$dst" || continue
    fi
    chown 1000:1000 "$dst"
    chmod 0644 "$dst"
  done
  restorecon -R "$USER_CACERTS" 2>/dev/null \
    || chcon -R u:object_r:misc_user_data_file:s0 "$USER_CACERTS" 2>/dev/null \
    || true
}
"""

_POST_FS_DATA_SH = (
    """#!/system/bin/sh
MODDIR="${0%/*}"
"""
    + _CERT_HELPER_SH
    + """
install_user_certs

stage_certs || exit 0
exit 0
"""
)

_SERVICE_SH = (
    """#!/system/bin/sh
MODDIR="${0%/*}"
"""
    + _CERT_HELPER_SH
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

install_user_certs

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
  NS_ID="${NS_ID#*[}"
  NS_ID="${NS_ID%]*}"
  [ -n "$NS_ID" ] || return 0
  case " $SEEN_NS " in
    *" $NS_ID "*) return 0 ;;
  esac
  SEEN_NS="$SEEN_NS $NS_ID"
  if grep -q " $APEX_DIR .* tmpfs " "/proc/$PID/mountinfo" 2>/dev/null; then
    return 0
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


# Magisk runs this when it removes the module, and customize.sh runs it with the
# directory of the version that a new one replaces. The user store is the only place
# outside the module where the CA survives a reboot.
_UNINSTALL_SH = """#!/system/bin/sh
MODDIR="${1:-${0%/*}}"
USER_CACERTS="/data/misc/user/0/cacerts-added"
USER_DIR="${USER_CACERTS%/*}"
[ ! -L "$USER_DIR" ] && [ ! -L "$USER_CACERTS" ] && [ -d "$USER_CACERTS" ] || exit 0
for cert in "$MODDIR/certs_der"/*.0; do
  [ -f "$cert" ] || continue
  base="${cert##*/}"
  for dst in "/data/misc/user/0/cacerts-added/${base%.*}".*; do
    [ ! -L "$dst" ] && [ -f "$dst" ] || continue
    suffix="${dst##*.}"
    case "$suffix" in
      ''|*[!0-9]*) continue ;;
    esac
    cmp -s "$cert" "$dst" || continue
    if [ -e "${dst%.*}.$((suffix + 1))" ]; then
      # Android stops at the first missing number, but skips an empty file.
      : > "$dst"
    else
      rm -f "$dst"
    fi
  done
done
exit 0
"""


def compute_allowed_ips(
    exclude_cidrs: Sequence[str] = DEFAULT_EXCLUDE_CIDRS,
    include_cidrs: Sequence[str] = (),
) -> str:
    """Return WireGuard ``AllowedIPs`` covering IPv4 minus ``exclude_cidrs`` plus ``include_cidrs``."""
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
    for raw in include_cidrs:
        remaining.append(ipaddress.IPv4Network(raw.strip(), strict=False))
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
    host, port = parse_host_port(endpoint, require_port=True)
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def endpoint_in_tunnel(endpoint: str, exclude_cidrs: Sequence[str]) -> bool:
    """Whether the tunnel takes the LAN of ``endpoint`` with it, as far as its address
    tells. Cast and mDNS would then not reach the device."""
    host, _port = parse_host_port(endpoint, require_port=True)
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return address.is_private and not any(
        address in ipaddress.IPv4Network(cidr.strip(), strict=False) for cidr in exclude_cidrs
    )


def _validate_address(address: str) -> str:
    try:
        iface = ipaddress.IPv4Interface(address.strip())
    except ValueError as exc:
        raise ValueError(f"invalid WireGuard Address CIDR: {address!r}") from exc
    return str(iface)


def _validate_dns(dns: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(dns.strip())
    except ValueError as exc:
        raise ValueError(f"invalid WireGuard DNS IPv4 address: {dns!r}") from exc


def render_wireguard_client_conf(
    wg_json_path: Path,
    endpoint: str,
    exclude_cidrs: Sequence[str] = DEFAULT_EXCLUDE_CIDRS,
    address: str = DEFAULT_WG_ADDRESS,
    dns: str = DEFAULT_WG_DNS,
) -> str:
    """Render a WireGuard client INI profile from mitmproxy's ``wireguard.conf`` JSON.

    Always keeps ``dns/32`` inside ``AllowedIPs`` so DNS queries reach mitmproxy's
    resolver even when ``exclude_cidrs`` covers the surrounding subnet (for example
    ``10.0.0.0/8`` containing ``10.0.0.53``).
    """
    ep = _validate_endpoint(endpoint)
    addr = _validate_address(address)
    dns_ip = _validate_dns(dns)
    allowed_ips = compute_allowed_ips(exclude_cidrs, include_cidrs=(f"{dns_ip}/32",))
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
        f"Address = {addr}\n"
        f"DNS = {dns_ip}\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {server_pub}\n"
        f"AllowedIPs = {allowed_ips}\n"
        f"Endpoint = {ep}\n"
    )


def _parse_cert_and_hash(cert_pem: bytes) -> tuple[str, bytes, bytes]:
    """Parse PEM certificate, return ``(openssl_hash_old, clean_cert_pem, cert_der)``.

    Re-serializing strips any trailing blocks (such as a private key in a combined PEM).
    """
    cert = x509.load_pem_x509_certificate(cert_pem)
    subject_der = cert.subject.public_bytes()
    digest = hashlib.md5(subject_der).digest()  # noqa: S324 — matches OpenSSL hash name
    val = struct.unpack("<I", digest[:4])[0]
    return f"{val:08x}", cert.public_bytes(Encoding.PEM), cert.public_bytes(Encoding.DER)


def _zip_add_bytes(zf: zipfile.ZipFile, name: str, data: bytes, mode: int = 0o644) -> None:
    info = zipfile.ZipInfo(name)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (0o100000 | mode) << 16
    zf.writestr(info, data)


def build_magisk_ca_zip(cert_pem: bytes, out_zip: Path) -> str:
    """Write a Magisk module ZIP that installs ``cert_pem`` on the device.

    Targets: the Android 14+ Conscrypt APEX, the user CA store (``cacerts-added``, for
    Chrome 140+) and legacy ``/system/etc/security/cacerts``.

    Returns the installed certificate filename (``<hash>.0``).
    """
    cert_hash, clean_cert_pem, cert_der = _parse_cert_and_hash(cert_pem)
    cert_name = f"{cert_hash}.0"

    module_prop = (
        f"id={MODULE_ID}\n"
        "name=vibecast mitmproxy System CA\n"
        "version=v1.0\n"
        "versionCode=1\n"
        "author=vibecast\n"
        "description=Installs mitmproxy CA into Android 14+ Conscrypt APEX, "
        "Chrome 140+ user CA store (cacerts-added), and legacy system cert stores\n"
    )

    out_zip = Path(out_zip)
    with atomic_temp_file(out_zip, 0o644) as tmp_path:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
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
            _zip_add_bytes(zf, "uninstall.sh", _UNINSTALL_SH.encode("utf-8"), 0o755)
            _zip_add_bytes(zf, f"certs/{cert_name}", clean_cert_pem, 0o644)
            _zip_add_bytes(zf, f"certs_der/{cert_name}", cert_der, 0o644)
            _zip_add_bytes(zf, f"system/etc/security/cacerts/{cert_name}", clean_cert_pem, 0o644)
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
            + ". Run `uv run capture.py daemon` (without `--no-http`) or "
            "`(umask 077; uv run mitmdump --mode wireguard)` once on the capture host first."
        )

    # mitmproxy creates this file of private keys with the umask of its caller.
    with contextlib.suppress(OSError):
        wg_json_path.chmod(0o600)

    # Validate and render WireGuard config + cert before writing any output file.
    wg_text = render_wireguard_client_conf(
        wg_json_path,
        endpoint=endpoint,
        exclude_cidrs=exclude_cidrs,
        address=address,
        dns=dns,
    )
    cert_pem = cert_path.read_bytes()
    _cert_hash, clean_cert_pem, _cert_der = _parse_cert_and_hash(cert_pem)

    out_dir = Path(out_dir)
    ensure_private_dir(out_dir)
    magisk_zip = out_dir / "vibecast-mitm-ca-magisk.zip"
    wg_conf = out_dir / "wg_mitm.conf"

    cert_name = build_magisk_ca_zip(clean_cert_pem, magisk_zip)
    atomic_write_private(wg_conf, wg_text.encode("utf-8"), 0o600)

    return {
        "magisk_zip": str(magisk_zip),
        "wg_conf": str(wg_conf),
        "cert_name": cert_name,
    }
