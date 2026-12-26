# Donor Cast Signer (`vibecast-signer`)

`vibecast-signer` is an optional native Rust companion binary that serves the loopback HTTP identity/signing bridge. `vibecast-platform`'s `[auth] provider = "external"` (`ExternalIdentityProvider`) consumes `GET /identity` and `POST /sign`, while operators and monitors consume `GET /health`.

Instead of answering from a static `certs.json` of signatures computed in advance, `vibecast-signer` forwards incoming Cast V2 `AuthChallenge` payloads over TLS port `8009` to a real donor Cast receiver you own (for example, an Android TV box on your LAN), verifies the returned nonce binding, RSA signature, and intermediate certificate chain, and hands the `AuthResponse` back to `vibecast` or `vibecast-audio-daemon`.

Only the donor's rotating public TLS certificate syncs over the network; provision its matching local transport key (`Key_B`, `device.key.pem`) once, and, when `--sync-key-path` is set, `vibecast-signer` checks the donor certificate's SPKI SHA-256 against it on every certificate sync and on every `/health`, `/identity` and `/sign` request.

`aws-lc-rs` enforces digest-length salt (`hLen`, 32 bytes for SHA-256) when verifying `RSASSA_PSS` challenges, and `vibecast-signer` bundles no Google Cast Root CA anchor; pin the donor with `--sync-key-path` (and `expected_tls_cert_sha256` on `POST /sign`).

## Modes

- **`--serve`** (default): Runs the loopback-only HTTP bridge (`127.0.0.1:8011`), optionally syncing `--sync-cert-path` on startup and on a background timer (`--cert-poll-seconds`, default `300` when `--sync-cert-path` is set; `0` disables periodic polling). The first sync runs while the signer already serves requests. If fetching the donor's TLS certificate fails then (e.g. donor unreachable), the signer logs a warning and retries every 10 s (or every `--cert-poll-seconds`, if shorter) until a sync succeeds, even when `--cert-poll-seconds` is `0`. With `--sync-cert-path` set, a missing or unreadable `--sync-key-path` always exits at startup. If that first fetch succeeds, a key mismatch or a `--sync-cert-path` that cannot be read, or cannot be written although the certificate changed, stops the signer; when a later retry finds the problem, the signer logs it on every retry instead. With `--sync-cert-path` but no `--sync-key-path`, the signer warns that it syncs from an unpinned donor. A certificate never replaces a file that is neither empty nor a PEM certificate, such as a private key or the token file. The signer follows symlinks in `--sync-cert-path` and `--cert-out`, and in `--token-file` (where a link to a missing file is an error) and the directory part of `--key-out`, only if no other user may have placed them: the link and every directory on the way to it must belong to root or the signer's user, and none of these directories may be writable by group or others, except sticky ones such as `/tmp`. Otherwise reading or writing the file fails; for `--sync-cert-path`, the sync fails even if the certificate is unchanged. With `--token-file` (auto-created with mode `0600` if absent; the signer exits if the file system lets group or others access the new file, or if an existing token file belongs to neither root nor the signer's user, for example in a container mount: change its owner with `chown` if you supplied the token yourself; otherwise delete the file, because its owner knows the token), the signer requires `Authorization: Bearer`; without it, the signer logs a warning and serves loopback unauthenticated. The signer reads the token file once at startup: restart it after changing the token, or clients that already re-read the file get `401`.
- **`--self-test`**: Runs sequential and concurrent signing checks, CRL rewrite/strip checks, rotation detection (`409`), and an ephemeral loopback HTTP API check against `--donor-host`, including the `--sync-key-path` check when that is configured.
- **`--sync-tls`**: Fetches the donor's active TLS peer certificate and atomically writes it to `--cert-out` (validating SPKI against `--key-path`, or the configured `--sync-key-path` when `--key-path` is omitted).
- **`--bootstrap-adb-key`**: One-time helper that reads `cast_shell.conf.large` via `adb shell su -c` (requiring an `su` binary on the donor device) and writes `pkcs8-rsa-private-key` as a `0600` PKCS#8 PEM to `--key-out` (an error if the file system lets group or others access the new file; pass `--cert-out` to also sync the donor TLS certificate; `--cert-out` requires `--donor-host`, and the signer writes neither file if it cannot fetch the certificate or the key does not match it; if only writing `--cert-out` fails, the signer has already written the new key).

## HTTP API

All routes require exactly one loopback `Host` header (port `1..=65535`, no leading zeros), reject requests carrying an `Origin` header (`403`), a `Sec-Fetch-Site` header other than `none` (`403`), or a missing, duplicate, or non-loopback `Host` header (`403`), and require `Authorization: Bearer <token>` (`401`) when `--token-file` is configured. They share a cap of 8 concurrent donor operations with the background cert poll, returning fail-fast `503` with `{"error": "donor busy"}` (and `"ready": false` on `/health`) when saturated. Each connection serves one request. The signer keeps at most 64 connections open and closes any further one at once. It closes a connection whose request headers take longer than 5 s; `POST /sign` answers `413` when its body is over 64 KiB and `408` when it takes longer than 5 s. The signer logs the cause of every `503` except `donor busy`.

- `GET /health` — Performs a live random-nonce sign against the donor (`200` with `"ready": true` when ready). Returns `503` with `"ready": false` and `error` on failure, including `error: "tls_key_mismatch"` (with `detail`) if `--sync-key-path` does not match the donor certificate's SPKI or `error: "donor busy"` when the donor cap is saturated.
- `GET /identity` — Returns the donor's live `tls_cert_pem`, `tls_cert_sha256`, `subject_public_key_sha256`, `not_before`, and `not_after`. Returns `503` with `error` if the donor cannot be reached or `--sync-key-path` cannot be read, including `error: "tls_key_mismatch"` if that key does not match the donor certificate's SPKI and `error: "donor busy"` when the donor cap is saturated.
- `POST /sign` — Accepts exactly one of `challenge_b64` or `nonce_b64` (plus optional `expected_tls_cert_sha256`, and `signature_algorithm`/`hash_algorithm` when using `nonce_b64`). With `nonce_b64`, `signature_algorithm` accepts `1` (`RSASSA_PKCS1v15`) or `2` (`RSASSA_PSS`) (default `1`), and `hash_algorithm` accepts `0` (`SHA1`) or `1` (`SHA256`) (default `1`). In `challenge_b64`, `sender_nonce` may be omitted (the response is then not bound to a specific challenge), and omitted algorithm fields default to `1`/`0` per proto2 `cast_channel.proto`, while explicit unknown algorithm values (including `0` for `signature_algorithm`) fail with `400`. `POST /sign` rejects combination `(2, 0)` (`RSASSA_PSS` with `SHA1`) with `400`. Returns `200` with `response_b64` and verification summary, `400` on invalid request payloads or parameters, `409` (`error: "tls_cert_rotated"`) if the caller supplies `expected_tls_cert_sha256` and it differs from the donor's live TLS cert (atomically updating `--sync-cert-path` when configured; if that write fails, the signer logs a warning and still replies `409`; `cert_synced` is `true` only if this request changed the file, so it is also `false` when the file was already current; without `expected_tls_cert_sha256`, `/sign` never reports a rotation), or `503` on donor, `--sync-key-path` read, key-mismatch (`error: "tls_key_mismatch"`), or donor-saturation (`error: "donor busy"`) failure.

## Configuration

Precedence is: `CLI flags > CAST_SIGNER_* env vars > signer.toml > defaults`.

`vibecast-signer` loads `~/.vibecast/signer.toml` automatically when present (override with `--config` or `CAST_SIGNER_CONFIG`). Relative paths in `signer.toml` resolve against the config file's directory:

```toml
donor_host = "10.0.30.40"
donor_port = 8009
timeout = 5.0
listen_host = "127.0.0.1"
listen_port = 8011
sync_cert_path = "donor.cert.pem"
sync_key_path = "device.key.pem"
token_file = "signer.token"
cert_poll_seconds = 300.0
adb_serial = "0123456789ABCDEF"
```

`timeout` bounds each donor operation. `vibecast` and `vibecast-audio-daemon` (`provider = "external"`) give up on a request after a fixed 5 s, so a higher `timeout` does not help them, although `GET /health` may then report ready; set it below 5 s if they should receive the signer's `503` instead of a client timeout. They log only the status; the error text is in the response body, for example from `GET /health`.

If the signer cannot tell whether `~/.vibecast/signer.toml` exists (for example under systemd `ProtectHome=true`), or the path is a directory or a dangling symlink, it logs a warning and continues without those settings; pass `--config` to make this fatal.

Supported environment variables: `CAST_SIGNER_CONFIG`, `CAST_SIGNER_DONOR_HOST`, `CAST_SIGNER_DONOR_PORT`, `CAST_SIGNER_TIMEOUT`, `CAST_SIGNER_LISTEN_HOST`, `CAST_SIGNER_LISTEN_PORT`, `CAST_SIGNER_SYNC_CERT_PATH`, `CAST_SIGNER_SYNC_KEY_PATH`, `CAST_SIGNER_TOKEN_FILE`, `CAST_SIGNER_CERT_POLL_SECONDS`, and `CAST_SIGNER_ADB_SERIAL`. The signer logs a warning for any other `CAST_SIGNER_*` name.

## Pairing with `vibecast-audio-daemon`

Run `vibecast-signer` on the same host (loopback-only), and start it before the daemon. The key and token files have mode `0600`, so run both as the same user, or give the daemon's user read access to both files and search (`x`) access to their directory:

```bash
vibecast-signer --serve \
  --donor-host 10.0.30.40 \
  --donor-port 8009 \
  --listen-host 127.0.0.1 \
  --listen-port 8011 \
  --sync-cert-path /var/lib/cast-bridge/donor.cert.pem \
  --sync-key-path /var/lib/cast-bridge/device.key.pem \
  --token-file /var/lib/cast-bridge/signer.token
```

And configure `vibecast-audio-daemon`:

```toml
[auth]
provider = "external"
url = "http://127.0.0.1:8011"
tls_key = "/var/lib/cast-bridge/device.key.pem"
token_file = "/var/lib/cast-bridge/signer.token"
```

## Example systemd Unit

The unit expects a `vibecast` user and group, and a `/var/lib/cast-bridge` directory that this user owns and that holds `device.key.pem`:

```bash
sudo useradd --system --user-group --no-create-home vibecast
sudo install -d -o vibecast -g vibecast -m 0700 /var/lib/cast-bridge
sudo install -o vibecast -g vibecast -m 0600 device.key.pem /var/lib/cast-bridge/
```

```ini
[Unit]
Description=Cast AuthChallenge signer backed by donor receiver
After=network-online.target
Wants=network-online.target

[Service]
User=vibecast
Group=vibecast
ExecStart=/usr/local/bin/vibecast-signer --serve --donor-host 10.0.30.40 --donor-port 8009 --listen-host 127.0.0.1 --listen-port 8011 --sync-cert-path /var/lib/cast-bridge/donor.cert.pem --sync-key-path /var/lib/cast-bridge/device.key.pem --token-file /var/lib/cast-bridge/signer.token
Restart=always
RestartSec=10
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/cast-bridge
UMask=0077

[Install]
WantedBy=multi-user.target
```
