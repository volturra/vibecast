# Donor Cast Signer (`vibecast-signer`)

`vibecast-signer` is an optional native Rust companion binary that serves the loopback HTTP identity/signing bridge. `vibecast-platform`'s `[auth] provider = "external"` (`ExternalIdentityProvider`) consumes `GET /identity` and `POST /sign`, while operators and monitors consume `GET /health`.

Instead of extracting a donor receiver's Widevine device key into a static `certs.json`, `vibecast-signer` forwards incoming Cast V2 `AuthChallenge` payloads over TLS port `8009` to a real donor Cast receiver you own (for example, an Android TV box on your LAN), verifies the returned nonce binding, RSA signature, and intermediate certificate chain, and hands the `AuthResponse` back to `vibecast` or `vibecast-audio-daemon`.

Only the donor's rotating public TLS certificate syncs over the network; provision its matching local transport key (`Key_B`, `device.key.pem`) once, and `vibecast-signer` checks it against the synced certificate's SPKI SHA-256 on every refresh (when `--sync-key-path` is set).

`aws-lc-rs` enforces digest-length salt (`hLen`, 32 bytes for SHA-256) when verifying `RSASSA_PSS` challenges, and `vibecast-signer` bundles no Google Cast Root CA anchor; pin the donor with `--sync-key-path` (and `expected_tls_cert_sha256` on `POST /sign`).

## Modes

- **`--serve`** (default): Runs the loopback-only HTTP bridge (`127.0.0.1:8011`), optionally syncing `--sync-cert-path` on startup and on a background timer (`--cert-poll-seconds`, default `300` when `--sync-cert-path` is set; `0` disables periodic polling). If fetching the donor's TLS certificate fails at startup (e.g. donor unreachable), the signer still starts, logs a warning, and retries every 10 s (or every `--cert-poll-seconds`, if shorter) until a sync succeeds, even when `--cert-poll-seconds` is `0`. With `--sync-cert-path` set, a missing or unreadable `--sync-key-path` always exits at startup. A key mismatch or unwritable `--sync-cert-path` exits at startup when the donor is reachable then; when it is found later by the retry, it is logged on every retry instead. It also optionally enforces `Authorization: Bearer` via `--token-file` (auto-created with mode `0600` if absent; logs a warning and serves unauthenticated on loopback when omitted).
- **`--self-test`**: Runs sequential and concurrent signing checks, CRL rewrite/strip checks, rotation detection (`409`), and an ephemeral loopback HTTP API check against `--donor-host`.
- **`--sync-tls`**: Fetches the donor's active TLS peer certificate and atomically writes it to `--cert-out` (validating SPKI against `--key-path` if given).
- **`--bootstrap-adb-key`**: One-time helper that reads `cast_shell.conf.large` via `adb shell su -c` (requiring an `su` binary on the donor device) and writes `pkcs8-rsa-private-key` as a `0600` PKCS#8 PEM to `--key-out` (pass `--cert-out` to also sync the donor TLS certificate; `--cert-out` requires `--donor-host`).

## HTTP API

All routes require exactly one loopback `Host` header (port `1..=65535`, no leading zeros), reject requests carrying an `Origin` header (`403`) or a missing, duplicate, or non-loopback `Host` header (`403`), enforce a 64 KiB body limit, and require `Authorization: Bearer <token>` (`401`) when `--token-file` is configured. They also share an 8-concurrent-operation donor cap (`DEFAULT_MAX_CONCURRENT_DONOR_OPS = 8`), returning fail-fast `503` with `{"error": "donor busy"}` (and `"ready": false` on `/health`) when saturated.

- `GET /health` — Performs a live random-nonce sign against the donor (`200` with `"ready": true` when ready). Returns `503` with `"ready": false` and `error` on failure, including `error: "tls_key_mismatch"` (with `detail`) if `--sync-key-path` does not match the donor certificate's SPKI or `error: "donor busy"` when the donor cap is saturated.
- `GET /identity` — Returns the donor's live `tls_cert_pem`, `tls_cert_sha256`, `subject_public_key_sha256`, `not_before`, and `not_after`. Returns `503` with `error: "tls_key_mismatch"` if `--sync-key-path` does not match the donor certificate's SPKI, or `error: "donor busy"` when the donor cap is saturated.
- `POST /sign` — Accepts exactly one of `challenge_b64` or `nonce_b64` (plus optional `expected_tls_cert_sha256`, and `signature_algorithm`/`hash_algorithm` when using `nonce_b64`). With `nonce_b64`, `signature_algorithm` accepts `1` (`RSASSA_PKCS1v15`) or `2` (`RSASSA_PSS`) (default `1`), and `hash_algorithm` accepts `0` (`SHA1`) or `1` (`SHA256`) (default `1`). In `challenge_b64`, omitted protobuf fields default to `1`/`0` per proto2 `cast_channel.proto`, while explicit unknown algorithm values (including `0` for `signature_algorithm`) fail with `400`. `POST /sign` rejects combination `(2, 0)` (`RSASSA_PSS` with `SHA1`) with `400`. Returns `200` with `response_b64` and verification summary, `400` on invalid request payloads or parameters, `409` (`error: "tls_cert_rotated"`) if the donor rotated its TLS cert (atomically updating `--sync-cert-path` when configured), or `503` on donor, `sync_cert_path` write, key-mismatch (`error: "tls_key_mismatch"`), or donor-saturation (`error: "donor busy"`) failure.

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

Supported environment variables: `CAST_SIGNER_CONFIG`, `CAST_SIGNER_DONOR_HOST`, `CAST_SIGNER_DONOR_PORT`, `CAST_SIGNER_TIMEOUT`, `CAST_SIGNER_LISTEN_HOST`, `CAST_SIGNER_LISTEN_PORT`, `CAST_SIGNER_SYNC_CERT_PATH`, `CAST_SIGNER_SYNC_KEY_PATH`, `CAST_SIGNER_TOKEN_FILE`, `CAST_SIGNER_CERT_POLL_SECONDS`, and `CAST_SIGNER_ADB_SERIAL`.

## Pairing with `vibecast-audio-daemon`

Run `vibecast-signer` on the same host (loopback-only):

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
