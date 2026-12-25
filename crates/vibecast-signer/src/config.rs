//! CLI, environment variable, and `signer.toml` configuration resolution.
//!
//! Precedence: `CLI > CAST_SIGNER_* env > signer.toml > defaults`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use clap::{ArgAction, Parser};
use serde::Deserialize;
use vibecast_net::is_loopback_host_str;

use crate::donor::parse_donor_endpoint;
use crate::error::SignerError;

/// Execution mode for `vibecast-signer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Serve,
    SelfTest,
    SyncTls,
    BootstrapAdbKey,
}

/// Command-line flags.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "vibecast-signer",
    about = "Loopback HTTP Cast V2 AuthChallenge signing bridge backed by a donor receiver"
)]
pub struct CliArgs {
    /// TOML config file (default if present: `$HOME/.vibecast/signer.toml`).
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Donor Cast receiver IP/hostname, without a port.
    #[arg(long)]
    pub donor_host: Option<String>,

    /// Donor Cast receiver port (default: 8009).
    #[arg(long)]
    pub donor_port: Option<u16>,

    /// Donor connect/exchange timeout in seconds (`0.001..=3600`; default: 5.0). `provider = "external"` clients give up after a fixed 5 s, so a higher value does not help them.
    #[arg(long)]
    pub timeout: Option<f64>,

    /// Run live end-to-end tests against donor.
    #[arg(long, action = ArgAction::SetTrue, conflicts_with_all = ["serve", "sync_tls", "bootstrap_adb_key"])]
    pub self_test: bool,

    /// Run loopback HTTP signing service (default).
    #[arg(long, action = ArgAction::SetTrue, conflicts_with_all = ["self_test", "sync_tls", "bootstrap_adb_key"])]
    pub serve: bool,

    /// Fetch donor TLS cert over TCP/TLS and write PEM.
    #[arg(long, action = ArgAction::SetTrue, conflicts_with_all = ["self_test", "serve", "bootstrap_adb_key"])]
    pub sync_tls: bool,

    /// Extract persistent Key_B via `adb shell su -c` (requires an `su` binary on the donor device) to 0600 PEM.
    #[arg(long, action = ArgAction::SetTrue, conflicts_with_all = ["self_test", "serve", "sync_tls"])]
    pub bootstrap_adb_key: bool,

    /// Loopback bind address for `--serve` (default: `127.0.0.1`). A name such as `localhost` binds only the first of its addresses that works.
    #[arg(long)]
    pub listen_host: Option<String>,

    /// Listen port for `--serve` (default: 8011).
    #[arg(long)]
    pub listen_port: Option<u16>,

    /// Auto-sync donor TLS cert to this PEM path in `--serve` mode.
    #[arg(long)]
    pub sync_cert_path: Option<PathBuf>,

    /// Private key PEM that the donor certificate must match (SPKI). Checked on every cert sync, `/health`, `/identity` and `/sign`, and by `--self-test` and `--sync-tls`.
    #[arg(long)]
    pub sync_key_path: Option<PathBuf>,

    /// Bearer token file (0600, auto-created if missing), read once at startup; optional — when omitted, `--serve` runs without bearer auth.
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Background cert poll interval in seconds (`0` or `0.001..=86400`; `0` disables periodic polling; default: 300 if `--sync-cert-path`, else 0). A startup sync whose donor fetch fails is retried every 10 s, or every interval if shorter, until it succeeds, even at `0`.
    #[arg(long)]
    pub cert_poll_seconds: Option<f64>,

    /// ADB device serial for `--bootstrap-adb-key`.
    #[arg(long)]
    pub adb_serial: Option<String>,

    /// Output PKCS#8 PEM path for `--bootstrap-adb-key` (an error in other modes).
    #[arg(long)]
    pub key_out: Option<PathBuf>,

    /// Output X.509 PEM path for `--sync-tls` or paired `--bootstrap-adb-key` (an error in other modes).
    #[arg(long)]
    pub cert_out: Option<PathBuf>,

    /// Existing private key PEM to validate against in `--sync-tls` mode (default: the configured `--sync-key-path`).
    #[arg(long)]
    pub key_path: Option<PathBuf>,

    /// Log level (`trace|debug|info|warn|error|off`) or comma-separated `tracing` filter directives such as `vibecast_signer=debug,warn`; overrides `RUST_LOG`.
    #[arg(long)]
    pub log_level: Option<String>,
}

/// Optional TOML configuration file structure (`signer.toml`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerTomlConfig {
    pub donor_host: Option<String>,
    pub donor_port: Option<u16>,
    pub timeout: Option<f64>,
    pub listen_host: Option<String>,
    pub listen_port: Option<u16>,
    pub sync_cert_path: Option<String>,
    pub sync_key_path: Option<String>,
    pub token_file: Option<String>,
    pub cert_poll_seconds: Option<f64>,
    pub adb_serial: Option<String>,
}

/// Resolved runtime settings. The listen and poll settings are validated only for
/// [`RunMode::Serve`].
#[derive(Debug, Clone)]
pub struct SignerSettings {
    pub mode: RunMode,
    pub donor_host: Option<String>,
    pub donor_port: u16,
    pub timeout: f64,
    pub listen_host: String,
    pub listen_port: u16,
    pub sync_cert_path: Option<PathBuf>,
    pub sync_key_path: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
    pub cert_poll_seconds: f64,
    pub adb_serial: Option<String>,
    pub key_out: Option<PathBuf>,
    pub cert_out: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
}

fn default_config_path_from_home(home: Option<&OsStr>) -> Option<PathBuf> {
    home.filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".vibecast").join("signer.toml"))
}

/// Default config path (`$HOME/.vibecast/signer.toml`), or `None` when `HOME` is unset or empty.
#[must_use]
pub fn default_config_path() -> Option<PathBuf> {
    default_config_path_from_home(std::env::var_os("HOME").as_deref())
}

/// Expand a leading `~` or `~/` using `HOME`.
#[must_use]
pub fn expand_tilde(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw == "~" {
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home).join(rest.trim_start_matches('/'));
        }
    }
    path.to_path_buf()
}

fn validate_non_empty_str(raw: &str, label: &str) -> Result<String, SignerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SignerError::BadRequest(format!(
            "{label} must not be empty or whitespace"
        )));
    }
    Ok(trimmed.to_string())
}

fn normalize_cli_path(path: &Path, flag: &str) -> Result<PathBuf, SignerError> {
    if let Some(raw) = path.to_str() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SignerError::BadRequest(format!(
                "{flag} must be a non-empty path"
            )));
        }
        return Ok(expand_tilde(Path::new(trimmed)));
    }
    if path.as_os_str().is_empty() {
        return Err(SignerError::BadRequest(format!(
            "{flag} must be a non-empty path"
        )));
    }
    // Preserve non-UTF-8 bytes verbatim instead of passing through lossy tilde expansion.
    Ok(path.to_path_buf())
}

fn resolve_config_path(raw: &str, base_dir: &Path) -> Result<PathBuf, SignerError> {
    let trimmed = validate_non_empty_str(raw, "config path")?;
    let expanded = expand_tilde(Path::new(&trimmed));
    if expanded.is_absolute() {
        Ok(expanded)
    } else {
        Ok(base_dir.join(expanded))
    }
}

fn load_toml_config(path: &Path) -> Result<SignerTomlConfig, SignerError> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        SignerError::BadRequest(format!(
            "failed to read signer config {}: {e}",
            path.display()
        ))
    })?;
    toml::from_str(&text).map_err(|e| {
        // The error's `Display` quotes the offending source line, and some messages quote
        // the value; either may hold a misplaced secret.
        let start = e.span().map_or(0, |span| span.start);
        let line = text.bytes().take(start).filter(|&b| b == b'\n').count() + 1;
        SignerError::BadRequest(format!(
            "invalid TOML in {} at line {line}: {}",
            path.display(),
            without_quoted_value(e.message())
        ))
    })
}

/// Drop quoted values and backticked key/table names from serde/TOML error messages.
fn without_quoted_value(message: &str) -> String {
    if message.starts_with("invalid type: ") || message.starts_with("invalid value: ") {
        return match message.rsplit_once(", expected ") {
            Some((_, expected)) => format!("wrong type or value, expected {expected}"),
            None => "wrong type or value".to_owned(),
        };
    }
    if message.starts_with("duplicate key ") || message.starts_with("duplicate key:") {
        return "duplicate key `<redacted>`".to_owned();
    }
    for (prefix, sep) in [
        ("unknown field ", ", expected "),
        ("unknown variant ", ", expected "),
        ("dotted key ", " attempted to extend "),
    ] {
        if let Some(rest) = message.strip_prefix(prefix) {
            return match rest.rsplit_once(sep) {
                Some((_, tail)) => format!("{prefix}`<redacted>`{sep}{tail}"),
                None => format!("{prefix}`<redacted>`"),
            };
        }
    }
    message.to_owned()
}

fn load_toml_with_base_dir(path: &Path) -> Result<(SignerTomlConfig, PathBuf), SignerError> {
    let parsed = load_toml_config(path)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((parsed, parent))
}

/// Why the config at `path` cannot be used, or `None` if it is a file or does not
/// exist. Opening the file may still fail.
fn unreachable_config_error(path: &Path) -> Option<std::io::Error> {
    match std::fs::metadata(path) {
        Ok(meta) if !meta.is_file() => Some(std::io::Error::other("not a regular file")),
        Err(err) if err.kind() != std::io::ErrorKind::NotFound || path.is_symlink() => Some(err),
        _ => None,
    }
}

fn load_effective_toml_config(
    explicit_config: Option<PathBuf>,
    fallback_config_path: Option<&Path>,
) -> Result<(SignerTomlConfig, PathBuf), SignerError> {
    if let Some(cfg_path) = explicit_config {
        return load_toml_with_base_dir(&cfg_path);
    }

    let fallback = fallback_config_path
        .map(Path::to_path_buf)
        .or_else(default_config_path);
    if let Some(path) = fallback {
        if path.is_file() {
            return load_toml_with_base_dir(&path);
        }
        // Not fatal: the home directory of a sandboxed service (systemd
        // `ProtectHome=true`) is unreadable whether or not it holds a config.
        if let Some(err) = unreachable_config_error(&path) {
            tracing::warn!(
                path = %path.display(),
                %err,
                "cannot read the default signer config; continuing without its settings"
            );
        }
    }
    Ok((SignerTomlConfig::default(), PathBuf::from(".")))
}

/// Validate that a bind host designates loopback only (`localhost`, `*.localhost`,
/// or a loopback IP).
pub fn validate_loopback_bind_host(raw: &str) -> Result<String, SignerError> {
    let trimmed = raw.trim();
    if !is_loopback_host_str(trimmed) {
        return Err(SignerError::BadRequest(
            "--listen-host must be a loopback address".into(),
        ));
    }
    let normalized = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| trimmed.strip_suffix('.').unwrap_or(trimmed));
    Ok(normalized.to_string())
}

fn env_value_opt(env: &BTreeMap<String, String>, key: &str) -> Result<Option<String>, SignerError> {
    debug_assert!(
        KNOWN_SIGNER_ENV_VARS.contains(&key),
        "{key} is missing from KNOWN_SIGNER_ENV_VARS"
    );
    let Some(raw) = env.get(key) else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SignerError::BadRequest(format!(
            "{key} must not be empty or whitespace"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_env_u16(env: &BTreeMap<String, String>, key: &str) -> Result<Option<u16>, SignerError> {
    match env_value_opt(env, key)? {
        Some(v) => v.parse::<u16>().map(Some).map_err(|_| {
            SignerError::BadRequest(format!("{key} must be an integer from 0 to 65535"))
        }),
        None => Ok(None),
    }
}

fn parse_env_f64(env: &BTreeMap<String, String>, key: &str) -> Result<Option<f64>, SignerError> {
    match env_value_opt(env, key)? {
        Some(v) => v
            .parse::<f64>()
            .map(Some)
            .map_err(|_| SignerError::BadRequest(format!("{key} must be a number"))),
        None => Ok(None),
    }
}

fn resolve_string_option(
    cli: Option<&str>,
    cli_label: &str,
    env: &BTreeMap<String, String>,
    env_key: &str,
    toml: Option<&str>,
    toml_label: &str,
) -> Result<Option<String>, SignerError> {
    if let Some(raw) = cli {
        return validate_non_empty_str(raw, cli_label).map(Some);
    }
    if let Some(val) = env_value_opt(env, env_key)? {
        return Ok(Some(val));
    }
    match toml {
        Some(raw) => validate_non_empty_str(raw, toml_label).map(Some),
        None => Ok(None),
    }
}

fn resolve_path_option(
    cli: Option<&Path>,
    cli_flag: &str,
    env: &BTreeMap<String, String>,
    env_key: &str,
    toml: Option<&str>,
    base_dir: &Path,
) -> Result<Option<PathBuf>, SignerError> {
    if let Some(p) = cli {
        return normalize_cli_path(p, cli_flag).map(Some);
    }
    if let Some(e) = env_value_opt(env, env_key)? {
        return Ok(Some(expand_tilde(Path::new(&e))));
    }
    match toml {
        Some(t) => resolve_config_path(t, base_dir).map(Some),
        None => Ok(None),
    }
}

/// Resolve settings from CLI flags, environment map, and optional TOML file.
pub fn resolve_settings(
    args: &CliArgs,
    env: &BTreeMap<String, String>,
    fallback_config_path: Option<&Path>,
) -> Result<SignerSettings, SignerError> {
    let mode = if args.bootstrap_adb_key {
        RunMode::BootstrapAdbKey
    } else if args.sync_tls {
        RunMode::SyncTls
    } else if args.self_test {
        RunMode::SelfTest
    } else {
        RunMode::Serve
    };

    let explicit_config = resolve_path_option(
        args.config.as_deref(),
        "--config",
        env,
        "CAST_SIGNER_CONFIG",
        None,
        Path::new("."),
    )?;

    let (toml_cfg, base_dir) = load_effective_toml_config(explicit_config, fallback_config_path)?;

    let donor_host = resolve_string_option(
        args.donor_host.as_deref(),
        "--donor-host",
        env,
        "CAST_SIGNER_DONOR_HOST",
        toml_cfg.donor_host.as_deref(),
        "donor_host",
    )?;
    if let Some(host) = donor_host.as_deref() {
        parse_donor_endpoint(host)?;
    }

    let donor_port = match args.donor_port {
        Some(v) => v,
        None => parse_env_u16(env, "CAST_SIGNER_DONOR_PORT")?
            .or(toml_cfg.donor_port)
            .unwrap_or(8009),
    };
    if donor_port == 0 {
        return Err(SignerError::BadRequest(
            "--donor-port must be between 1 and 65535".into(),
        ));
    }

    let timeout = match args.timeout {
        Some(v) => v,
        None => parse_env_f64(env, "CAST_SIGNER_TIMEOUT")?
            .or(toml_cfg.timeout)
            .unwrap_or(5.0),
    };
    if !timeout.is_finite() || !(0.001..=3600.0).contains(&timeout) {
        return Err(SignerError::BadRequest(
            "--timeout must be between 0.001 and 3600 seconds".into(),
        ));
    }

    let listen_host = resolve_string_option(
        args.listen_host.as_deref(),
        "--listen-host",
        env,
        "CAST_SIGNER_LISTEN_HOST",
        toml_cfg.listen_host.as_deref(),
        "listen_host",
    )?
    .unwrap_or_else(|| "127.0.0.1".into());

    let listen_port = match args.listen_port {
        Some(v) => v,
        None => parse_env_u16(env, "CAST_SIGNER_LISTEN_PORT")?
            .or(toml_cfg.listen_port)
            .unwrap_or(8011),
    };
    if mode == RunMode::Serve && listen_port == 0 {
        return Err(SignerError::BadRequest(
            "--listen-port must be between 1 and 65535".into(),
        ));
    }

    let sync_cert_path = resolve_path_option(
        args.sync_cert_path.as_deref(),
        "--sync-cert-path",
        env,
        "CAST_SIGNER_SYNC_CERT_PATH",
        toml_cfg.sync_cert_path.as_deref(),
        &base_dir,
    )?;

    let sync_key_path = resolve_path_option(
        args.sync_key_path.as_deref(),
        "--sync-key-path",
        env,
        "CAST_SIGNER_SYNC_KEY_PATH",
        toml_cfg.sync_key_path.as_deref(),
        &base_dir,
    )?;

    let token_file = resolve_path_option(
        args.token_file.as_deref(),
        "--token-file",
        env,
        "CAST_SIGNER_TOKEN_FILE",
        toml_cfg.token_file.as_deref(),
        &base_dir,
    )?;

    let default_poll = if sync_cert_path.is_some() { 300.0 } else { 0.0 };
    let cert_poll_seconds = match args.cert_poll_seconds {
        Some(v) => v,
        None => parse_env_f64(env, "CAST_SIGNER_CERT_POLL_SECONDS")?
            .or(toml_cfg.cert_poll_seconds)
            .unwrap_or(default_poll),
    };
    if mode == RunMode::Serve
        && (!cert_poll_seconds.is_finite()
            || (cert_poll_seconds != 0.0 && !(0.001..=86_400.0).contains(&cert_poll_seconds)))
    {
        return Err(SignerError::BadRequest(
            "--cert-poll-seconds must be 0 or between 0.001 and 86400 seconds".into(),
        ));
    }

    let adb_serial = resolve_string_option(
        args.adb_serial.as_deref(),
        "--adb-serial",
        env,
        "CAST_SIGNER_ADB_SERIAL",
        toml_cfg.adb_serial.as_deref(),
        "adb_serial",
    )?;

    // Validate loopback strictly in serve mode.
    let listen_host = if mode == RunMode::Serve {
        validate_loopback_bind_host(&listen_host)?
    } else {
        listen_host
    };

    let key_out = args
        .key_out
        .as_deref()
        .map(|p| normalize_cli_path(p, "--key-out"))
        .transpose()?;
    let cert_out = args
        .cert_out
        .as_deref()
        .map(|p| normalize_cli_path(p, "--cert-out"))
        .transpose()?;
    let key_path = args
        .key_path
        .as_deref()
        .map(|p| normalize_cli_path(p, "--key-path"))
        .transpose()?;
    if key_path.is_some() && mode != RunMode::SyncTls {
        return Err(SignerError::BadRequest(
            "--key-path applies only to --sync-tls; pin --serve with --sync-key-path".into(),
        ));
    }

    if key_out.is_some() && mode != RunMode::BootstrapAdbKey {
        return Err(SignerError::BadRequest(
            "--key-out applies only to --bootstrap-adb-key".into(),
        ));
    }
    if cert_out.is_some() && !matches!(mode, RunMode::BootstrapAdbKey | RunMode::SyncTls) {
        return Err(SignerError::BadRequest(
            "--cert-out applies only to --sync-tls and --bootstrap-adb-key; use --sync-cert-path with --serve"
                .into(),
        ));
    }

    Ok(SignerSettings {
        mode,
        donor_host,
        donor_port,
        timeout,
        listen_host,
        listen_port,
        sync_cert_path,
        sync_key_path,
        token_file,
        cert_poll_seconds,
        adb_serial,
        key_out,
        cert_out,
        key_path,
    })
}

const KNOWN_SIGNER_ENV_VARS: &[&str] = &[
    "CAST_SIGNER_CONFIG",
    "CAST_SIGNER_DONOR_HOST",
    "CAST_SIGNER_DONOR_PORT",
    "CAST_SIGNER_TIMEOUT",
    "CAST_SIGNER_LISTEN_HOST",
    "CAST_SIGNER_LISTEN_PORT",
    "CAST_SIGNER_SYNC_CERT_PATH",
    "CAST_SIGNER_SYNC_KEY_PATH",
    "CAST_SIGNER_TOKEN_FILE",
    "CAST_SIGNER_CERT_POLL_SECONDS",
    "CAST_SIGNER_ADB_SERIAL",
];

fn collect_signer_env<I>(vars: I) -> Result<BTreeMap<String, String>, SignerError>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut env = BTreeMap::new();
    for (raw_key, raw_val) in vars {
        let Ok(key) = raw_key.into_string() else {
            continue;
        };
        if !KNOWN_SIGNER_ENV_VARS.contains(&key.as_str()) {
            if key.starts_with("CAST_SIGNER_") {
                tracing::warn!(%key, "ignoring unknown environment variable; is it misspelled?");
            }
            continue;
        }
        let val = raw_val
            .into_string()
            .map_err(|_| SignerError::BadRequest(format!("{key} must be valid UTF-8")))?;
        env.insert(key, val);
    }
    Ok(env)
}

/// Snapshot known `CAST_SIGNER_*` environment variables.
///
/// Ignores every other variable, with a warning for an unknown `CAST_SIGNER_*` name. Returns
/// `Err(SignerError::BadRequest)` if a known `CAST_SIGNER_*` variable contains
/// non-UTF-8 bytes.
pub fn current_signer_env() -> Result<BTreeMap<String, String>, SignerError> {
    collect_signer_env(std::env::vars_os())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_cli_over_env_over_toml_over_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("signer.toml");
        std::fs::write(
            &cfg_path,
            r#"
donor_host = "10.0.0.10"
donor_port = 8100
listen_port = 9001
sync_cert_path = "donor.cert.pem"
sync_key_path = "device.key.pem"
token_file = "signer.token"
"#,
        )
        .unwrap();

        let mut env = BTreeMap::new();
        env.insert("CAST_SIGNER_DONOR_HOST".into(), "10.0.0.20".into());
        env.insert("CAST_SIGNER_LISTEN_PORT".into(), "9002".into());

        let args = CliArgs::parse_from([
            "vibecast-signer",
            "--config",
            cfg_path.to_str().unwrap(),
            "--donor-host",
            "10.0.0.30",
        ]);
        let resolved = resolve_settings(&args, &env, None).unwrap();
        assert_eq!(resolved.donor_host.as_deref(), Some("10.0.0.30")); // CLI
        assert_eq!(resolved.listen_port, 9002); // env
        assert_eq!(resolved.donor_port, 8100); // TOML
        assert_eq!(
            resolved.sync_cert_path.as_deref(),
            Some(dir.path().join("donor.cert.pem").as_path())
        );
        assert_eq!(
            resolved.sync_key_path.as_deref(),
            Some(dir.path().join("device.key.pem").as_path())
        );
        assert_eq!(
            resolved.token_file.as_deref(),
            Some(dir.path().join("signer.token").as_path())
        );
        assert_eq!(resolved.cert_poll_seconds, 300.0);
        assert_eq!(resolved.mode, RunMode::Serve);
    }

    #[test]
    fn rejects_non_loopback_listen_host_in_serve_mode() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.toml");
        let args = CliArgs::parse_from([
            "vibecast-signer",
            "--donor-host",
            "10.0.0.10",
            "--listen-host",
            "0.0.0.0",
        ]);
        let err = resolve_settings(&args, &BTreeMap::new(), Some(&missing)).unwrap_err();
        assert!(err.to_string().contains("loopback"));
    }

    #[test]
    fn rejects_unknown_toml_keys() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("bad.toml");
        std::fs::write(&cfg_path, "donor_host = \"10.0.0.10\"\nextra = true\n").unwrap();
        let args = CliArgs::parse_from(["vibecast-signer", "--config", cfg_path.to_str().unwrap()]);
        let err = resolve_settings(&args, &BTreeMap::new(), None).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn toml_parse_error_names_the_line_without_quoting_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("signer.toml");
        for (text, expected_line) in [
            (
                "donor_host = \"10.0.0.1\"\nbearer_token = \"hunter2-secret\"\n",
                "line 2",
            ),
            ("donor_host = \"10.0.0.1\"\nhunter2-secret\n", "line 2"),
            (
                "donor_host = \"10.0.0.1\"\ndonor_port = \"hunter2, expected secret\"\n",
                "line 2",
            ),
            (
                "donor_host = \"10.0.0.1\"\nhunter2-secret = \"x\"\n",
                "line 2",
            ),
            ("\"hunter2-secret\" = 1\n\"hunter2-secret\" = 2\n", "line 2"),
            (
                "\"hunter2-secret\" = 1\n\"hunter2-secret\".sub = 2\n",
                "line 2",
            ),
            (
                "donor_host = \"10.0.0.1\"\n\"`hunter2-secret`\" = true\n",
                "line 2",
            ),
            ("[hunter2-secret]\na = 1\na = 2\n", "line 3"),
            (
                "donor_host = \"10.0.0.1\"\n\"x, expected hunter2\" = 1\n",
                "line 2",
            ),
            (
                "\"x attempted to extend hunter2\" = 1\n\"x attempted to extend hunter2\".sub = 2\n",
                "line 2",
            ),
        ] {
            std::fs::write(&path, text).unwrap();
            let msg = load_toml_config(&path).unwrap_err().to_string();
            assert!(!msg.contains("hunter2"), "{msg}");
            assert!(msg.contains(expected_line), "{msg}");
        }
    }

    #[test]
    fn rejects_overflow_and_submillisecond_durations() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.toml");
        for bad_timeout in ["1e20", "1e-6", "0", "-1", "NaN"] {
            let flag = format!("--timeout={bad_timeout}");
            let args = CliArgs::parse_from(["vibecast-signer", "--donor-host", "10.0.0.10", &flag]);
            assert!(
                resolve_settings(&args, &BTreeMap::new(), Some(&missing)).is_err(),
                "expected reject timeout={bad_timeout}"
            );
        }
        for bad_poll in ["1e20", "1e-12", "-1", "inf"] {
            let flag = format!("--cert-poll-seconds={bad_poll}");
            let args = CliArgs::parse_from(["vibecast-signer", "--donor-host", "10.0.0.10", &flag]);
            assert!(
                resolve_settings(&args, &BTreeMap::new(), Some(&missing)).is_err(),
                "expected reject cert_poll_seconds={bad_poll}"
            );
        }
    }

    #[test]
    fn cli_overrides_malformed_numeric_env_vars() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.toml");
        let mut env = BTreeMap::new();
        env.insert("CAST_SIGNER_DONOR_PORT".into(), "not-a-port".into());
        env.insert("CAST_SIGNER_TIMEOUT".into(), "not-a-float".into());
        env.insert("CAST_SIGNER_LISTEN_PORT".into(), "abc".into());
        env.insert("CAST_SIGNER_CERT_POLL_SECONDS".into(), "xyz".into());

        let args = CliArgs::parse_from([
            "vibecast-signer",
            "--donor-host",
            "10.0.0.10",
            "--donor-port",
            "8009",
            "--timeout",
            "3.5",
            "--listen-port",
            "8012",
            "--cert-poll-seconds",
            "0",
        ]);
        let resolved = resolve_settings(&args, &env, Some(&missing)).unwrap();
        assert_eq!(resolved.donor_port, 8009);
        assert_eq!(resolved.timeout, 3.5);
        assert_eq!(resolved.listen_port, 8012);
        assert_eq!(resolved.cert_poll_seconds, 0.0);
    }

    #[test]
    fn validate_loopback_bind_host_supports_fqdn_and_subdomains() {
        assert_eq!(
            validate_loopback_bind_host("localhost").unwrap(),
            "localhost"
        );
        assert_eq!(
            validate_loopback_bind_host("localhost.").unwrap(),
            "localhost"
        );
        assert_eq!(
            validate_loopback_bind_host("sub.localhost").unwrap(),
            "sub.localhost"
        );
        assert_eq!(
            validate_loopback_bind_host("sub.localhost.").unwrap(),
            "sub.localhost"
        );
        assert_eq!(
            validate_loopback_bind_host("127.0.0.5").unwrap(),
            "127.0.0.5"
        );
        assert_eq!(validate_loopback_bind_host("::1").unwrap(), "::1");
        assert_eq!(validate_loopback_bind_host("[::1]").unwrap(), "::1");
        assert_eq!(
            validate_loopback_bind_host("::ffff:127.0.0.1").unwrap(),
            "::ffff:127.0.0.1"
        );
        assert_eq!(
            validate_loopback_bind_host("[::ffff:127.0.0.1]").unwrap(),
            "::ffff:127.0.0.1"
        );

        for bad in [
            "",
            "   ",
            "0.0.0.0",
            "192.168.1.10",
            "[::1",
            "::1]",
            "[[::1]]",
            "[::1].",
            "[localhost]",
            "[127.0.0.1]",
            "127.0.0.1.",
            "localhost..",
            ".localhost",
            "foo..localhost",
            "foo\n.localhost",
        ] {
            assert!(
                validate_loopback_bind_host(bad).is_err(),
                "expected reject listen_host={bad:?}"
            );
        }
    }

    #[test]
    fn rejects_empty_or_whitespace_strings_in_cli_and_toml() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.toml");
        let mut env = BTreeMap::new();
        env.insert("CAST_SIGNER_DONOR_HOST".into(), "10.0.0.20".into());
        env.insert("CAST_SIGNER_LISTEN_HOST".into(), "127.0.0.2".into());
        env.insert("CAST_SIGNER_ADB_SERIAL".into(), "ABC123".into());

        // CLI empty/whitespace must reject instead of falling through to env.
        for (flag, val) in [
            ("--donor-host", ""),
            ("--donor-host", "   "),
            ("--listen-host", ""),
            ("--listen-host", "   "),
            ("--adb-serial", ""),
            ("--adb-serial", "   "),
        ] {
            let args = CliArgs::parse_from(["vibecast-signer", flag, val]);
            let err = resolve_settings(&args, &env, Some(&missing)).unwrap_err();
            assert!(
                err.to_string().contains("empty"),
                "unexpected error for {flag}={val:?}: {err}"
            );
        }

        // TOML empty/whitespace must reject instead of being ignored.
        for (toml_key, val) in [
            ("donor_host", ""),
            ("donor_host", "   "),
            ("listen_host", ""),
            ("listen_host", "   "),
            ("adb_serial", ""),
            ("adb_serial", "   "),
        ] {
            let cfg_path = dir.path().join(format!("{toml_key}_{}.toml", val.len()));
            std::fs::write(&cfg_path, format!("{toml_key} = {val:?}\n")).unwrap();
            let args =
                CliArgs::parse_from(["vibecast-signer", "--config", cfg_path.to_str().unwrap()]);
            let err = resolve_settings(&args, &BTreeMap::new(), None).unwrap_err();
            assert!(
                err.to_string().contains("empty"),
                "unexpected error for TOML {toml_key}={val:?}: {err}"
            );
        }
    }

    #[test]
    fn trims_and_rejects_empty_cli_paths() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("signer.toml");
        std::fs::write(
            &cfg_path,
            r#"
sync_cert_path = "from-toml.cert.pem"
sync_key_path = "from-toml.key.pem"
token_file = "from-toml.token"
"#,
        )
        .unwrap();
        let mut env = BTreeMap::new();
        env.insert("CAST_SIGNER_CONFIG".into(), cfg_path.display().to_string());
        env.insert("CAST_SIGNER_SYNC_CERT_PATH".into(), "/env/cert.pem".into());
        env.insert("CAST_SIGNER_SYNC_KEY_PATH".into(), "/env/key.pem".into());
        env.insert("CAST_SIGNER_TOKEN_FILE".into(), "/env/token".into());

        for flag in [
            "--config",
            "--sync-cert-path",
            "--sync-key-path",
            "--token-file",
            "--key-out",
            "--cert-out",
            "--key-path",
        ] {
            for bad in ["", "   "] {
                let err_msg = match CliArgs::try_parse_from(["vibecast-signer", flag, bad]) {
                    Err(e) => e.to_string(),
                    Ok(args) => resolve_settings(&args, &env, Some(&cfg_path))
                        .unwrap_err()
                        .to_string(),
                };
                assert!(
                    err_msg.contains(flag),
                    "expected error for {flag}={bad:?} to name flag, got: {err_msg}"
                );
            }
        }

        let valid_cfg = dir.path().join("valid.toml");
        std::fs::write(&valid_cfg, "donor_host = \"10.0.0.10\"\n").unwrap();
        let cfg_arg = format!("  {}  ", valid_cfg.display());
        let args = CliArgs::parse_from([
            "vibecast-signer",
            "--sync-tls",
            "--config",
            &cfg_arg,
            "--sync-cert-path",
            "  /tmp/donor.cert.pem  ",
            "--sync-key-path",
            "  /tmp/device.key.pem  ",
            "--token-file",
            "  /tmp/signer.token  ",
            "--cert-out",
            "  /tmp/out.cert.pem  ",
            "--key-path",
            "  /tmp/check.key.pem  ",
        ]);
        let resolved = resolve_settings(&args, &BTreeMap::new(), None).unwrap();
        assert_eq!(resolved.donor_host.as_deref(), Some("10.0.0.10"));
        assert_eq!(
            resolved.sync_cert_path.as_deref(),
            Some(Path::new("/tmp/donor.cert.pem"))
        );
        assert_eq!(
            resolved.sync_key_path.as_deref(),
            Some(Path::new("/tmp/device.key.pem"))
        );
        assert_eq!(
            resolved.token_file.as_deref(),
            Some(Path::new("/tmp/signer.token"))
        );
        assert_eq!(
            resolved.cert_out.as_deref(),
            Some(Path::new("/tmp/out.cert.pem"))
        );
        assert_eq!(
            resolved.key_path.as_deref(),
            Some(Path::new("/tmp/check.key.pem"))
        );
    }

    #[test]
    fn rejects_whitespace_only_env_vars_while_empty_falls_through() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("signer.toml");
        std::fs::write(
            &cfg_path,
            r#"
donor_host = "10.0.0.10"
sync_cert_path = "from-toml.cert.pem"
donor_port = 8123
"#,
        )
        .unwrap();

        let mut empty_env = BTreeMap::new();
        empty_env.insert("CAST_SIGNER_DONOR_HOST".into(), "".into());
        empty_env.insert("CAST_SIGNER_SYNC_CERT_PATH".into(), "".into());
        empty_env.insert("CAST_SIGNER_DONOR_PORT".into(), "".into());
        let args = CliArgs::parse_from(["vibecast-signer"]);
        let resolved = resolve_settings(&args, &empty_env, Some(&cfg_path)).unwrap();
        assert_eq!(resolved.donor_host.as_deref(), Some("10.0.0.10"));
        assert_eq!(resolved.donor_port, 8123);
        assert_eq!(
            resolved.sync_cert_path.as_deref(),
            Some(dir.path().join("from-toml.cert.pem").as_path())
        );

        for &key in KNOWN_SIGNER_ENV_VARS {
            let mut ws_env = BTreeMap::new();
            ws_env.insert(key.into(), "   ".into());
            let err = resolve_settings(&args, &ws_env, Some(&cfg_path)).unwrap_err();
            assert!(
                err.to_string().contains(key),
                "expected whitespace error for {key}, got: {err}"
            );
        }
    }

    #[test]
    fn serve_only_validates_listen_port_and_cert_poll_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.toml");

        for mode_flag in ["--sync-tls", "--self-test", "--bootstrap-adb-key"] {
            let args = CliArgs::parse_from([
                "vibecast-signer",
                mode_flag,
                "--listen-port",
                "0",
                "--cert-poll-seconds=-1",
            ]);
            let resolved = resolve_settings(&args, &BTreeMap::new(), Some(&missing)).unwrap();
            assert_eq!(resolved.listen_port, 0);
            assert_eq!(resolved.cert_poll_seconds, -1.0);
        }

        let serve_bad_port =
            CliArgs::parse_from(["vibecast-signer", "--serve", "--listen-port", "0"]);
        assert!(resolve_settings(&serve_bad_port, &BTreeMap::new(), Some(&missing)).is_err());

        let serve_bad_poll =
            CliArgs::parse_from(["vibecast-signer", "--serve", "--cert-poll-seconds=-1"]);
        assert!(resolve_settings(&serve_bad_poll, &BTreeMap::new(), Some(&missing)).is_err());
    }

    #[test]
    fn rejects_malformed_donor_host_in_every_mode() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.toml");
        for mode_flag in [
            "--serve",
            "--sync-tls",
            "--self-test",
            "--bootstrap-adb-key",
        ] {
            for (host, ok) in [
                ("10.0.30.40:8009", false),
                ("http://10.0.30.40", false),
                ("[::1", false),
                ("10.0.30.40", true),
                ("[2001:db8::1]", true),
                ("donor.lan", true),
            ] {
                let args =
                    CliArgs::parse_from(["vibecast-signer", mode_flag, "--donor-host", host]);
                let res = resolve_settings(&args, &BTreeMap::new(), Some(&missing));
                assert_eq!(res.is_ok(), ok, "{mode_flag} --donor-host {host}: {res:?}");
            }
        }
    }

    #[test]
    fn path_flags_are_rejected_in_modes_that_ignore_them() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.toml");
        for (flag, modes) in [
            ("--key-path", &["--sync-tls"][..]),
            ("--key-out", &["--bootstrap-adb-key"]),
            ("--cert-out", &["--sync-tls", "--bootstrap-adb-key"]),
        ] {
            for mode_flag in [
                "--serve",
                "--self-test",
                "--bootstrap-adb-key",
                "--sync-tls",
            ] {
                let args = CliArgs::parse_from(["vibecast-signer", mode_flag, flag, "file.pem"]);
                let res = resolve_settings(&args, &BTreeMap::new(), Some(&missing));
                assert_eq!(
                    res.is_ok(),
                    modes.contains(&mode_flag),
                    "{mode_flag} {flag}: {res:?}"
                );
            }
        }
    }

    #[test]
    fn unreadable_explicit_config_error_names_the_cause() {
        let dir = tempfile::tempdir().unwrap();
        let load = |path: &Path| {
            load_effective_toml_config(Some(path.to_path_buf()), None)
                .unwrap_err()
                .to_string()
        };
        let missing = load(&dir.path().join("absent.toml"));
        assert!(missing.contains("absent.toml"), "{missing}");
        let directory = load(dir.path());
        assert!(!directory.contains("not found"), "{directory}");
    }

    #[test]
    fn out_of_range_env_port_error_gives_the_range() {
        let env = BTreeMap::from([("CAST_SIGNER_DONOR_PORT".into(), "70000".into())]);
        let err = parse_env_u16(&env, "CAST_SIGNER_DONOR_PORT").unwrap_err();
        assert!(err.to_string().contains("65535"), "{err}");
    }

    #[test]
    fn tilde_expansion_stays_inside_home() {
        let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
            return;
        };
        for path in ["~/signer.toml", "~//signer.toml"] {
            assert_eq!(
                expand_tilde(Path::new(path)),
                Path::new(&home).join("signer.toml")
            );
        }
    }

    #[test]
    fn unreachable_default_config_is_told_apart_from_an_absent_one() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert!(unreachable_config_error(&file).is_none());
        assert!(unreachable_config_error(&dir.path().join("absent.toml")).is_none());
        assert!(unreachable_config_error(dir.path()).is_some());
        #[cfg(unix)]
        {
            // `file` is not a directory, so the lookup fails without `NotFound`.
            assert!(unreachable_config_error(&file.join("signer.toml")).is_some());
            let dangling = dir.path().join("dangling.toml");
            std::os::unix::fs::symlink(dir.path().join("gone"), &dangling).unwrap();
            assert!(unreachable_config_error(&dangling).is_some());
        }
    }

    #[test]
    fn default_config_path_returns_none_without_home() {
        assert_eq!(default_config_path_from_home(None), None);
        assert_eq!(default_config_path_from_home(Some(OsStr::new(""))), None);
        assert_eq!(
            default_config_path_from_home(Some(OsStr::new("/home/alice"))),
            Some(PathBuf::from("/home/alice/.vibecast/signer.toml"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn collect_signer_env_handles_non_utf8_without_panicking() {
        use std::os::unix::ffi::OsStringExt;

        let vars = vec![
            (
                OsString::from_vec(vec![0xff, 0xfe]),
                OsString::from_vec(vec![0x80]),
            ),
            (
                OsString::from("UNRELATED"),
                OsString::from_vec(vec![0xff, 0x01]),
            ),
            (
                OsString::from("CAST_SIGNER_UNKNOWN_EXTRA"),
                OsString::from_vec(vec![0xff, 0x02]),
            ),
            (
                OsString::from("CAST_SIGNER_DONOR_HOST"),
                OsString::from("10.0.0.5"),
            ),
        ];
        let parsed = collect_signer_env(vars).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed.get("CAST_SIGNER_DONOR_HOST").map(String::as_str),
            Some("10.0.0.5")
        );

        let bad_signer = vec![(
            OsString::from("CAST_SIGNER_DONOR_HOST"),
            OsString::from_vec(vec![0xff]),
        )];
        let err = collect_signer_env(bad_signer).unwrap_err();
        assert!(err.to_string().contains("CAST_SIGNER_DONOR_HOST"));
        assert!(err.to_string().contains("UTF-8"));
    }

    #[cfg(unix)]
    #[test]
    fn normalize_cli_path_preserves_non_utf8_bytes() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let raw = OsString::from_vec(vec![
            b'/', b't', b'm', b'p', b'/', 0xff, b'.', b'p', b'e', b'm',
        ]);
        let normalized = normalize_cli_path(Path::new(&raw), "--sync-cert-path").unwrap();
        assert_eq!(normalized.as_os_str().as_bytes(), raw.as_bytes());
    }
}
