//! CLI, environment variable, and `signer.toml` configuration resolution.
//!
//! Precedence: `CLI > CAST_SIGNER_* env > signer.toml > defaults`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use clap::{ArgAction, Parser};
use serde::Deserialize;
use vibecast_sdk::is_loopback_ip;

use crate::error::SignerError;

/// Execution mode for `vibecast-signer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Serve,
    SelfTest,
    SyncTls,
    BootstrapAdbKey,
}

/// Command-line flags matching `remote_cast_signer.py` (plus `--log-level`).
#[derive(Debug, Clone, Parser)]
#[command(
    name = "vibecast-signer",
    about = "Loopback HTTP Cast V2 AuthChallenge signing bridge backed by a donor receiver"
)]
pub struct CliArgs {
    /// TOML config file (default if present: `$HOME/.vibecast/signer.toml`).
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Donor Cast receiver IP/hostname.
    #[arg(long)]
    pub donor_host: Option<String>,

    /// Donor Cast receiver port (default: 8009).
    #[arg(long)]
    pub donor_port: Option<u16>,

    /// Donor connect/exchange timeout in seconds (default: 5.0).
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

    /// Extract persistent Key_B via ADB root to 0600 PEM.
    #[arg(long, action = ArgAction::SetTrue, conflicts_with_all = ["self_test", "serve", "sync_tls"])]
    pub bootstrap_adb_key: bool,

    /// Loopback bind address for `--serve` (default: `127.0.0.1`).
    #[arg(long)]
    pub listen_host: Option<String>,

    /// Listen port for `--serve` (default: 8011).
    #[arg(long)]
    pub listen_port: Option<u16>,

    /// Auto-sync donor TLS cert to this PEM path in `--serve` mode.
    #[arg(long)]
    pub sync_cert_path: Option<PathBuf>,

    /// Validate synced cert SPKI against this local private key PEM.
    #[arg(long)]
    pub sync_key_path: Option<PathBuf>,

    /// Bearer token file (0600, auto-created if missing); optional — when omitted, `--serve` runs without bearer auth.
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Background cert poll interval in seconds (default: 300 if `--sync-cert-path`, else 0).
    #[arg(long)]
    pub cert_poll_seconds: Option<f64>,

    /// ADB device serial for `--bootstrap-adb-key`.
    #[arg(long)]
    pub adb_serial: Option<String>,

    /// Output PKCS#8 PEM path for `--bootstrap-adb-key`.
    #[arg(long)]
    pub key_out: Option<PathBuf>,

    /// Output X.509 PEM path for `--sync-tls` or paired `--bootstrap-adb-key`.
    #[arg(long)]
    pub cert_out: Option<PathBuf>,

    /// Existing private key PEM to validate against in `--sync-tls` mode.
    #[arg(long)]
    pub key_path: Option<PathBuf>,

    /// Log level (`trace|debug|info|warn|error`); overrides `RUST_LOG`.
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

/// Resolved and validated runtime settings.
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
    pub log_level: Option<String>,
}

/// Default config path (`$HOME/.vibecast/signer.toml`).
#[must_use]
pub fn default_config_path() -> PathBuf {
    match std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        Some(home) => PathBuf::from(home).join(".vibecast").join("signer.toml"),
        None => PathBuf::from(".vibecast").join("signer.toml"),
    }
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
            return PathBuf::from(home).join(rest);
        }
    }
    path.to_path_buf()
}

fn resolve_config_path(raw: &str, base_dir: &Path) -> Result<PathBuf, SignerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SignerError::BadRequest(
            "config path must be a non-empty string".into(),
        ));
    }
    let expanded = expand_tilde(Path::new(trimmed));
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
    toml::from_str(&text)
        .map_err(|e| SignerError::BadRequest(format!("invalid TOML in {}: {e}", path.display())))
}

/// Validate that a bind host designates loopback only (`localhost` or loopback IP).
pub fn validate_loopback_bind_host(raw: &str) -> Result<String, SignerError> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok("localhost".into());
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let ip: IpAddr = unbracketed
        .parse()
        .map_err(|_| SignerError::BadRequest("--listen-host must be a loopback address".into()))?;
    if !is_loopback_ip(ip) {
        return Err(SignerError::BadRequest(
            "--listen-host must be a loopback address".into(),
        ));
    }
    Ok(unbracketed.to_string())
}

fn env_non_empty(env: &BTreeMap<String, String>, key: &str) -> Option<String> {
    env.get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_env_u16(env: &BTreeMap<String, String>, key: &str) -> Result<Option<u16>, SignerError> {
    match env_non_empty(env, key) {
        Some(v) => v
            .parse::<u16>()
            .map(Some)
            .map_err(|_| SignerError::BadRequest(format!("{key} must be an integer"))),
        None => Ok(None),
    }
}

fn parse_env_f64(env: &BTreeMap<String, String>, key: &str) -> Result<Option<f64>, SignerError> {
    match env_non_empty(env, key) {
        Some(v) => v
            .parse::<f64>()
            .map(Some)
            .map_err(|_| SignerError::BadRequest(format!("{key} must be a number"))),
        None => Ok(None),
    }
}

/// Resolve settings from CLI flags, environment map, and optional TOML file.
pub fn resolve_settings(
    args: &CliArgs,
    env: &BTreeMap<String, String>,
    fallback_config_path: Option<&Path>,
) -> Result<SignerSettings, SignerError> {
    let explicit_config =
        args.config.as_deref().map(expand_tilde).or_else(|| {
            env_non_empty(env, "CAST_SIGNER_CONFIG").map(|p| expand_tilde(Path::new(&p)))
        });

    let (toml_cfg, base_dir) = if let Some(cfg_path) = explicit_config {
        if !cfg_path.is_file() {
            return Err(SignerError::BadRequest(format!(
                "signer config file not found: {}",
                cfg_path.display()
            )));
        }
        let parsed = load_toml_config(&cfg_path)?;
        let parent = cfg_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        (parsed, parent)
    } else {
        let default_path = default_config_path();
        let fallback = fallback_config_path.unwrap_or(default_path.as_path());
        if fallback.is_file() {
            let parsed = load_toml_config(fallback)?;
            let parent = fallback
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            (parsed, parent)
        } else {
            (SignerTomlConfig::default(), PathBuf::from("."))
        }
    };

    let donor_host = args
        .donor_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env_non_empty(env, "CAST_SIGNER_DONOR_HOST"))
        .or_else(|| {
            toml_cfg
                .donor_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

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
    if !timeout.is_finite()
        || !(0.001..=3600.0).contains(&timeout)
        || std::time::Duration::try_from_secs_f64(timeout).is_err()
    {
        return Err(SignerError::BadRequest(
            "--timeout must be between 0.001 and 3600 seconds".into(),
        ));
    }

    let listen_host = args
        .listen_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env_non_empty(env, "CAST_SIGNER_LISTEN_HOST"))
        .or_else(|| {
            toml_cfg
                .listen_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "127.0.0.1".into());

    let listen_port = match args.listen_port {
        Some(v) => v,
        None => parse_env_u16(env, "CAST_SIGNER_LISTEN_PORT")?
            .or(toml_cfg.listen_port)
            .unwrap_or(8011),
    };
    if listen_port == 0 {
        return Err(SignerError::BadRequest(
            "--listen-port must be between 1 and 65535".into(),
        ));
    }

    let sync_cert_path = match (
        &args.sync_cert_path,
        env_non_empty(env, "CAST_SIGNER_SYNC_CERT_PATH"),
        &toml_cfg.sync_cert_path,
    ) {
        (Some(p), _, _) => Some(expand_tilde(p)),
        (None, Some(e), _) => Some(expand_tilde(Path::new(&e))),
        (None, None, Some(t)) => Some(resolve_config_path(t, &base_dir)?),
        (None, None, None) => None,
    };

    let sync_key_path = match (
        &args.sync_key_path,
        env_non_empty(env, "CAST_SIGNER_SYNC_KEY_PATH"),
        &toml_cfg.sync_key_path,
    ) {
        (Some(p), _, _) => Some(expand_tilde(p)),
        (None, Some(e), _) => Some(expand_tilde(Path::new(&e))),
        (None, None, Some(t)) => Some(resolve_config_path(t, &base_dir)?),
        (None, None, None) => None,
    };

    let token_file = match (
        &args.token_file,
        env_non_empty(env, "CAST_SIGNER_TOKEN_FILE"),
        &toml_cfg.token_file,
    ) {
        (Some(p), _, _) => Some(expand_tilde(p)),
        (None, Some(e), _) => Some(expand_tilde(Path::new(&e))),
        (None, None, Some(t)) => Some(resolve_config_path(t, &base_dir)?),
        (None, None, None) => None,
    };

    let default_poll = if sync_cert_path.is_some() { 300.0 } else { 0.0 };
    let cert_poll_seconds = match args.cert_poll_seconds {
        Some(v) => v,
        None => parse_env_f64(env, "CAST_SIGNER_CERT_POLL_SECONDS")?
            .or(toml_cfg.cert_poll_seconds)
            .unwrap_or(default_poll),
    };
    if !cert_poll_seconds.is_finite()
        || (cert_poll_seconds != 0.0 && !(0.001..=86_400.0).contains(&cert_poll_seconds))
        || std::time::Duration::try_from_secs_f64(cert_poll_seconds).is_err()
    {
        return Err(SignerError::BadRequest(
            "--cert-poll-seconds must be 0 or between 0.001 and 86400 seconds".into(),
        ));
    }

    let adb_serial = args
        .adb_serial
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env_non_empty(env, "CAST_SIGNER_ADB_SERIAL"))
        .or_else(|| {
            toml_cfg
                .adb_serial
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    let mode = if args.bootstrap_adb_key {
        RunMode::BootstrapAdbKey
    } else if args.sync_tls {
        RunMode::SyncTls
    } else if args.self_test {
        RunMode::SelfTest
    } else {
        RunMode::Serve
    };

    // Validate loopback strictly in serve mode.
    let listen_host = if mode == RunMode::Serve {
        validate_loopback_bind_host(&listen_host)?
    } else {
        listen_host
    };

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
        key_out: args.key_out.as_deref().map(expand_tilde),
        cert_out: args.cert_out.as_deref().map(expand_tilde),
        key_path: args.key_path.as_deref().map(expand_tilde),
        log_level: args.log_level.clone(),
    })
}

/// Snapshot process environment variables whose names start with `CAST_SIGNER_`.
#[must_use]
pub fn current_signer_env() -> BTreeMap<String, String> {
    std::env::vars()
        .filter(|(k, _)| k.starts_with("CAST_SIGNER_"))
        .collect()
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
}
