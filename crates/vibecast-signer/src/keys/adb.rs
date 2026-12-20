//! ADB remote path validation and donor private-key bootstrapping.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::error::SignerError;

use super::spki::KeyBootstrapReport;
use super::store::extract_pkcs8_key_from_cast_shell_conf;

/// Default path of the donor's `cast_shell.conf.large` on Android TV.
pub const DEFAULT_CAST_SHELL_CONF_PATH: &str =
    "/data/data/com.google.android.apps.mediashell/app_cast_shell/cast_shell.conf.large";

fn validate_remote_conf_path(conf_path: &str) -> Result<(), SignerError> {
    let valid_chars = conf_path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if !conf_path.starts_with('/')
        || conf_path.len() < 2
        || !valid_chars
        || conf_path.split('/').any(|seg| seg == "..")
    {
        return Err(SignerError::BadRequest("invalid donor conf_path".into()));
    }
    Ok(())
}

/// Read the donor's Cast shell JSON configuration at `conf_path` over
/// `adb shell su -c` and extract `Key_B` as a `0o600` PKCS#8 PEM file.
///
/// Requires an `su` binary on the donor device. `conf_path` must
/// start with `/`, contain only ASCII `[A-Za-z0-9/_.-]` characters, have
/// length >= 2, and contain no `..` path segments. The `adb` call times out
/// after 15 seconds and kills the child process on drop.
pub async fn bootstrap_adb_key(
    key_out: &Path,
    adb_serial: Option<&str>,
    conf_path: &str,
) -> Result<KeyBootstrapReport, SignerError> {
    validate_remote_conf_path(conf_path)?;
    let mut cmd = Command::new("adb");
    if let Some(serial) = adb_serial {
        cmd.arg("-s").arg(serial);
    }
    cmd.arg("shell")
        .arg(format!("su -c \"cat {conf_path}\""))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .map_err(|_| SignerError::Donor("failed to invoke adb: timeout".into()))?
        .map_err(|e| SignerError::Donor(format!("failed to invoke adb: {e}")))?;

    if !output.status.success() || output.stdout.is_empty() {
        return Err(SignerError::Donor(
            "failed to read donor cast_shell config over adb shell su -c".into(),
        ));
    }
    extract_pkcs8_key_from_cast_shell_conf(&output.stdout, key_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_conf_path_allowlist_rejects_injection_and_traversal() {
        assert!(validate_remote_conf_path(DEFAULT_CAST_SHELL_CONF_PATH).is_ok());
        for bad in [
            "",
            "relative/path",
            "/",
            "/`id`",
            "/tmp/a\\`id\\`",
            "/tmp/$(id)",
            "/tmp/a;id",
            "/tmp/a>out",
            "/tmp/a b",
            "/tmp/a\0b",
            "/data/../etc/passwd",
        ] {
            assert!(
                validate_remote_conf_path(bad).is_err(),
                "expected reject: {bad:?}"
            );
        }
    }
}
