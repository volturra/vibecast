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

/// Read the donor's Cast shell JSON configuration from
/// [`DEFAULT_CAST_SHELL_CONF_PATH`] over `adb shell su -c` and extract `Key_B` as a
/// `0o600` PKCS#8 PEM file.
///
/// Requires an `su` binary on the donor device. The `adb` call times out
/// after 15 seconds. If `donor_cert_der` is given, a key that does not match it
/// is an error and `key_out` is left unchanged.
pub async fn bootstrap_adb_key(
    key_out: &Path,
    adb_serial: Option<&str>,
    donor_cert_der: Option<&[u8]>,
) -> Result<KeyBootstrapReport, SignerError> {
    let mut cmd = Command::new("adb");
    if let Some(serial) = adb_serial {
        cmd.arg("-s").arg(serial);
    }
    cmd.arg("shell")
        .arg(format!("su -c \"cat {DEFAULT_CAST_SHELL_CONF_PATH}\""))
        // `adb shell` would otherwise consume the input of a calling script.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .map_err(|_| SignerError::Donor("failed to invoke adb: timeout".into()))?
        .map_err(|e| SignerError::Donor(format!("failed to invoke adb: {e}")))?;

    if !output.status.success() || output.stdout.is_empty() {
        // Only stderr: stdout holds the configuration, and with it the key.
        let stderr = String::from_utf8_lossy(&output.stderr);
        let cause: String = stderr.trim().chars().take(200).collect();
        return Err(SignerError::Donor(format!(
            "failed to read donor cast_shell config over adb shell su -c ({}): {cause:?}",
            output.status
        )));
    }
    extract_pkcs8_key_from_cast_shell_conf(&output.stdout, key_out, donor_cert_der)
}
