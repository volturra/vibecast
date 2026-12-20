//! Live `--self-test` suite verifying a donor Cast receiver end-to-end.

use std::sync::Arc;
use std::time::Duration;

use base64::prelude::{Engine, BASE64_STANDARD};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::donor::{fetch_donor_tls_cert_der, RemoteDonorSigner, SignResult};
use crate::error::SignerError;
use crate::http::{create_router, CertSyncCoord, HttpAppConfig};
use crate::proto::{
    build_device_auth_challenge, replace_auth_response_crl, verify_device_auth_response,
};

fn random_nonce_16() -> Result<[u8; 16], SignerError> {
    let mut nonce = [0u8; 16];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| SignerError::Donor("CSPRNG failure generating nonce".into()))?;
    Ok(nonce)
}

/// Run sequential, concurrent, CRL-rewrite, rotation, and HTTP self-tests
/// against `donor_host:donor_port`.
pub async fn run_self_test(
    donor_host: &str,
    donor_port: u16,
    timeout: Duration,
) -> Result<Value, SignerError> {
    let signer = Arc::new(RemoteDonorSigner::new(donor_host, donor_port, timeout));

    // 1. Sequential fresh-nonce checks.
    let mut sequential = Vec::with_capacity(3);
    for _ in 0..3 {
        let n = random_nonce_16()?;
        sequential.push(signer.sign_nonce(&n, 1, 1, None).await?);
    }

    // 2. Concurrent fresh-nonce checks.
    let mut handles = Vec::with_capacity(3);
    for _ in 0..3 {
        let s = Arc::clone(&signer);
        handles.push(tokio::spawn(async move {
            let n = random_nonce_16()?;
            s.sign_nonce(&n, 1, 1, None).await
        }));
    }
    let mut concurrent: Vec<SignResult> = Vec::with_capacity(3);
    for h in handles {
        concurrent
            .push(h.await.map_err(|e| {
                SignerError::Donor(format!("concurrent self-test panicked: {e}"))
            })??);
    }

    let mut timings: Vec<f64> = sequential
        .iter()
        .chain(concurrent.iter())
        .map(|r| r.elapsed_ms)
        .collect();
    timings.sort_by(f64::total_cmp);
    let avg_ms = (timings.iter().sum::<f64>() / timings.len() as f64 * 100.0).round() / 100.0;
    let live_tls_sha = sequential[0].summary.tls_cert_sha256.clone();

    // 3. Post-signing CRL rewrite and strip checks.
    let crl_nonce = random_nonce_16()?;
    let crl_challenge = build_device_auth_challenge(&crl_nonce, 1, 1)?;
    let base_res = signer.sign_challenge(&crl_challenge, None).await?;
    let tls_der = fetch_donor_tls_cert_der(donor_host, donor_port, timeout).await?;

    let synthetic_crl = b"synthetic-crl-bytes";
    let replaced = replace_auth_response_crl(&base_res.device_auth_response, Some(synthetic_crl))?;
    let replaced_summary = verify_device_auth_response(&replaced, &crl_nonce, &tls_der)?;
    let stripped = replace_auth_response_crl(&base_res.device_auth_response, None)?;
    let stripped_summary = verify_device_auth_response(&stripped, &crl_nonce, &tls_der)?;

    if !(replaced_summary.signature_verified
        && replaced_summary.chain_verified
        && replaced_summary.crl_present
        && replaced_summary.crl_bytes == synthetic_crl.len()
        && stripped_summary.signature_verified
        && stripped_summary.chain_verified
        && !stripped_summary.crl_present)
    {
        return Err(SignerError::Donor(
            "post-signing CRL rewrite/strip verification failed".into(),
        ));
    }

    // 4. Rotation detection check.
    let bogus_sha = "0".repeat(64);
    let rotation_caught = match signer
        .sign_nonce(&random_nonce_16()?, 1, 1, Some(&bogus_sha))
        .await
    {
        Err(SignerError::TlsCertRotated { actual_sha256, .. }) => actual_sha256 == live_tls_sha,
        _ => false,
    };
    if !rotation_caught {
        return Err(SignerError::Donor(
            "TLS cert rotation check did not trigger as expected".into(),
        ));
    }

    // 5. Loopback HTTP API check using in-process Axum listener + HTTP/1.1 client.
    let app = create_router(Arc::new(HttpAppConfig {
        signer: Arc::clone(&signer),
        sync_cert_path: None,
        sync_key_path: None,
        auth_token: None,
        cert_sync: Arc::new(CertSyncCoord::default()),
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let http_check = run_http_self_test(addr, &live_tls_sha, &tls_der).await;
    let _ = shutdown_tx.send(());
    let _ = server.await;
    let (health_ready, sign_verified, rotate_ok) = http_check?;

    let first = &sequential[0].summary;
    Ok(json!({
        "status": "ok",
        "donor": format!("{donor_host}:{donor_port}"),
        "tls_cert_sha256": live_tls_sha,
        "tls_cert_not_before": first.tls_cert_not_before,
        "tls_cert_not_after": first.tls_cert_not_after,
        "client_cert_subject": first.client_cert_subject,
        "client_cert_sha256": first.client_cert_sha256,
        "intermediate_count": first.intermediate_count,
        "donor_crl_bytes": first.crl_bytes,
        "sequential_ok": sequential.len(),
        "concurrent_ok": concurrent.len(),
        "latency_ms": {
            "min": timings[0],
            "avg": avg_ms,
            "max": timings[timings.len() - 1],
        },
        "crl_rewrite_ok": replaced_summary.signature_verified && replaced_summary.crl_bytes == synthetic_crl.len(),
        "crl_strip_ok": stripped_summary.signature_verified && !stripped_summary.crl_present,
        "rotation_detection_ok": rotation_caught && rotate_ok,
        "http_health_ready": health_ready,
        "http_sign_verified": sign_verified,
    }))
}

async fn run_http_self_test(
    addr: std::net::SocketAddr,
    live_tls_sha: &str,
    tls_der: &[u8],
) -> Result<(bool, bool, bool), SignerError> {
    let base = format!("http://{addr}");

    let health_resp = http_exchange(addr, "GET", "/health", None).await?;
    if health_resp.0 != 200 {
        return Err(SignerError::Donor(format!(
            "/health returned {}",
            health_resp.0
        )));
    }
    let health_json: Value = serde_json::from_slice(&health_resp.1)
        .map_err(|e| SignerError::Donor(format!("invalid /health JSON: {e}")))?;

    let api_nonce = random_nonce_16()?;
    let sign_body = json!({
        "nonce_b64": BASE64_STANDARD.encode(api_nonce),
        "expected_tls_cert_sha256": live_tls_sha,
    })
    .to_string();
    let sign_resp = http_exchange(addr, "POST", "/sign", Some(&sign_body)).await?;
    if sign_resp.0 != 200 {
        return Err(SignerError::Donor(format!(
            "POST /sign returned {}",
            sign_resp.0
        )));
    }
    let sign_json: Value = serde_json::from_slice(&sign_resp.1)
        .map_err(|e| SignerError::Donor(format!("invalid /sign JSON: {e}")))?;
    let resp_b64 = sign_json["response_b64"]
        .as_str()
        .ok_or_else(|| SignerError::Donor("missing response_b64 from /sign".into()))?;
    let api_resp_bytes = BASE64_STANDARD
        .decode(resp_b64)
        .map_err(|e| SignerError::Donor(format!("invalid response_b64 from /sign: {e}")))?;
    let api_verify = verify_device_auth_response(&api_resp_bytes, &api_nonce, tls_der)?;
    if !(api_verify.signature_verified && api_verify.chain_verified) {
        return Err(SignerError::Donor(
            "HTTP /sign response failed verification".into(),
        ));
    }

    let rot_body = json!({
        "nonce_b64": BASE64_STANDARD.encode(random_nonce_16()?),
        "expected_tls_cert_sha256": "0".repeat(64),
    })
    .to_string();
    let rot_resp = http_exchange(addr, "POST", "/sign", Some(&rot_body)).await?;
    if rot_resp.0 != 409 {
        return Err(SignerError::Donor(format!(
            "expected 409 on rotation from {base}, got {}",
            rot_resp.0
        )));
    }
    let rot_json: Value = serde_json::from_slice(&rot_resp.1)
        .map_err(|e| SignerError::Donor(format!("invalid 409 JSON: {e}")))?;

    Ok((
        health_json["ready"].as_bool().unwrap_or(false),
        api_verify.signature_verified && api_verify.chain_verified,
        rot_json["error"].as_str() == Some("tls_cert_rotated"),
    ))
}

async fn http_exchange(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, Vec<u8>), SignerError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let req = if let Some(payload) = body {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    };
    stream.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| SignerError::Donor("malformed HTTP response in self-test".into()))?;
    let header_str = std::str::from_utf8(&raw[..split])
        .map_err(|_| SignerError::Donor("non-UTF-8 HTTP header in self-test".into()))?;
    let status = header_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| SignerError::Donor("missing HTTP status in self-test".into()))?;
    Ok((status, raw[split + 4..].to_vec()))
}
