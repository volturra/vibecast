//! Live `--self-test` suite verifying a donor Cast receiver end-to-end.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum_server::Handle;
use base64::prelude::{Engine, BASE64_STANDARD};
use prost::Message;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vibecast_proto::{DeviceAuthMessage, HashAlgorithm, SignatureAlgorithm};

use crate::donor::{remaining_timeout, RemoteDonorSigner, SignResult};
use crate::error::SignerError;
use crate::http::{create_router, serve_http, CertSync, HttpAppConfig};
use crate::proto::{build_device_auth_challenge, random_nonce_16, verify_device_auth_response};

const MAX_HTTP_RESPONSE_BYTES: u64 = 1024 * 1024;
/// How much longer than the donor operation the HTTP client waits, so that a donor
/// timeout arrives as the server's answer.
const HTTP_SLACK: Duration = Duration::from_secs(2);

/// Replace or strip `AuthResponse.crl`, which the donor's signature does not cover.
fn with_crl(device_auth_payload: &[u8], crl: Option<&[u8]>) -> Result<Vec<u8>, SignerError> {
    let mut msg = DeviceAuthMessage::decode(device_auth_payload)
        .map_err(|_| SignerError::Donor("malformed DeviceAuthMessage from donor".into()))?;
    if let Some(response) = msg.response.as_mut() {
        response.crl = crl.map(<[u8]>::to_vec);
    }
    Ok(msg.encode_to_vec())
}

/// Run sequential, concurrent, CRL-rewrite, rotation, and HTTP self-tests
/// against `donor_host:donor_port`. With `sync_key_path`, the HTTP self-test also
/// fails if the donor does not match that private key.
pub async fn run_self_test(
    donor_host: &str,
    donor_port: u16,
    timeout: Duration,
    sync_key_path: Option<PathBuf>,
) -> Result<Value, SignerError> {
    let signer = Arc::new(RemoteDonorSigner::new(donor_host, donor_port, timeout));

    // 1. Sequential fresh-nonce checks.
    let mut sequential = Vec::with_capacity(3);
    for _ in 0..3 {
        let n = random_nonce_16()?;
        sequential.push(
            signer
                .sign_nonce(
                    &n,
                    SignatureAlgorithm::RsassaPkcs1v15 as i32,
                    HashAlgorithm::Sha256 as i32,
                    None,
                )
                .await?,
        );
    }

    // 2. Concurrent fresh-nonce checks.
    let mut handles = Vec::with_capacity(3);
    for _ in 0..3 {
        let s = Arc::clone(&signer);
        handles.push(tokio::spawn(async move {
            let n = random_nonce_16()?;
            s.sign_nonce(
                &n,
                SignatureAlgorithm::RsassaPkcs1v15 as i32,
                HashAlgorithm::Sha256 as i32,
                None,
            )
            .await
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
    let crl_challenge = build_device_auth_challenge(
        &crl_nonce,
        SignatureAlgorithm::RsassaPkcs1v15 as i32,
        HashAlgorithm::Sha256 as i32,
    )?;
    let base_res = signer.sign_challenge(&crl_challenge, None).await?;
    let tls_der = &base_res.tls_cert_der;

    let synthetic_crl = b"synthetic-crl-bytes";
    let replaced = with_crl(&base_res.device_auth_response, Some(synthetic_crl))?;
    let replaced_summary = verify_device_auth_response(&replaced, &crl_nonce, tls_der)?;
    let stripped = with_crl(&base_res.device_auth_response, None)?;
    let stripped_summary = verify_device_auth_response(&stripped, &crl_nonce, tls_der)?;

    if !(replaced_summary.fully_verified()
        && replaced_summary.crl_present
        && replaced_summary.crl_bytes == synthetic_crl.len()
        && stripped_summary.fully_verified()
        && !stripped_summary.crl_present)
    {
        return Err(SignerError::Donor(
            "post-signing CRL rewrite/strip verification failed".into(),
        ));
    }

    // 4. Rotation detection check.
    let bogus_sha = "0".repeat(64);
    match signer
        .sign_nonce(
            &random_nonce_16()?,
            SignatureAlgorithm::RsassaPkcs1v15 as i32,
            HashAlgorithm::Sha256 as i32,
            Some(&bogus_sha),
        )
        .await
    {
        Err(SignerError::TlsCertRotated { actual_sha256, .. }) if actual_sha256 == live_tls_sha => {
        }
        Err(SignerError::TlsCertRotated { .. }) => {
            return Err(SignerError::Donor(
                "donor TLS certificate changed during the self-test".into(),
            ));
        }
        Err(err) => return Err(err),
        Ok(_) => {
            return Err(SignerError::Donor(
                "TLS cert rotation check did not trigger as expected".into(),
            ));
        }
    }

    // 5. Loopback HTTP API check using in-process Axum listener + HTTP/1.1 client.
    let ephemeral_token = hex::encode(random_nonce_16()?);
    let app = create_router(Arc::new(HttpAppConfig {
        signer: Arc::clone(&signer),
        auth_token: Some(ephemeral_token.clone()),
        cert_sync: Arc::new(CertSync::new(None, sync_key_path)),
    }));
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server_handle = Handle::new();
    tokio::spawn(serve_http(listener, app, server_handle.clone()));

    let http_check =
        run_http_self_test(addr, &live_tls_sha, tls_der, &ephemeral_token, timeout).await;
    server_handle.shutdown();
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
        "crl_rewrite_ok": true,
        "crl_strip_ok": true,
        "rotation_detection_ok": rotate_ok,
        "http_health_ready": health_ready,
        "http_sign_verified": sign_verified,
    }))
}

async fn run_http_self_test(
    addr: std::net::SocketAddr,
    live_tls_sha: &str,
    tls_der: &[u8],
    bearer_token: &str,
    timeout: Duration,
) -> Result<(bool, bool, bool), SignerError> {
    let base = format!("http://{addr}");
    let timeout = timeout + HTTP_SLACK;

    let health_resp =
        http_exchange(addr, "GET", "/health", None, Some(bearer_token), timeout).await?;
    if health_resp.0 != 200 {
        return Err(SignerError::Donor(format!(
            "/health returned {}: {}",
            health_resp.0,
            String::from_utf8_lossy(&health_resp.1)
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
    let sign_resp = http_exchange(
        addr,
        "POST",
        "/sign",
        Some(&sign_body),
        Some(bearer_token),
        timeout,
    )
    .await?;
    if sign_resp.0 != 200 {
        return Err(SignerError::Donor(format!(
            "POST /sign returned {}: {}",
            sign_resp.0,
            String::from_utf8_lossy(&sign_resp.1)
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
    let api_verified = api_verify.fully_verified();
    if !api_verified {
        return Err(SignerError::Donor(
            "HTTP /sign response failed verification".into(),
        ));
    }

    let rot_body = json!({
        "nonce_b64": BASE64_STANDARD.encode(random_nonce_16()?),
        "expected_tls_cert_sha256": "0".repeat(64),
    })
    .to_string();
    let rot_resp = http_exchange(
        addr,
        "POST",
        "/sign",
        Some(&rot_body),
        Some(bearer_token),
        timeout,
    )
    .await?;
    if rot_resp.0 != 409 {
        return Err(SignerError::Donor(format!(
            "expected 409 on rotation from {base}, got {}: {}",
            rot_resp.0,
            String::from_utf8_lossy(&rot_resp.1)
        )));
    }
    let rot_json: Value = serde_json::from_slice(&rot_resp.1)
        .map_err(|e| SignerError::Donor(format!("invalid 409 JSON: {e}")))?;

    Ok((
        health_json["ready"].as_bool().unwrap_or(false),
        api_verified,
        rot_json["error"].as_str() == Some("tls_cert_rotated"),
    ))
}

// Minimal zero-dependency HTTP/1.1 client for the loopback self-test server;
// avoids pulling `reqwest` into `vibecast-signer`'s non-dev dependencies.
async fn http_exchange(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), SignerError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = tokio::time::timeout(
        remaining_timeout(deadline)?,
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .map_err(|_| SignerError::Donor("HTTP connect timed out in self-test".into()))??;

    let auth_header = match bearer_token {
        Some(token) => format!("Authorization: Bearer {token}\r\n"),
        None => String::new(),
    };
    let req = if let Some(payload) = body {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}Connection: close\r\n\r\n"
        )
    };
    tokio::time::timeout(
        remaining_timeout(deadline)?,
        stream.write_all(req.as_bytes()),
    )
    .await
    .map_err(|_| SignerError::Donor("HTTP write timed out in self-test".into()))??;

    let mut raw = Vec::new();
    tokio::time::timeout(
        remaining_timeout(deadline)?,
        stream
            .take(MAX_HTTP_RESPONSE_BYTES + 1)
            .read_to_end(&mut raw),
    )
    .await
    .map_err(|_| SignerError::Donor("HTTP read timed out in self-test".into()))??;
    parse_http_response(&raw)
}

/// Split a complete HTTP/1.1 response into status and body. Our own server always
/// sends `Content-Length`, so other framing is an error.
fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), SignerError> {
    let malformed =
        |what: &str| SignerError::Donor(format!("malformed HTTP response in self-test: {what}"));
    if raw.len() as u64 > MAX_HTTP_RESPONSE_BYTES {
        return Err(malformed("too large"));
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| malformed("no end of headers"))?;
    let body = &raw[split + 4..];
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| malformed("headers not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| malformed("no status"))?;
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .ok_or_else(|| malformed("no Content-Length"))?;
    if body.len() != content_length {
        return Err(malformed("body length differs from Content-Length"));
    }
    Ok((status, body.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn http_exchange_reads_the_response_and_sends_the_bearer_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 512];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF reading request headers");
                req.extend_from_slice(&buf[..n]);
            }
            let req_str = std::str::from_utf8(&req).unwrap();
            assert!(
                req_str.contains("Authorization: Bearer test-token\r\n"),
                "missing bearer token header in request: {req_str:?}"
            );
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: application/json\r\n",
                "content-length: 11\r\n",
                "Connection: close\r\n",
                "\r\n",
                "{\"ok\":true}",
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let (status, body) = http_exchange(
            addr,
            "GET",
            "/health",
            None,
            Some("test-token"),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, br#"{"ok":true}"#);
    }

    #[tokio::test]
    async fn http_exchange_times_out_on_stalling_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let started = std::time::Instant::now();
        let err = http_exchange(
            addr,
            "GET",
            "/health",
            None,
            None,
            Duration::from_millis(150),
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        server.abort();

        assert!(
            matches!(err, SignerError::Donor(ref msg) if msg.contains("timed out")),
            "expected timeout Donor error, got: {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "expected fast timeout, took {elapsed:?}"
        );
    }

    #[test]
    fn parse_http_response_rejects_other_framing() {
        for raw in [
            "",
            "HTTP/1.1 200 OK\r\n",
            "nonsense\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{}",
        ] {
            assert!(parse_http_response(raw.as_bytes()).is_err(), "{raw:?}");
        }
    }
}
