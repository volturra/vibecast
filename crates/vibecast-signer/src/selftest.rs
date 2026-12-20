//! Live `--self-test` suite verifying a donor Cast receiver end-to-end.

use std::sync::Arc;
use std::time::Duration;

use base64::prelude::{Engine, BASE64_STANDARD};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use vibecast_proto::{HashAlgorithm, SignatureAlgorithm};

use crate::donor::{remaining_timeout, RemoteDonorSigner, SignResult};
use crate::error::SignerError;
use crate::http::{create_router, CertSyncCoord, HttpAppConfig};
use crate::proto::{
    build_device_auth_challenge, random_nonce_16, replace_auth_response_crl,
    verify_device_auth_response, VerificationSummary,
};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_HTTP_RAW_BYTES: usize = MAX_HTTP_HEADER_BYTES + MAX_HTTP_RESPONSE_BYTES + 64 * 1024;
const SERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

fn summary_fully_verified(summary: &VerificationSummary) -> bool {
    summary.sender_nonce_matched && summary.signature_verified && summary.chain_verified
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
    let replaced = replace_auth_response_crl(&base_res.device_auth_response, Some(synthetic_crl))?;
    let replaced_summary = verify_device_auth_response(&replaced, &crl_nonce, tls_der)?;
    let stripped = replace_auth_response_crl(&base_res.device_auth_response, None)?;
    let stripped_summary = verify_device_auth_response(&stripped, &crl_nonce, tls_der)?;

    if !(summary_fully_verified(&replaced_summary)
        && replaced_summary.crl_present
        && replaced_summary.crl_bytes == synthetic_crl.len()
        && summary_fully_verified(&stripped_summary)
        && !stripped_summary.crl_present)
    {
        return Err(SignerError::Donor(
            "post-signing CRL rewrite/strip verification failed".into(),
        ));
    }

    // 4. Rotation detection check.
    let bogus_sha = "0".repeat(64);
    let rotation_caught = match signer
        .sign_nonce(
            &random_nonce_16()?,
            SignatureAlgorithm::RsassaPkcs1v15 as i32,
            HashAlgorithm::Sha256 as i32,
            Some(&bogus_sha),
        )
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
    let ephemeral_token = hex::encode(random_nonce_16()?);
    let app = create_router(Arc::new(HttpAppConfig {
        signer: Arc::clone(&signer),
        sync_cert_path: None,
        sync_key_path: None,
        auth_token: Some(ephemeral_token.clone()),
        cert_sync: Arc::new(CertSyncCoord::default()),
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let mut server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let http_check =
        run_http_self_test(addr, &live_tls_sha, tls_der, &ephemeral_token, timeout).await;
    let _ = shutdown_tx.send(());
    if tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, &mut server)
        .await
        .is_err()
    {
        server.abort();
    }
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
        "crl_rewrite_ok": summary_fully_verified(&replaced_summary) && replaced_summary.crl_bytes == synthetic_crl.len(),
        "crl_strip_ok": summary_fully_verified(&stripped_summary) && !stripped_summary.crl_present,
        "rotation_detection_ok": rotation_caught && rotate_ok,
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

    let health_resp =
        http_exchange(addr, "GET", "/health", None, Some(bearer_token), timeout).await?;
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
    let api_verified = summary_fully_verified(&api_verify);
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
            "expected 409 on rotation from {base}, got {}",
            rot_resp.0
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

fn trim_ows_end(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn validate_header_line<'a>(
    line: &'a [u8],
    kind: &str,
) -> Result<(&'a [u8], &'a [u8]), SignerError> {
    if line.iter().any(|&b| b == b'\r' || b == b'\n') {
        return Err(SignerError::Donor(format!(
            "invalid line terminator in {kind} in self-test"
        )));
    }
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return Err(SignerError::Donor(format!(
            "malformed {kind} line in self-test"
        )));
    };
    let name = &line[..colon];
    if name.is_empty() || name.iter().any(|b| b.is_ascii_whitespace()) {
        return Err(SignerError::Donor(format!(
            "malformed {kind} field name in self-test"
        )));
    }
    Ok((name, &line[colon + 1..]))
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, SignerError> {
    let mut pos = 0usize;
    let mut decoded = Vec::new();

    loop {
        let line_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| SignerError::Donor("truncated chunk size line in self-test".into()))?;
        let size_line = &raw[pos..pos + line_end];
        pos += line_end + 2;

        if size_line.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(SignerError::Donor(
                "invalid line terminator in chunk size line in self-test".into(),
            ));
        }

        let size_bytes = match size_line.iter().position(|&b| b == b';') {
            Some(semi) => trim_ows_end(&size_line[..semi]),
            None => size_line,
        };
        if size_bytes.is_empty() || !size_bytes.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(SignerError::Donor(
                "invalid chunk size hex in self-test".into(),
            ));
        }
        let size_str =
            std::str::from_utf8(size_bytes).expect("ASCII hex digits are always valid UTF-8");
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| SignerError::Donor("chunk size overflow in self-test".into()))?;

        if chunk_len == 0 {
            loop {
                let trailer_end = raw[pos..]
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .ok_or_else(|| {
                        SignerError::Donor("truncated chunked trailer section in self-test".into())
                    })?;
                let trailer_line = &raw[pos..pos + trailer_end];
                pos += trailer_end + 2;

                if trailer_line.is_empty() {
                    break;
                }
                let _ = validate_header_line(trailer_line, "chunked trailer")?;
            }
            if pos != raw.len() {
                return Err(SignerError::Donor(
                    "unexpected trailing bytes after chunked body in self-test".into(),
                ));
            }
            return Ok(decoded);
        }

        let new_len = decoded
            .len()
            .checked_add(chunk_len)
            .ok_or_else(|| SignerError::Donor("chunked body size overflow in self-test".into()))?;
        if new_len > max_bytes {
            return Err(SignerError::Donor(
                "chunked HTTP response exceeded size limit in self-test".into(),
            ));
        }

        let chunk_end = pos.checked_add(chunk_len).ok_or_else(|| {
            SignerError::Donor("chunked body offset overflow in self-test".into())
        })?;
        let after_chunk = chunk_end.checked_add(2).ok_or_else(|| {
            SignerError::Donor("chunked body offset overflow in self-test".into())
        })?;
        if after_chunk > raw.len() {
            return Err(SignerError::Donor(
                "truncated chunk data in self-test".into(),
            ));
        }
        if &raw[chunk_end..after_chunk] != b"\r\n" {
            return Err(SignerError::Donor(
                "missing CRLF after chunk data in self-test".into(),
            ));
        }
        decoded.extend_from_slice(&raw[pos..chunk_end]);
        pos = after_chunk;
    }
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
    let read_res = tokio::time::timeout(remaining_timeout(deadline)?, async {
        let mut buf = [0u8; 8192];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > MAX_HTTP_RAW_BYTES {
                return Err(SignerError::Donor(
                    "HTTP response exceeded size limit in self-test".into(),
                ));
            }
            raw.extend_from_slice(&buf[..n]);
        }
        Ok::<(), SignerError>(())
    })
    .await
    .map_err(|_| SignerError::Donor("HTTP read timed out in self-test".into()))?;
    read_res?;

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| SignerError::Donor("malformed HTTP response in self-test".into()))?;
    if split > MAX_HTTP_HEADER_BYTES {
        return Err(SignerError::Donor(
            "HTTP response headers exceeded size limit in self-test".into(),
        ));
    }
    let header_str = std::str::from_utf8(&raw[..split])
        .map_err(|_| SignerError::Donor("non-UTF-8 HTTP header in self-test".into()))?;
    let mut lines = header_str.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| SignerError::Donor("missing HTTP status in self-test".into()))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        let (name_bytes, value_bytes) = validate_header_line(line.as_bytes(), "HTTP header")?;
        let name =
            std::str::from_utf8(name_bytes).expect("header slice originated from UTF-8 header_str");
        let value = std::str::from_utf8(value_bytes)
            .expect("header slice originated from UTF-8 header_str")
            .trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(SignerError::Donor(
                    "unsupported Transfer-Encoding in self-test".into(),
                ));
            }
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(SignerError::Donor(
                    "invalid Content-Length header in self-test".into(),
                ));
            }
            let parsed = value.parse::<usize>().map_err(|_| {
                SignerError::Donor("invalid Content-Length header in self-test".into())
            })?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(SignerError::Donor(
                        "conflicting Content-Length headers in self-test".into(),
                    ));
                }
            }
            content_length = Some(parsed);
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(SignerError::Donor(
            "conflicting Transfer-Encoding and Content-Length in self-test".into(),
        ));
    }

    let raw_body = &raw[split + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body, MAX_HTTP_RESPONSE_BYTES)?
    } else {
        if let Some(expected_len) = content_length {
            if expected_len > MAX_HTTP_RESPONSE_BYTES {
                return Err(SignerError::Donor(
                    "HTTP response body exceeded size limit in self-test".into(),
                ));
            }
            if raw_body.len() != expected_len {
                return Err(SignerError::Donor(format!(
                    "HTTP response body length mismatch in self-test: expected {expected_len}, got {}",
                    raw_body.len()
                )));
            }
        } else if raw_body.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(SignerError::Donor(
                "HTTP response body exceeded size limit in self-test".into(),
            ));
        }
        raw_body.to_vec()
    };

    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_chunked_body_handles_empty_single_multi_ext_and_trailers() {
        assert_eq!(decode_chunked_body(b"0\r\n\r\n", 1024).unwrap(), b"");
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n", 1024).unwrap(),
            b"hello"
        );
        assert_eq!(
            decode_chunked_body(b"6\r\nhello \r\nA\r\n0123456789\r\n0\r\n\r\n", 1024).unwrap(),
            b"hello 0123456789"
        );
        assert_eq!(
            decode_chunked_body(
                b"5;ext=1\r\nhello\r\n6 ;foo=bar\r\n world\r\n00;done\r\n\r\n",
                1024
            )
            .unwrap(),
            b"hello world"
        );
        assert_eq!(
            decode_chunked_body(
                b"4\r\ntest\r\n0\r\nX-Checksum: abc\r\nX-Note: ok\r\n\r\n",
                1024
            )
            .unwrap(),
            b"test"
        );
    }

    #[test]
    fn decode_chunked_body_rejects_malformed_truncated_and_oversized() {
        let bad_inputs: &[&[u8]] = &[
            b"",
            b"5\r\nhello\r\n",
            b"5\r\nhel",
            b"5\r\nhelloXX0\r\n\r\n",
            b"0\r\n",
            b"0\r\nX-Foo: bar\r\n",
            b"0\r\nbad-trailer\r\n\r\n",
            b"0\r\n\r\nextra",
            b"zz\r\n\r\n",
            b"5 \r\nhello\r\n0\r\n\r\n",
            b" 5\r\nhello\r\n0\r\n\r\n",
            b"+5\r\nhello\r\n0\r\n\r\n",
        ];
        for input in bad_inputs {
            assert!(
                matches!(decode_chunked_body(input, 1024), Err(SignerError::Donor(_))),
                "expected Donor error for input {input:?}"
            );
        }

        // Oversized single chunk.
        assert!(matches!(
            decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n", 4),
            Err(SignerError::Donor(_))
        ));
        // Oversized accumulated multi-chunk body.
        assert!(matches!(
            decode_chunked_body(b"3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n", 5),
            Err(SignerError::Donor(_))
        ));
    }

    #[tokio::test]
    async fn http_exchange_decodes_chunked_response_and_sends_bearer_token() {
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
                "transfer-encoding: Chunked\r\n",
                "Connection: close\r\n",
                "\r\n",
                "7;ext=1\r\n{\"ok\":t\r\n",
                "4\r\nrue}\r\n",
                "0\r\n",
                "X-Test: done\r\n",
                "\r\n",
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

    #[tokio::test]
    async fn http_exchange_rejects_invalid_headers_and_framing() {
        let cases: &[(&str, &str)] = &[
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n{}",
                "unsupported Transfer-Encoding",
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                "unsupported Transfer-Encoding",
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n",
                "conflicting Transfer-Encoding and Content-Length",
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
                "conflicting Content-Length",
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}",
                "body length mismatch",
            ),
            (
                "HTTP/1.1 200 OK\r\nX-Bad: a\nb\r\n\r\n",
                "invalid line terminator",
            ),
            (
                "HTTP/1.1 200 OK\r\nX-Bad: a\rb\r\n\r\n",
                "invalid line terminator",
            ),
        ];

        for &(raw_resp, expected_substr) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(raw_resp.as_bytes()).await;
            });
            let err = http_exchange(addr, "GET", "/health", None, None, Duration::from_secs(2))
                .await
                .unwrap_err();
            server.await.unwrap();
            assert!(
                matches!(err, SignerError::Donor(ref msg) if msg.contains(expected_substr)),
                "expected error containing {expected_substr:?} for {raw_resp:?}, got {err:?}"
            );
        }
    }
}
