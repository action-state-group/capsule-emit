//! Optional anchor client for a SCITT transparency service.
//!
//! - [`AnchorClient::post_digest`]: POST a `capsule_id` digest
//!   (`/v1/digest`) and check its durable status
//!   (`/v1/inclusion/{capsule_id}`), with the same request and response
//!   shapes as the Python reference's registration client.
//! - Checkpoint registration (`POST /checkpoints`) is not here:
//!   [`crate::checkpoint`] sends it through checkpointed-local-log's
//!   `cll::witness_delivery::HttpWitnessClient`.
//!
//! Deliberately **not** wired into `capsule::seal` or `ledger::append`: the
//! caller decides when and whether to anchor, and a failed anchor call never
//! invalidates an already-sealed, already-ledgered capsule (fail-open, like
//! the Python reference's witness client).
//!
//! There is no default service: every client is built with the URL its caller
//! chose (`AnchorClient::new`), and registration reaches each configured
//! witness at exactly its configured URL. One public witness is, for example,
//! `https://witness.agentactioncapsule.org`; it is named here as an example
//! only, and nothing in this crate sends to it unless a caller configures it.

use serde::Deserialize;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    #[error("anchor request failed: {0}")]
    Transport(String),
    #[error("anchor service returned HTTP {status}: {body}")]
    Status { status: u16, body: String },
    #[error("anchor response was not valid JSON: {0}")]
    Decode(String),
    #[error("anchor response is larger than {0} bytes")]
    TooLarge(u64),
}

/// The largest response body a client reads. A receipt, an inclusion proof
/// or an authority key is a few kilobytes; anything past this is refused.
pub const MAX_RESPONSE_BYTES: u64 = 1 << 20;

/// How much of an error response's body an [`AnchorError::Status`] keeps.
const ERROR_BODY_CHARS: usize = 4096;

/// A response body, read up to [`MAX_RESPONSE_BYTES`].
fn read_capped(resp: ureq::http::Response<ureq::Body>) -> Result<Vec<u8>, AnchorError> {
    use std::io::Read;
    let mut body = Vec::new();
    resp.into_body()
        .into_reader()
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|e| AnchorError::Transport(e.to_string()))?;
    if body.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(AnchorError::TooLarge(MAX_RESPONSE_BYTES));
    }
    Ok(body)
}

fn status_error(resp: ureq::http::Response<ureq::Body>) -> AnchorError {
    let status = resp.status().as_u16();
    let body = match read_capped(resp) {
        Ok(bytes) => String::from_utf8_lossy(&bytes)
            .chars()
            .take(ERROR_BODY_CHARS)
            .collect(),
        Err(_) => String::new(),
    };
    AnchorError::Status { status, body }
}

/// The JSON a request returned. The agent hands every status back as a
/// response (`http_status_as_error(false)`) and follows no redirect, so a 3xx
/// is an error like any other non-2xx status; its body goes into the error
/// when it is within [`MAX_RESPONSE_BYTES`] and readable. Every body is read up
/// to that cap.
fn json_response<T: serde::de::DeserializeOwned>(
    result: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<T, AnchorError> {
    match result {
        Ok(resp) if resp.status().is_success() => {
            let body = read_capped(resp)?;
            serde_json::from_slice(&body).map_err(|e| AnchorError::Decode(e.to_string()))
        }
        Ok(resp) => Err(status_error(resp)),
        Err(e) => Err(AnchorError::Transport(e.to_string())),
    }
}

/// `RegisterStatementResponse` shape from `capsule-anchor`'s
/// `POST /v1/digest` and `POST /transparency/register-statement`.
#[derive(Debug, Clone, Deserialize)]
pub struct AnchorReceipt {
    pub receipt_b64: String,
    pub entry_hash: String,
    #[serde(default)]
    pub entry_hash_scheme: Option<String>,
    pub leaf_index: u64,
    pub tree_size: u64,
    #[serde(default)]
    pub checkpoint_witness: Option<serde_json::Value>,
}

/// `GET /v1/inclusion/{capsule_id}` response shape -- proves the digest was
/// actually logged, not just accepted by `/v1/digest` (registration is fire-
/// and-forget from the caller's view; inclusion is the durable-status check).
#[derive(Debug, Clone, Deserialize)]
pub struct InclusionProof {
    pub capsule_id: String,
    pub entry_hash: String,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub leaf_hash: String,
    pub audit_path: Vec<String>,
    pub root_hash: String,
    pub receipt_b64: String,
}

pub struct AnchorClient {
    base_url: String,
    agent: ureq::Agent,
}

impl AnchorClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_tls(base_url, ureq::tls::TlsConfig::default())
    }

    fn with_tls(base_url: impl Into<String>, tls: ureq::tls::TlsConfig) -> Self {
        Self {
            base_url: base_url.into(),
            // A redirect is never followed: a request goes to the URL the
            // caller chose and nowhere else. Every status is returned as a
            // response so an error keeps its body for `AnchorError::Status`.
            agent: ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(10)))
                .max_redirects(0)
                .http_status_as_error(false)
                // ureq 3 reads HTTP(S)_PROXY from the environment by default;
                // ureq 2 here never did, and a request goes straight to the
                // URL the caller chose.
                .proxy(None)
                .tls_config(tls)
                .build()
                .into(),
        }
    }

    /// A client that trusts only `roots`, for tests that run a local HTTPS
    /// server under a certificate authority they made.
    #[cfg(test)]
    fn with_root_certs(
        base_url: impl Into<String>,
        roots: &[ureq::tls::Certificate<'static>],
    ) -> Self {
        Self::with_tls(
            base_url,
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::new_with_certs(roots))
                .build(),
        )
    }

    /// The URL this client sends to, exactly as it was given.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// `POST /v1/digest {"capsule_id": <64-hex>}`. Idempotent on the server
    /// side: resubmitting the same `capsule_id` returns the original
    /// receipt, so callers may retry freely.
    pub fn post_digest(&self, capsule_id: &str) -> Result<AnchorReceipt, AnchorError> {
        let url = format!("{}/v1/digest", self.base_url.trim_end_matches('/'));
        json_response(
            self.agent
                .post(&url)
                .send_json(serde_json::json!({ "capsule_id": capsule_id })),
        )
    }

    /// `GET /v1/inclusion/{capsule_id}` -- `Ok(None)` on a 404 (not yet
    /// durable, or never submitted); never registers as a side effect,
    /// unlike `post_digest`.
    pub fn check_inclusion(&self, capsule_id: &str) -> Result<Option<InclusionProof>, AnchorError> {
        let url = format!(
            "{}/v1/inclusion/{}",
            self.base_url.trim_end_matches('/'),
            capsule_id
        );
        match self.agent.get(&url).call() {
            Ok(resp) if resp.status().as_u16() == 404 => Ok(None),
            result => json_response(result).map(Some),
        }
    }

    /// `GET /anchor/authority-pubkey` -- the raw 32-byte Ed25519 authority
    /// public key (hex) + its `key_id`, for out-of-band pinning and for
    /// verifying receipts offline via `scitt_cose.verify_receipt`.
    pub fn authority_pubkey(&self) -> Result<AuthorityPubkey, AnchorError> {
        let url = format!(
            "{}/anchor/authority-pubkey",
            self.base_url.trim_end_matches('/')
        );
        json_response(self.agent.get(&url).call())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthorityPubkey {
    pub pubkey_hex: String,
    pub key_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A server that answers every request with `response` (raw HTTP) and
    /// counts the requests it got.
    fn serve(response: Vec<u8>) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0; length];
                let _ = std::io::Read::read_exact(&mut reader, &mut body);
                let _ = stream.write_all(&response);
            }
        });
        (url, hits)
    }

    fn json_ok(body: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    #[test]
    fn a_redirect_is_not_followed() {
        let (elsewhere, elsewhere_hits) = serve(json_ok(br#"{"pubkey_hex":"00","key_id":"k"}"#));
        let (url, hits) = serve(
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {elsewhere}/anchor/authority-pubkey\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
        );
        let client = AnchorClient::new(&url);
        match client.authority_pubkey() {
            Err(AnchorError::Status { status: 302, .. }) => {}
            other => panic!("expected the 302 as an error, got {other:?}"),
        }
        match client.check_inclusion(&"0".repeat(64)) {
            Err(AnchorError::Status { status: 302, .. }) => {}
            other => panic!("expected the 302 as an error, got {other:?}"),
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            elsewhere_hits.load(Ordering::SeqCst),
            0,
            "the redirect target was contacted"
        );
    }

    #[test]
    fn a_response_body_is_capped() {
        // A JSON string padded past the cap: valid JSON, refused for its size.
        let mut big = br#"{"pubkey_hex":""#.to_vec();
        big.extend(std::iter::repeat_n(b'0', MAX_RESPONSE_BYTES as usize));
        big.extend_from_slice(br#"","key_id":"k"}"#);
        let (url, _) = serve(json_ok(&big));
        match AnchorClient::new(&url).authority_pubkey() {
            Err(AnchorError::TooLarge(cap)) => assert_eq!(cap, MAX_RESPONSE_BYTES),
            other => panic!("expected TooLarge, got {other:?}"),
        }
        // Just under the cap is read.
        let mut fits = br#"{"pubkey_hex":""#.to_vec();
        fits.extend(std::iter::repeat_n(b'0', 1000));
        fits.extend_from_slice(br#"","key_id":"k"}"#);
        let (url, _) = serve(json_ok(&fits));
        let key = AnchorClient::new(&url).authority_pubkey().unwrap();
        assert_eq!(key.pubkey_hex.len(), 1000);
        // An error body is capped too, and truncated in the error.
        let mut err = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            10_000
        )
        .into_bytes();
        err.extend(std::iter::repeat_n(b'x', 10_000));
        let (url, _) = serve(err);
        match AnchorClient::new(&url).authority_pubkey() {
            Err(AnchorError::Status { status: 500, body }) => {
                assert_eq!(body.len(), ERROR_BODY_CHARS)
            }
            other => panic!("expected a 500, got {other:?}"),
        }
    }

    /// Each request a recording server got: its head and its body.
    type Seen = Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

    /// A server that answers every request, recording each request's head and body.
    fn serve_recording(response: Vec<u8>) -> (String, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                let mut length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap_or(0);
                    }
                    head.push_str(&line);
                }
                let mut body = vec![0; length];
                let _ = std::io::Read::read_exact(&mut reader, &mut body);
                record.lock().unwrap().push((head, body));
                let _ = stream.write_all(&response);
            }
        });
        (url, seen)
    }

    #[test]
    fn post_digest_sends_the_json_body_and_reads_the_receipt() {
        let receipt = br#"{"receipt_b64":"AA","entry_hash":"h","leaf_index":1,"tree_size":2}"#;
        let (url, seen) = serve_recording(json_ok(receipt));
        let id = "a".repeat(64);
        let got = AnchorClient::new(&url).post_digest(&id).unwrap();
        assert_eq!((got.leaf_index, got.tree_size), (1, 2));
        let seen = seen.lock().unwrap();
        let (head, body) = &seen[0];
        assert!(head.starts_with("POST /v1/digest HTTP/1.1"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("content-type: application/json"),
            "{head}"
        );
        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(sent, serde_json::json!({ "capsule_id": id }));
    }

    #[test]
    fn a_404_on_check_inclusion_is_none_and_other_statuses_keep_their_body() {
        let not_found =
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope"
                .to_vec();
        let (url, _) = serve(not_found);
        assert!(AnchorClient::new(&url)
            .check_inclusion(&"0".repeat(64))
            .unwrap()
            .is_none());
        let teapot =
            b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntea!"
                .to_vec();
        let (url, _) = serve(teapot);
        match AnchorClient::new(&url).check_inclusion(&"0".repeat(64)) {
            Err(AnchorError::Status { status: 418, body }) => assert_eq!(body, "tea!"),
            other => panic!("expected the 418 with its body, got {other:?}"),
        }
    }

    #[test]
    fn the_agent_ignores_proxy_environment_and_follows_no_redirect() {
        let cfg = AnchorClient::new("http://127.0.0.1:1")
            .agent
            .config()
            .clone();
        assert!(cfg.proxy().is_none(), "an environment proxy would be used");
        assert_eq!(cfg.max_redirects(), 0);
        assert!(!cfg.http_status_as_error());
        assert_eq!(cfg.timeouts().global, Some(Duration::from_secs(10)));
    }

    /// A local HTTPS server under a certificate authority this test makes.
    mod tls {
        use super::*;
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair, SanType,
        };
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        struct Ca {
            der: CertificateDer<'static>,
            issuer: rcgen::Issuer<'static, KeyPair>,
        }

        fn ca(name: &str) -> Ca {
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name = DistinguishedName::new();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            let key = KeyPair::generate().unwrap();
            let der = params.self_signed(&key).unwrap().der().clone();
            Ca {
                der,
                issuer: rcgen::Issuer::new(params, key),
            }
        }

        /// A leaf for `san` signed by `ca`.
        fn leaf(ca: &Ca, san: SanType) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.subject_alt_names = vec![san];
            let key = KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &ca.issuer).unwrap();
            (
                cert.der().clone(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
        }

        /// Serves the JSON key on every TLS connection that completes its
        /// handshake; returns the `https://` URL.
        fn serve_tls(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> String {
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
            let config = Arc::new(config);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("https://{}", listener.local_addr().unwrap());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    let conn = rustls::ServerConnection::new(config.clone()).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, stream);
                    // A failed handshake (a refusing client) just ends here.
                    let mut reader = BufReader::new(&mut tls);
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) if line == "\r\n" => break,
                            Ok(_) => {}
                        }
                    }
                    let _ = tls.write_all(&json_ok(br#"{"pubkey_hex":"00","key_id":"k"}"#));
                    let _ = tls.flush();
                }
            });
            url
        }

        fn root_of(ca: &Ca) -> ureq::tls::Certificate<'static> {
            ureq::tls::Certificate::from_der(&ca.der).to_owned()
        }

        fn loopback() -> SanType {
            SanType::IpAddress("127.0.0.1".parse().unwrap())
        }

        /// A refusal must come from the check the test is about (rustls'
        /// own wording), not from a connection that never got that far.
        fn assert_refused_because(result: Result<AuthorityPubkey, AnchorError>, reason: &str) {
            match result {
                Err(AnchorError::Transport(msg)) => {
                    assert!(msg.contains(reason), "refused for another reason: {msg}")
                }
                other => panic!("expected a refused certificate ({reason}), got {other:?}"),
            }
        }

        #[test]
        fn a_certificate_from_the_trusted_root_is_accepted() {
            let root = ca("trusted test root");
            let (cert, key) = leaf(&root, loopback());
            let url = serve_tls(cert, key);
            let client = AnchorClient::with_root_certs(&url, &[root_of(&root)]);
            let got = client.authority_pubkey().unwrap();
            assert_eq!(got.key_id, "k");
        }

        #[test]
        fn a_certificate_from_an_untrusted_root_is_refused() {
            let trusted = ca("trusted test root");
            let other = ca("some other root");
            let (cert, key) = leaf(&other, loopback());
            let url = serve_tls(cert, key);
            let client = AnchorClient::with_root_certs(&url, &[root_of(&trusted)]);
            assert_refused_because(client.authority_pubkey(), "UnknownIssuer");
        }

        #[test]
        fn a_trusted_certificate_for_another_host_is_refused() {
            let root = ca("trusted test root");
            let (cert, key) = leaf(&root, SanType::IpAddress("127.0.0.2".parse().unwrap()));
            let url = serve_tls(cert, key);
            let client = AnchorClient::with_root_certs(&url, &[root_of(&root)]);
            assert_refused_because(client.authority_pubkey(), "not valid for name");
        }

        #[test]
        fn the_default_client_trusts_only_the_public_roots() {
            let root = ca("not a public root");
            let (cert, key) = leaf(&root, loopback());
            let url = serve_tls(cert, key);
            assert_refused_because(AnchorClient::new(&url).authority_pubkey(), "UnknownIssuer");
        }
    }
}
