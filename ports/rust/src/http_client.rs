//! Optional concrete HTTPS transport. Never follows redirects, accepts plaintext,
//! disables certificate verification, or logs bearer-capability request URLs.
use crate::transport::{read_bounded_response_until, HttpRequest, HttpResponse, HttpTransport};
use crate::{Error, Result};
use reqwest::blocking::Client;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Rustls-backed HTTPS-only transport. Environmental HTTP proxies are deliberately
/// disabled: forwarding mailbox capabilities to an unexpected proxy changes trust.
/// No automatic retries: callers must retain the same message ID across attempts.
pub struct HttpsTransport {
    client: Client,
    timeout: Duration,
}
impl std::fmt::Debug for HttpsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpsTransport { HTTPS-only, redirects-disabled }")
    }
}
impl HttpsTransport {
    pub fn new(timeout: Duration) -> Result<Self> {
        if timeout.is_zero() || timeout > Duration::from_secs(300) {
            return Err(Error("invalid_timeout".into()));
        }
        let client = secure_builder(timeout)
            .build()
            .map_err(|_| Error("http_client_initialization_failed".into()))?;
        Ok(Self { client, timeout })
    }
}
fn secure_builder(timeout: Duration) -> reqwest::blocking::ClientBuilder {
    Client::builder()
        .https_only(true)
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(timeout.min(Duration::from_secs(30)))
        .timeout(timeout)
}
impl HttpTransport for HttpsTransport {
    fn execute(&mut self, request: HttpRequest, max_body_bytes: usize) -> Result<HttpResponse> {
        // Validate before entering the network library; never return reqwest's
        // display error, which may contain the secret mailbox URL.
        let url = url::Url::parse(&request.url).map_err(|_| Error("invalid_request_url".into()))?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(Error("https_required".into()));
        }
        if !matches!(request.method, "GET" | "POST") {
            return Err(Error("unsupported_http_method".into()));
        }
        // Defense against accidental callers bypassing RelayClient's derived bound.
        if max_body_bytes == 0 || max_body_bytes > crate::transport::list_response_limit(500) {
            return Err(Error("invalid_response_limit".into()));
        }
        let method = if request.method == "GET" {
            reqwest::Method::GET
        } else {
            reqwest::Method::POST
        };
        // One wall-clock deadline for the whole exchange: connect, TLS, request,
        // response headers and every body read. It starts before anything is sent.
        //
        // reqwest 0.12's blocking `ClientBuilder::timeout` is applied per wait
        // (headers, then each body read separately), so on its own a slow server
        // could stretch an exchange to about twice the configured timeout. A
        // per-REQUEST `RequestBuilder::timeout` is different: the blocking client
        // forwards it to the async request as its total timeout, which covers
        // connecting through the end of the body (the async body is wrapped in a
        // total-timeout body). Giving the request only the budget left before the
        // deadline therefore makes the deadline a hard bound without a watchdog
        // thread; `read_bounded_response_until` then reports any read that ends
        // at or after it as `response_timeout`.
        let deadline = Instant::now() + self.timeout;
        let mut builder = self.client.request(method, url);
        for (name, value) in request.headers {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| Error("invalid_http_header".into()))?;
            let value = reqwest::header::HeaderValue::from_str(&value)
                .map_err(|_| Error("invalid_http_header".into()))?;
            builder = builder.header(name, value);
        }
        let response = builder
            .timeout(deadline.saturating_duration_since(Instant::now()))
            .body(request.body)
            .send()
            .map_err(|error| {
                // A deadline that expires before the headers arrive (connect,
                // TLS, request or waiting for the status line) is the same
                // failure as one that expires mid-body: `response_timeout`.
                // Every other transport failure stays `https_request_failed`.
                // Only the classification is kept; reqwest's error, which can
                // name the mailbox URL, is dropped here.
                let code = if error.is_timeout() {
                    "response_timeout"
                } else {
                    "https_request_failed"
                };
                Error(code.into())
            })?;
        let status = response.status().as_u16();
        let mut headers = BTreeMap::new();
        // Only the protocol-consumed header is retained. Never copy cookies,
        // reflected URLs, authentication material, or unbounded extension headers.
        if let Some(value) = response.headers().get(reqwest::header::RETRY_AFTER) {
            if let Ok(s) = value.to_str() {
                if s.len() <= 128 {
                    headers.insert("retry-after".into(), s.into());
                }
            }
        }
        read_bounded_response_until(status, headers, response, max_body_bytes, Some(deadline))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::read_bounded_response;
    #[test]
    fn invalid_timeout_is_local_error() {
        assert!(HttpsTransport::new(Duration::ZERO).is_err());
        assert!(HttpsTransport::new(Duration::from_secs(301)).is_err());
    }
    #[test]
    fn plaintext_and_credential_urls_never_reach_network() {
        let mut client = HttpsTransport::new(Duration::from_secs(1)).unwrap();
        for url in [
            "http://127.0.0.1:9/pair/secret/messages",
            "http://localhost:9/",
            "https://user:password@example.invalid/",
            "https://example.invalid/#secret",
        ] {
            let request = HttpRequest {
                method: "GET",
                url: url.into(),
                headers: BTreeMap::new(),
                body: vec![],
            };
            let error = client.execute(request, 4096).unwrap_err();
            assert_eq!(error.0, "https_required");
            assert!(!error.to_string().contains("secret"));
        }
    }
    #[test]
    fn redirect_is_not_a_success_or_an_instruction_to_reissue() {
        // RelayClient accepts only its specified 200/201 statuses. The adapter's
        // production constructor additionally pins Policy::none at creation.
        let response = read_bounded_response(
            302,
            BTreeMap::new(),
            std::io::Cursor::new(Vec::<u8>::new()),
            4096,
        )
        .unwrap();
        let error = crate::transport::classify_error(response.status, Some(&response.body), None);
        assert_eq!(error.status, 302);
        assert_eq!(error.code, "undecodable");
    }
}

#[cfg(test)]
mod local_tls_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::thread::JoinHandle;

    struct Fixture {
        address: SocketAddr,
        der: Vec<u8>,
        thread: JoinHandle<()>,
    }
    fn server(response: Vec<u8>) -> Fixture {
        drip_server(response, Vec::new(), Duration::ZERO)
    }
    /// Writes `head`, then `drip` one byte at a time with `interval` between bytes.
    fn drip_server(response: Vec<u8>, drip: Vec<u8>, interval: Duration) -> Fixture {
        scheduled_server(response, drip.into_iter().map(|b| (interval, b)).collect())
    }
    /// Writes `head`, then each byte of `schedule` after its own pause.
    fn scheduled_server(response: Vec<u8>, schedule: Vec<(Duration, u8)>) -> Fixture {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = generated.cert.der().to_vec();
        let private =
            rustls::pki_types::PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![generated.cert.der().clone()], private.into())
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, tcp);
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                match stream.read(&mut byte) {
                    Ok(1) => request.push(byte[0]),
                    _ => return,
                }
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
                if request.len() > 8192 {
                    return;
                }
            }
            let _ = stream.write_all(&response);
            let _ = stream.flush();
            for (pause, byte) in schedule {
                std::thread::sleep(pause);
                if stream.write_all(&[byte]).is_err() || stream.flush().is_err() {
                    return;
                }
            }
        });
        Fixture {
            address,
            der,
            thread,
        }
    }
    fn transport(f: &Fixture, trust: bool) -> HttpsTransport {
        transport_with_timeout(f, trust, Duration::from_secs(3))
    }
    fn transport_with_timeout(f: &Fixture, trust: bool, timeout: Duration) -> HttpsTransport {
        let mut builder = secure_builder(timeout).resolve("localhost", f.address);
        if trust {
            builder = builder.add_root_certificate(reqwest::Certificate::from_der(&f.der).unwrap());
        }
        HttpsTransport {
            client: builder.build().unwrap(),
            timeout,
        }
    }
    fn request(f: &Fixture) -> HttpRequest {
        HttpRequest {
            method: "GET",
            url: format!(
                "https://localhost:{}/pair/secret/messages",
                f.address.port()
            ),
            headers: BTreeMap::new(),
            body: vec![],
        }
    }
    #[test]
    fn real_tls_redirect_is_not_followed() {
        let fixture=server(b"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/stolen-capability\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        let mut client = transport(&fixture, true);
        let response = client.execute(request(&fixture), 4096).unwrap();
        assert_eq!(response.status, 302);
        assert!(response.headers.is_empty());
        fixture.thread.join().unwrap();
    }
    #[test]
    fn real_tls_untrusted_certificate_is_refused() {
        let fixture = server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec());
        let mut client = transport(&fixture, false);
        let error = client.execute(request(&fixture), 4096).unwrap_err();
        assert_eq!(error.0, "https_request_failed");
        assert!(!error.to_string().contains("secret"));
        fixture.thread.join().unwrap();
    }
    #[test]
    fn real_tls_body_is_streamed_with_bound_and_backoff_preserved() {
        let mut response=b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 27\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n".to_vec();
        response.extend(vec![b'x'; 100_000]);
        let fixture = server(response);
        let mut client = transport(&fixture, true);
        let response = client.execute(request(&fixture), 4096).unwrap();
        assert_eq!(response.body.len(), 4097);
        let error = crate::transport::classify_error(
            response.status,
            Some(&response.body),
            response.headers.get("retry-after").map(String::as_str),
        );
        assert_eq!(error.code, "rate_limited");
        assert_eq!(error.retry_after_seconds, Some(27));
        fixture.thread.join().unwrap();
    }
    #[test]
    fn real_tls_slow_drip_body_hits_the_total_deadline() {
        // 40 bytes, one every 150 ms: every single read is far inside the 3 s
        // per-read timeout, but the whole body would take 6 s.
        let fixture = drip_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\n".to_vec(),
            vec![b'x'; 40],
            Duration::from_millis(150),
        );
        let mut client = transport(&fixture, true);
        let started = Instant::now();
        let error = client.execute(request(&fixture), 4096).unwrap_err();
        assert_eq!(error.0, "response_timeout");
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(client);
        fixture.thread.join().unwrap();
    }
    #[test]
    fn real_tls_exchange_ends_at_the_deadline_not_one_read_timeout_later() {
        // Timeout 1 s. The first body byte arrives at 0.9 s, the second not before
        // 2.9 s. A per-read timeout alone starts a fresh 1 s wait at 0.9 s and gives
        // up near 1.9 s; the hard total bound ends the exchange near 1 s.
        let fixture = scheduled_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n".to_vec(),
            vec![
                (Duration::from_millis(900), b'x'),
                (Duration::from_millis(2000), b'x'),
            ],
        );
        let mut client = transport_with_timeout(&fixture, true, Duration::from_secs(1));
        let started = Instant::now();
        let error = client.execute(request(&fixture), 4096).unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(error.0, "response_timeout");
        assert!(elapsed < Duration::from_millis(1700), "took {elapsed:?}");
        drop(client);
        fixture.thread.join().unwrap();
    }
    #[test]
    fn real_tls_headers_that_arrive_after_the_deadline_are_a_response_timeout() {
        // Timeout 1 s. The server completes TLS and reads the request, then sends
        // nothing until 2 s: the request itself times out before any header, which
        // is a timeout like any other, not a generic request failure.
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let schedule = head
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let pause = if i == 0 {
                    Duration::from_millis(2000)
                } else {
                    Duration::ZERO
                };
                (pause, *b)
            })
            .collect();
        let fixture = scheduled_server(Vec::new(), schedule);
        let mut client = transport_with_timeout(&fixture, true, Duration::from_secs(1));
        let started = Instant::now();
        let error = client.execute(request(&fixture), 4096).unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(error.0, "response_timeout");
        assert!(!error.to_string().contains("secret"));
        assert!(elapsed < Duration::from_millis(1700), "took {elapsed:?}");
        drop(client);
        fixture.thread.join().unwrap();
    }
}
