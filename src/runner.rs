//! The HTTP runner (SimpleRunner): request preparation, execution, response
//! decoding, preflight / postflight chains and variable extraction.

use crate::config::{Config, PreflightConfig, VarExtract};
use crate::net::{BoxError, Connector, ConnectorOptions};
use crate::request::{InputMap, Request, Response};
use crate::util::{self, canonical_header_key, go_quote};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub const MAX_DOWNLOAD_SIZE: usize = 5_242_880;

#[derive(Debug, Clone)]
pub struct ExecError {
    pub msg: String,
    pub timeout: bool,
    /// the connection dropped under us; safe to resend an idempotent request
    pub retry: bool,
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

fn err(msg: impl Into<String>) -> ExecError {
    ExecError { msg: msg.into(), timeout: false, retry: false }
}

/// Transport-level retry policy (mirrors Go's http.Transport, which silently
/// re-sends replayable idempotent requests when a kept-alive connection dies).
const TRANSPORT_RETRIES: u32 = 3;

fn is_idempotent(r: &http::Request<Full<Bytes>>) -> bool {
    matches!(*r.method(), http::Method::GET | http::Method::HEAD | http::Method::OPTIONS | http::Method::TRACE)
        || r.headers().contains_key("idempotency-key")
        || r.headers().contains_key("x-idempotency-key")
}

fn clone_req(r: &http::Request<Full<Bytes>>) -> http::Request<Full<Bytes>> {
    let mut c = http::Request::new(r.body().clone());
    *c.method_mut() = r.method().clone();
    *c.uri_mut() = r.uri().clone();
    *c.version_mut() = r.version();
    *c.headers_mut() = r.headers().clone();
    c
}

fn io_kind_retryable(k: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::*;
    matches!(k, ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof)
}

/// A dropped kept-alive connection - never a dial failure (so a dead target
/// still fails fast), a timeout or a user cancel.
fn client_err_retryable(e: &hyper_util::client::legacy::Error) -> bool {
    use std::error::Error;
    if e.is_connect() {
        return false;
    }
    let mut src: Option<&(dyn Error + 'static)> = e.source();
    while let Some(s) = src {
        if let Some(h) = s.downcast_ref::<hyper::Error>() {
            if h.is_incomplete_message() || h.is_closed() || h.is_canceled() {
                return true;
            }
        }
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            if io_kind_retryable(io.kind()) {
                return true;
            }
        }
        src = s.source();
    }
    false
}

fn body_err_retryable(e: &hyper::Error) -> bool {
    use std::error::Error;
    if e.is_incomplete_message() || e.is_closed() || e.is_canceled() {
        return true;
    }
    let mut src = e.source();
    while let Some(s) = src {
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            if io_kind_retryable(io.kind()) {
                return true;
            }
        }
        src = s.source();
    }
    false
}

type RateFn = Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

pub struct SimpleRunner {
    conf: Arc<Config>,
    client: Client<Connector, Full<Bytes>>,
    cancel: CancellationToken,
    lanes: Mutex<Vec<HashMap<String, String>>>,
    auto_pins: Mutex<HashMap<(bool, usize, usize), String>>,
    pub rate_limit: OnceLock<RateFn>,
    timeout: Duration,
}

/// Characters that may not appear raw in an http request-target. Everything
/// else is passed through untouched (no dot-segment normalisation, no
/// re-encoding of existing escapes), matching what Go's net/http puts on the
/// wire for a URL that parses.
fn needs_escape(c: u8) -> bool {
    c <= 0x20 || c >= 0x7f || matches!(c, b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}')
}

pub fn build_uri(url: &str, raw: bool) -> Result<http::Uri, String> {
    let url = if raw { url } else { url.split('#').next().unwrap_or(url) };
    let s = if raw || !url.bytes().any(needs_escape) {
        std::borrow::Cow::Borrowed(url)
    } else {
        // keep scheme://authority untouched, escape the rest
        let split_at = url.find("://").map(|i| i + 3).map(|i| url[i..].find('/').map(|j| i + j).unwrap_or(url.len())).unwrap_or(0);
        let mut out = String::with_capacity(url.len() + 16);
        out.push_str(&url[..split_at]);
        for &c in url[split_at..].as_bytes() {
            if needs_escape(c) {
                out.push_str(&format!("%{:02X}", c));
            } else {
                out.push(c as char);
            }
        }
        std::borrow::Cow::Owned(out)
    };
    let uri: http::Uri = s.parse().map_err(|e| format!("parse {}: {}", go_quote(url), e))?;
    match uri.scheme_str() {
        Some("http") | Some("https") => {}
        Some(other) => return Err(format!("unsupported protocol scheme {}", go_quote(other))),
        None => return Err("unsupported protocol scheme \"\"".to_string()),
    }
    if uri.host().map(|h| h.is_empty()).unwrap_or(true) {
        return Err("http: no Host in request URL".into());
    }
    Ok(uri)
}

fn method_title(m: &str) -> String {
    let mut c = m.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + &c.as_str().to_lowercase(),
        None => String::new(),
    }
}

struct WireResponse {
    status: u16,
    reason: String,
    version: http::Version,
    headers: BTreeMap<String, Vec<String>>,
    header_order: Vec<(String, String)>,
    body: Vec<u8>,
    body_truncated: bool,
    declared_len: Option<i64>,
    auto_gzip: bool,
    ttfb: Duration,
    body_skipped: bool,
}

impl SimpleRunner {
    pub fn new(conf: Arc<Config>, replay: bool, cancel: CancellationToken) -> SimpleRunner {
        let proxy = if replay { conf.replay_proxy_url.clone() } else { conf.proxy_url.clone() };
        let timeout = Duration::from_secs(conf.timeout.max(1) as u64);
        let connector = Connector::new(ConnectorOptions {
            proxy: &proxy,
            sni: &conf.sni,
            timeout,
            http2: conf.http2,
            client_cert: &conf.client_cert,
            client_key: &conf.client_key,
        });
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(500)
            .http1_title_case_headers(true)
            .build(connector);
        SimpleRunner {
            conf,
            client,
            cancel,
            lanes: Mutex::new(Vec::new()),
            auto_pins: Mutex::new(HashMap::new()),
            rate_limit: OnceLock::new(),
            timeout,
        }
    }

    pub fn prepare(&self, input: Arc<InputMap>, base: &Request) -> Request {
        let mut req = base.clone();
        for (kw, item) in input.iter() {
            if kw.is_empty() {
                continue;
            }
            let val = String::from_utf8_lossy(item);
            if req.method.contains(kw.as_str()) {
                req.method = req.method.replace(kw.as_str(), &val);
            }
            let touched = req.headers.iter().any(|(h, v)| h.contains(kw.as_str()) || v.contains(kw.as_str()));
            if touched {
                let old = std::mem::take(&mut req.headers);
                for (h, v) in old {
                    let nk = canonical_header_key(&h.replace(kw.as_str(), &val));
                    req.headers.insert(nk, v.replace(kw.as_str(), &val));
                }
            } else if req.headers.keys().any(|h| canonical_header_key(h) != *h) {
                // Go canonicalises every header key on every Prepare pass
                let old = std::mem::take(&mut req.headers);
                for (h, v) in old {
                    req.headers.insert(canonical_header_key(&h), v);
                }
            }
            if req.url.contains(kw.as_str()) {
                if std::str::from_utf8(item).is_err() || req.wire_url.is_some() {
                    let wire = req.wire_url.take().unwrap_or_else(|| req.url.clone());
                    req.wire_url = Some(wire.replace(kw.as_str(), &percent_invalid_utf8(item)));
                }
                req.url = req.url.replace(kw.as_str(), &val);
            }
            req.data = util::replace_bytes(&req.data, kw.as_bytes(), item);
        }
        req.input = input;
        req
    }

    fn wants_dump(&self) -> bool {
        !self.conf.output_directory.is_empty() || !self.conf.audit_log.is_empty()
    }

    /// Builds the outgoing http::Request in Go's header order: Host,
    /// User-Agent, the remaining headers sorted, then Accept-Encoding.
    fn build_http(
        &self,
        method: &str,
        url: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<(http::Request<Full<Bytes>>, String, bool), String> {
        let uri = build_uri(url, self.conf.raw)?;
        let m = http::Method::from_bytes(method.as_bytes()).map_err(|_| format!("net/http: invalid method {}", go_quote(method)))?;
        let host = headers.get("Host").cloned().unwrap_or_else(|| uri.authority().map(|a| a.to_string()).unwrap_or_default());
        let mut b = http::Request::builder().method(m.clone()).uri(uri);
        let hm = b.headers_mut().unwrap();
        let hv = |v: &str| http::HeaderValue::from_bytes(v.as_bytes()).map_err(|_| format!("net/http: invalid header field value for {}", go_quote(v)));
        hm.insert(http::header::HOST, hv(&host)?);
        if let Some(ua) = headers.get("User-Agent") {
            hm.insert(http::header::USER_AGENT, hv(ua)?);
        }
        for (k, v) in headers {
            if k == "Host" || k == "User-Agent" {
                continue;
            }
            let name = http::HeaderName::from_bytes(k.as_bytes()).map_err(|_| format!("net/http: invalid header field name {}", go_quote(k)))?;
            hm.insert(name, hv(v)?);
        }
        let mut auto_gzip = false;
        if !hm.contains_key(http::header::ACCEPT_ENCODING) && !hm.contains_key(http::header::RANGE) && m != http::Method::HEAD {
            hm.insert(http::header::ACCEPT_ENCODING, http::HeaderValue::from_static("gzip"));
            auto_gzip = true;
        }
        let req = b.body(Full::new(Bytes::copy_from_slice(body))).map_err(|e| e.to_string())?;
        Ok((req, host, auto_gzip))
    }

    fn dump_request(&self, method: &str, url: &str, headers: &BTreeMap<String, String>, body: &[u8], host: &str, auto_gzip: bool) -> String {
        let target = match build_uri(url, self.conf.raw) {
            Ok(u) => u.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into()),
            Err(_) => url.to_string(),
        };
        let mut s = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, target, host);
        if let Some(ua) = headers.get("User-Agent") {
            s.push_str(&format!("User-Agent: {}\r\n", ua));
        }
        if !body.is_empty() || !matches!(method, "GET" | "HEAD" | "DELETE" | "OPTIONS" | "TRACE" | "CONNECT") {
            s.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        for (k, v) in headers {
            if k != "Host" && k != "User-Agent" {
                s.push_str(&format!("{}: {}\r\n", k, v));
            }
        }
        if auto_gzip {
            s.push_str("Accept-Encoding: gzip\r\n");
        }
        s.push_str("\r\n");
        s.push_str(&String::from_utf8_lossy(body));
        s
    }

    /// Sends one request (following redirects when -r is set) and reads the
    /// body, all bounded by the request timeout and the cancellation token.
    async fn send(&self, mut http_req: http::Request<Full<Bytes>>, read_body: bool, auto_gzip: bool) -> Result<WireResponse, ExecError> {
        let fut = async {
            let mut redirects = 0;
            let follow = self.conf.follow_redirects;
            let body_bytes = if follow { http_req.body().clone() } else { Full::new(Bytes::new()) };
            let mut orig_host = if follow { http_req.uri().host().unwrap_or("").to_string() } else { String::new() };
            let mut attempts = 0u32;
            loop {
                let start = Instant::now();
                let method = http_req.method().clone();
                let uri = http_req.uri().clone();
                let saved_headers = if follow { http_req.headers().clone() } else { http::HeaderMap::new() };
                let retry_copy = (attempts < TRANSPORT_RETRIES && is_idempotent(&http_req)).then(|| clone_req(&http_req));
                let resp = match self.client.request(http_req).await {
                    Ok(r) => r,
                    Err(e) => match retry_copy {
                        Some(c) if client_err_retryable(&e) => {
                            attempts += 1;
                            crate::debuglog(&format!("transport retry {} after: {}", attempts, format_client_err(&method, &uri, &e)));
                            http_req = c;
                            continue;
                        }
                        _ => return Err(err(format_client_err(&method, &uri, &e))),
                    },
                };
                let ttfb = start.elapsed();
                let status = resp.status().as_u16();
                if follow && matches!(status, 301 | 302 | 303 | 307 | 308) {
                    if let Some(loc) = resp.headers().get(http::header::LOCATION).and_then(|v| v.to_str().ok()) {
                        redirects += 1;
                        if redirects > 10 {
                            return Err(err(format!("{} \"{}\": stopped after 10 redirects", method_title(method.as_str()), uri)));
                        }
                        let base = url::Url::parse(&uri.to_string()).map_err(|e| err(e.to_string()))?;
                        let next = base.join(loc).map_err(|e| err(format!("failed to parse Location header {}: {}", go_quote(loc), e)))?;
                        let next_uri: http::Uri = next.as_str().parse().map_err(|e: http::uri::InvalidUri| err(e.to_string()))?;
                        let (new_method, keep_body) = match status {
                            307 | 308 => (method.clone(), true),
                            _ if method == http::Method::HEAD => (method.clone(), false),
                            _ => (http::Method::GET, false),
                        };
                        let mut headers = saved_headers;
                        let new_host = next_uri.host().unwrap_or("").to_string();
                        if new_host != orig_host && !new_host.ends_with(&format!(".{}", orig_host)) {
                            headers.remove(http::header::AUTHORIZATION);
                            headers.remove(http::header::COOKIE);
                            headers.remove("www-authenticate");
                        }
                        if let Some(a) = next_uri.authority() {
                            headers.insert(http::header::HOST, http::HeaderValue::from_str(a.as_str()).unwrap_or(http::HeaderValue::from_static("")));
                        }
                        if !keep_body {
                            headers.remove(http::header::CONTENT_LENGTH);
                            headers.remove(http::header::CONTENT_TYPE);
                        }
                        orig_host = new_host;
                        let body = if keep_body { body_bytes.clone() } else { Full::new(Bytes::new()) };
                        let mut nr = http::Request::builder().method(new_method).uri(next_uri).body(body).map_err(|e| err(e.to_string()))?;
                        *nr.headers_mut() = headers;
                        drop(resp);
                        http_req = nr;
                        continue;
                    }
                }
                match self.read_response(resp, read_body, auto_gzip, ttfb).await {
                    Err(e) if e.retry && retry_copy.is_some() => {
                        attempts += 1;
                        crate::debuglog(&format!("transport retry {} after body error: {}", attempts, e.msg));
                        http_req = retry_copy.unwrap();
                        continue;
                    }
                    r => return r,
                }
            }
        };
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(err("context canceled")),
            r = tokio::time::timeout(self.timeout, fut) => match r {
                Ok(r) => r,
                Err(_) => Err(ExecError { msg: "net/http: request canceled (Client.Timeout exceeded while awaiting headers)".into(), timeout: true, retry: false }),
            }
        }
    }

    async fn read_response(
        &self,
        resp: http::Response<hyper::body::Incoming>,
        read_body: bool,
        auto_gzip: bool,
        ttfb: Duration,
    ) -> Result<WireResponse, ExecError> {
        let (parts, mut body) = resp.into_parts();
        let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut header_order = Vec::new();
        for (k, v) in parts.headers.iter() {
            let name = canonical_header_key(k.as_str());
            let val = String::from_utf8_lossy(v.as_bytes()).into_owned();
            header_order.push((name.clone(), val.clone()));
            headers.entry(name).or_default().push(val);
        }
        // Go's transport transparently gunzips when it added Accept-Encoding
        // itself, and then hides Content-Encoding / Content-Length.
        let transparently_gzip = auto_gzip
            && headers.get("Content-Encoding").and_then(|v| v.first()).map(|v| v.eq_ignore_ascii_case("gzip")).unwrap_or(false);
        if transparently_gzip {
            headers.remove("Content-Encoding");
            headers.remove("Content-Length");
            header_order.retain(|(k, _)| k != "Content-Encoding" && k != "Content-Length");
        }
        let declared_len = headers.get("Content-Length").and_then(|v| v.first()).and_then(|v| v.trim().parse::<i64>().ok());
        let mut out = WireResponse {
            status: parts.status.as_u16(),
            reason: parts.status.canonical_reason().unwrap_or("").to_string(),
            version: parts.version,
            headers,
            header_order,
            body: Vec::new(),
            body_truncated: false,
            declared_len,
            auto_gzip: transparently_gzip,
            ttfb,
            body_skipped: false,
        };
        if !read_body || declared_len.map(|l| l > MAX_DOWNLOAD_SIZE as i64).unwrap_or(false) {
            out.body_skipped = true;
            return Ok(out);
        }
        let limit = MAX_DOWNLOAD_SIZE + 1;
        let mut buf = Vec::with_capacity(declared_len.map(|l| (l.max(0) as usize).min(limit)).unwrap_or(1024));
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| ExecError { msg: format!("reading body: {}", e), timeout: false, retry: body_err_retryable(&e) })?;
            if let Ok(data) = frame.into_data() {
                let room = limit - buf.len();
                if data.len() >= room {
                    buf.extend_from_slice(&data[..room]);
                    out.body_truncated = true;
                    break;
                }
                buf.extend_from_slice(&data);
            }
        }
        out.body = buf;
        Ok(out)
    }

    pub async fn execute(&self, mut req: Request) -> Result<Response, (ExecError, Request)> {
        let target_host = util::host_of(&req.url);
        let applied = match self.run_preflights(&mut req).await {
            Ok(a) => a,
            Err(e) => return Err((e, req)),
        };
        if applied.as_ref().map(|a| !a.is_empty()).unwrap_or(false) {
            let h = util::host_of(&req.url);
            if h != target_host {
                return Err((
                    err(format!(
                        "preflight variable changed the request host from {} to {}; refusing to send (a captured value must not alter the target host)",
                        go_quote(&target_host),
                        go_quote(&h)
                    )),
                    req,
                ));
            }
        }
        let res = self.execute_main(&mut req).await;
        match res {
            Ok(mut resp) => {
                if !self.conf.postflights.is_empty() {
                    self.run_postflights(applied.unwrap_or_default()).await;
                }
                resp.request = req;
                Ok(resp)
            }
            Err(e) => Err((e, req)),
        }
    }

    async fn execute_main(&self, req: &mut Request) -> Result<Response, ExecError> {
        if !req.headers.contains_key("User-Agent") {
            req.headers.insert("User-Agent".into(), util::user_agent());
        }
        let wire_url = req.wire_url.clone().unwrap_or_else(|| req.url.clone());
        let (http_req, host, auto_gzip) = self.build_http(&req.method, &wire_url, &req.headers, &req.data).map_err(err)?;
        req.host = host.clone();
        let dump = self.wants_dump();
        if dump {
            req.raw = self.dump_request(&req.method, &req.url, &req.headers, &req.data, &host, auto_gzip);
        }
        let sent_at = chrono::Utc::now();
        let mut wire = self.send(http_req, !self.conf.ignore_body, auto_gzip).await?;
        req.timestamp = Some(sent_at);

        let encoding = if wire.auto_gzip {
            "gzip".to_string()
        } else {
            wire.headers.get("Content-Encoding").and_then(|v| v.first()).cloned().unwrap_or_default()
        };
        let mut resp = Response {
            status_code: wire.status as i64,
            content_type: wire.headers.get("Content-Type").and_then(|v| v.first()).cloned().unwrap_or_default(),
            headers: std::mem::take(&mut wire.headers),
            duration_ns: wire.ttfb.as_nanos() as i64,
            timestamp: Some(sent_at + chrono::Duration::from_std(wire.ttfb).unwrap_or_default()),
            ..Default::default()
        };
        if let Some(l) = wire.declared_len {
            resp.content_length = l;
            if l > MAX_DOWNLOAD_SIZE as i64 {
                resp.cancelled = true;
                return Ok(resp);
            }
        }
        if self.conf.ignore_body || wire.body_skipped {
            resp.cancelled = true;
            return Ok(resp);
        }
        if dump {
            let ver = match wire.version {
                http::Version::HTTP_2 => "HTTP/2.0",
                http::Version::HTTP_10 => "HTTP/1.0",
                _ => "HTTP/1.1",
            };
            let mut raw = format!("{} {} {}\r\n", ver, wire.status, wire.reason);
            for (k, v) in &wire.header_order {
                raw.push_str(&format!("{}: {}\r\n", k, v));
            }
            raw.push_str("\r\n");
            raw.push_str(&String::from_utf8_lossy(&wire.body));
            resp.raw = raw;
        }
        if wire.body_truncated {
            resp.raw.clear();
            resp.cancelled = true;
            return Ok(resp);
        }
        let body = decode_body(&encoding, wire.body);
        match body {
            Some(b) if b.len() > MAX_DOWNLOAD_SIZE => {
                resp.raw.clear();
                resp.cancelled = true;
                return Ok(resp);
            }
            Some(b) => {
                resp.content_length = b.len() as i64;
                resp.data = b;
            }
            None => {}
        }
        resp.content_words = util::count_byte(&resp.data, b' ') as i64 + 1;
        resp.content_lines = util::count_byte(&resp.data, b'\n') as i64 + 1;
        Ok(resp)
    }

    /// Raw dump of a prepared request (for -search).
    pub fn dump(&self, req: &mut Request) -> String {
        if !req.headers.contains_key("User-Agent") {
            req.headers.insert("User-Agent".into(), util::user_agent());
        }
        let host = req.headers.get("Host").cloned().unwrap_or_else(|| util::host_of(&req.url));
        req.host = host.clone();
        self.dump_request(&req.method, &req.url, &req.headers, &req.data, &host, true)
    }

    // ------------------------------------------------------------------
    // preflight / postflight
    // ------------------------------------------------------------------

    fn flight_authority(&self, path: &str, host: &str) -> (String, String) {
        if path.starts_with("http") {
            let p = util::split_url(path);
            return (p.scheme.to_string(), p.host.to_string());
        }
        let t = util::split_url(&self.conf.url);
        let mut scheme = "https".to_string();
        let mut host = host.to_string();
        if !t.scheme.is_empty() {
            scheme = t.scheme.to_string();
            if host.is_empty() {
                host = t.host.to_string();
            }
        }
        (scheme, host)
    }

    fn host_has_keyword(&self, host: &str) -> Option<String> {
        self.conf
            .input_providers
            .iter()
            .find(|ip| !ip.keyword.is_empty() && host.contains(ip.keyword.as_str()))
            .map(|ip| ip.keyword.clone())
    }

    fn parse_flight_request(
        &self,
        filename: &str,
        vars: &HashMap<String, String>,
    ) -> Result<(String, String, BTreeMap<String, String>, Vec<u8>, String), String> {
        let content = std::fs::read(filename).map_err(|e| format!("preflight: could not open {}: {}", go_quote(filename), e))?;
        let (first, mut rest) = match content.iter().position(|&c| c == b'\n') {
            Some(i) => (&content[..i], &content[i + 1..]),
            None => (&content[..], &content[content.len()..]),
        };
        let first = String::from_utf8_lossy(first);
        let parts: Vec<&str> = first.trim().splitn(3, ' ').collect();
        if parts.len() < 2 {
            return Err(format!("preflight: malformed request line in {}", go_quote(filename)));
        }
        let (mut method, mut path) = (parts[0].to_string(), parts[1].to_string());
        let mut headers: BTreeMap<String, String> = self.conf.headers.clone();
        let mut host = String::new();
        loop {
            let (line, next) = match rest.iter().position(|&c| c == b'\n') {
                Some(i) => (&rest[..i], &rest[i + 1..]),
                None => (rest, &rest[rest.len()..]),
            };
            let eof = next.is_empty() && !rest.contains(&b'\n');
            rest = next;
            let line = String::from_utf8_lossy(line);
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let (k, v) = (k.trim(), v.trim());
                if k.eq_ignore_ascii_case("content-length") {
                } else if k.eq_ignore_ascii_case("host") {
                    host = v.to_string();
                } else {
                    headers.insert(canonical_header_key(k), v.to_string());
                }
            }
            if eof {
                break;
            }
        }
        let mut body = rest.to_vec();
        while matches!(body.last(), Some(b'\r') | Some(b'\n')) {
            body.pop();
        }
        let (auth_scheme, auth_host) = self.flight_authority(&path, &host);
        if !vars.is_empty() {
            let rep = VarsReplacer::new(vars);
            method = rep.replace(&method);
            path = rep.replace(&path);
            body = rep.replace_bytes(&body);
            host = rep.replace(&host);
            for v in headers.values_mut() {
                *v = rep.replace(v);
            }
        }
        if !vars.is_empty() && !self.conf.preflight_anyhost {
            let (gs, gh) = self.flight_authority(&path, &host);
            if gs != auth_scheme || gh != auth_host {
                return Err(format!(
                    "preflight {}: a captured variable changed the request destination from {}://{} to {}://{}; captured values come from the scanned target, so this is refused. Pass -preflight-anyhost if the target is meant to choose the destination",
                    go_quote(filename), auth_scheme, auth_host, gs, gh
                ));
            }
        }
        let raw_url = if path.starts_with("http") {
            path.clone()
        } else {
            let t = util::split_url(&self.conf.url);
            let mut scheme = "https".to_string();
            if !t.scheme.is_empty() {
                scheme = t.scheme.to_string();
                if host.is_empty() {
                    host = t.host.to_string();
                }
            }
            if let Some(kw) = self.host_has_keyword(&host) {
                return Err(format!(
                    "preflight {}: derived target host {} still contains fuzz keyword {}; give the preflight file an absolute URL or a Host header",
                    go_quote(filename), go_quote(&host), go_quote(&kw)
                ));
            }
            format!("{}://{}{}", scheme, host, path)
        };
        if !host.is_empty() {
            headers.insert("Host".into(), host);
        }
        if !headers.contains_key("User-Agent") {
            headers.insert("User-Agent".into(), util::user_agent());
        }
        Ok((method, raw_url, headers, body, filename.to_string()))
    }

    async fn run_chain(
        &self,
        post: bool,
        chain: &[PreflightConfig],
        inherit: HashMap<String, String>,
    ) -> Result<HashMap<String, String>, ExecError> {
        let mut vars = inherit;
        let ignore = self.conf.preflight_error == "ignore";
        for (fi, pf) in chain.iter().enumerate() {
            let (method, url, headers, body, _) = match self.parse_flight_request(&pf.request_file, &vars) {
                Ok(x) => x,
                Err(e) => {
                    if ignore {
                        crate::debuglog(&format!("preflight ignored error building request from {}: {}", go_quote(&pf.request_file), e));
                        return Ok(vars);
                    }
                    return Err(err(e));
                }
            };
            if let Some(rl) = self.rate_limit.get() {
                rl().await;
            }
            let wire = match self.build_http(&method, &url, &headers, &body) {
                Ok((r, _, gz)) => self.send(r, true, gz).await,
                Err(e) => Err(err(e)),
            };
            let wire = match wire {
                Ok(w) => w,
                Err(e) => {
                    if ignore {
                        crate::debuglog(&format!("preflight ignored error executing {}: {}", go_quote(&pf.request_file), e));
                        return Ok(vars);
                    }
                    return Err(err(format!("preflight: request {} failed: {}", go_quote(&pf.request_file), e)));
                }
            };
            let enc = if wire.auto_gzip { "gzip".into() } else { wire.headers.get("Content-Encoding").and_then(|v| v.first()).cloned().unwrap_or_default() };
            let resp_body = decode_body(&enc, wire.body).unwrap_or_default();
            for (vi, ve) in pf.vars.iter().enumerate() {
                match self.extract_var(post, fi, vi, ve, &resp_body, &wire.headers) {
                    Ok(val) => {
                        if val.contains(['\r', '\n', '\0']) {
                            if ignore {
                                continue;
                            }
                            return Err(err(format!(
                                "preflight: var {} captured from {} contains a control character; refusing to use it",
                                ve.name,
                                go_quote(&pf.request_file)
                            )));
                        }
                        crate::debuglog(&format!("preflight: extracted {} from {}", ve.name, go_quote(&pf.request_file)));
                        vars.insert(ve.name.clone(), val);
                    }
                    Err(e) => {
                        if ignore {
                            crate::debuglog(&e);
                            continue;
                        }
                        return Err(err(e));
                    }
                }
            }
        }
        Ok(vars)
    }

    fn extract_var(
        &self,
        post: bool,
        fi: usize,
        vi: usize,
        ve: &VarExtract,
        body: &[u8],
        headers: &BTreeMap<String, Vec<String>>,
    ) -> Result<String, String> {
        let file = if post { &self.conf.postflights[fi].request_file } else { &self.conf.preflights[fi].request_file };
        if !ve.source.is_empty() {
            let mut fr = crate::flight::FlightResponse::new(body, headers);
            let key = (post, fi, vi);
            let mut source = ve.source.clone();
            if source == crate::options::VAR_SOURCE_AUTO {
                if let Some(p) = self.auto_pins.lock().unwrap().get(&key) {
                    source = p.clone();
                }
            }
            if source != crate::options::VAR_SOURCE_AUTO {
                return fr
                    .lookup(&source, &ve.key)
                    .ok_or_else(|| format!("preflight: var {} not extracted from response of {}: [{}]{} not found", ve.name, go_quote(file), source, ve.key));
            }
            let mut picked: Option<(&str, String)> = None;
            for s in crate::options::VAR_SOURCES {
                if let Some(v) = fr.lookup(s, &ve.key) {
                    match &picked {
                        None => picked = Some((s, v)),
                        Some((ps, pv)) if *pv != v => {
                            return Err(format!(
                                "preflight: var {} not extracted from response of {}: {} is in both [{}] and [{}] with different values; pin one with {}:[{}]{}",
                                ve.name, go_quote(file), go_quote(&ve.key), ps, s, ve.name, ps, ve.key
                            ))
                        }
                        _ => {}
                    }
                }
            }
            let (ps, val) = picked.ok_or_else(|| {
                format!(
                    "preflight: var {} not extracted from response of {}: {} not found in any of form, meta, cookie or header",
                    ve.name, go_quote(file), go_quote(&ve.key)
                )
            })?;
            let mut pins = self.auto_pins.lock().unwrap();
            match pins.get(&key) {
                None => {
                    pins.insert(key, ps.to_string());
                    crate::debuglog(&format!("preflight: {} resolved to [{}]{}", ve.name, ps, ve.key));
                    Ok(val)
                }
                Some(p) if p != ps => {
                    let p = p.clone();
                    drop(pins);
                    fr.lookup(&p, &ve.key).ok_or_else(|| format!("[{}]{} not found", p, ve.key))
                }
                _ => Ok(val),
            }
        } else {
            let re = match &ve.compiled {
                Some(r) => r.clone(),
                None => regex::bytes::Regex::new(&ve.regex).map_err(|e| format!("preflight: invalid regex {} for var {}: {}", go_quote(&ve.regex), ve.name, e))?,
            };
            let cap = |hay: &[u8]| re.captures(hay).and_then(|c| c.get(1).map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned()));
            match cap(body).or_else(|| cap(&crate::flight::header_block(headers))) {
                Some(v) => Ok(v),
                None => Err(format!(
                    "preflight: regex {} did not capture var {} from the body or headers of the response of {}",
                    go_quote(&ve.regex), ve.name, go_quote(file)
                )),
            }
        }
    }

    fn apply_vars(req: &mut Request, vars: &HashMap<String, String>) {
        if vars.is_empty() {
            return;
        }
        let rep = VarsReplacer::new(vars);
        req.url = rep.replace(&req.url);
        if let Some(w) = req.wire_url.take() {
            req.wire_url = Some(rep.replace(&w));
        }
        req.data = rep.replace_bytes(&req.data);
        for v in req.headers.values_mut() {
            *v = rep.replace(v);
        }
    }

    async fn run_preflights(&self, req: &mut Request) -> Result<Option<HashMap<String, String>>, ExecError> {
        if self.conf.preflights.is_empty() {
            return Ok(None);
        }
        let applied = if self.conf.preflight_mode == "per-thread" {
            let lane = self.lanes.lock().unwrap().pop();
            let vars = match lane {
                Some(v) => v,
                None => self.run_chain(false, &self.conf.preflights, HashMap::new()).await?,
            };
            self.lanes.lock().unwrap().push(vars.clone());
            vars
        } else {
            self.run_chain(false, &self.conf.preflights, HashMap::new()).await?
        };
        Self::apply_vars(req, &applied);
        Ok(Some(applied))
    }

    async fn run_postflights(&self, seed: HashMap<String, String>) {
        if let Err(e) = self.run_chain(true, &self.conf.postflights, seed).await {
            crate::debuglog(&format!("postflight error (result still recorded): {}", e));
        }
    }
}

fn format_client_err(method: &http::Method, uri: &http::Uri, e: &hyper_util::client::legacy::Error) -> String {
    use std::error::Error;
    let mut msg = e.to_string();
    let mut src: Option<&dyn Error> = e.source();
    while let Some(s) = src {
        msg = s.to_string();
        src = s.source();
    }
    format!("{} \"{}\": {}", method_title(method.as_str()), uri, msg)
}

#[allow(dead_code)]
fn _assert_send(_: BoxError) {}

/// Decodes a response body per Content-Encoding, mirroring ffuf: unknown
/// encodings and decoder failures fall back to the raw bytes. Decompression is
/// bounded to MAX_DOWNLOAD_SIZE+1 bytes (decompression-bomb guard).
fn decode_body(encoding: &str, raw: Vec<u8>) -> Option<Vec<u8>> {
    let limit = (MAX_DOWNLOAD_SIZE + 1) as u64;
    let read_all = |r: &mut dyn Read| -> Option<Vec<u8>> {
        let mut out = Vec::new();
        match r.take(limit).read_to_end(&mut out) {
            Ok(_) => Some(out),
            Err(_) => None,
        }
    };
    match encoding {
        "gzip" => {
            let mut d = flate2::read::GzDecoder::new(&raw[..]);
            if d.header().is_none() && raw.len() >= 2 && raw[..2] != [0x1f, 0x8b] {
                return Some(raw);
            }
            match read_all(&mut d) {
                Some(v) => Some(v),
                None => Some(raw),
            }
        }
        "br" => read_all(&mut brotli::Decompressor::new(&raw[..], 4096)),
        "deflate" => read_all(&mut flate2::read::DeflateDecoder::new(&raw[..])),
        _ => Some(raw),
    }
}

/// Valid UTF-8 runs are kept; every byte of an invalid sequence becomes %XX,
/// which is what Go's URL escaping puts on the wire for raw payload bytes.
fn percent_invalid_utf8(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        out.push_str(chunk.valid());
        for &c in chunk.invalid() {
            out.push_str(&format!("%{:02X}", c));
        }
    }
    out
}

/// strings.Replacer over extracted vars: longest name first, single pass, so
/// replaced values are never rescanned.
pub struct VarsReplacer {
    pairs: Vec<(String, String)>,
}

impl VarsReplacer {
    pub fn new(vars: &HashMap<String, String>) -> VarsReplacer {
        let mut pairs: Vec<(String, String)> = vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(&b.0)));
        VarsReplacer { pairs }
    }

    /// Byte-level variant so non-UTF-8 request bodies survive untouched.
    pub fn replace_bytes(&self, b: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        'outer: while i < b.len() {
            for (k, v) in &self.pairs {
                if !k.is_empty() && b[i..].starts_with(k.as_bytes()) {
                    out.extend_from_slice(v.as_bytes());
                    i += k.len();
                    continue 'outer;
                }
            }
            out.push(b[i]);
            i += 1;
        }
        out
    }

    pub fn replace(&self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut i = 0;
        let b = s.as_bytes();
        'outer: while i < b.len() {
            for (k, v) in &self.pairs {
                if !k.is_empty() && b[i..].starts_with(k.as_bytes()) {
                    out.push_str(v);
                    i += k.len();
                    continue 'outer;
                }
            }
            let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_building_keeps_dot_segments() {
        let u = build_uri("http://h/a/../etc/passwd", false).unwrap();
        assert_eq!(u.path(), "/a/../etc/passwd");
        let u = build_uri("http://h/a b?x=<y>#frag", false).unwrap();
        assert_eq!(u.path_and_query().unwrap().as_str(), "/a%20b?x=%3Cy%3E");
        assert!(build_uri("ftp://h/x", false).is_err());
        assert!(build_uri("h/x", false).is_err());
    }

    #[test]
    fn replacer_longest_first() {
        let mut v = HashMap::new();
        v.insert("TOK".to_string(), "a".to_string());
        v.insert("TOKEN".to_string(), "TOK".to_string());
        let r = VarsReplacer::new(&v);
        assert_eq!(r.replace("x=TOKEN&y=TOK"), "x=TOK&y=a");
    }

    #[test]
    fn decode() {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"hello").unwrap();
        let gz = e.finish().unwrap();
        assert_eq!(decode_body("gzip", gz).unwrap(), b"hello");
        assert_eq!(decode_body("", b"x".to_vec()).unwrap(), b"x");
    }
}
