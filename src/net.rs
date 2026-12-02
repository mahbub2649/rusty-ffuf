//! Connection layer for the hyper client: TCP, TLS (rustls, verification
//! disabled like ffuf's InsecureSkipVerify), custom SNI, client certificates,
//! HTTP(S) CONNECT / absolute-form proxies, SOCKS5, and Go-style
//! proxy-from-environment.

use base64::Engine;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub struct Stream(Box<dyn Io>);

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.get_mut().0).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().0).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.get_mut().0).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

pub struct Conn {
    io: TokioIo<Stream>,
    proxied: bool,
    h2: bool,
}

impl Connection for Conn {
    fn connected(&self) -> Connected {
        let mut c = Connected::new().proxy(self.proxied);
        if self.h2 {
            c = c.negotiated_h2();
        }
        c
    }
}

impl hyper::rt::Read for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: hyper::rt::ReadBufCursor<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}
impl hyper::rt::Write for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Clone, Debug, PartialEq)]
enum ProxyKind {
    Http,
    Https,
    Socks5,
}

#[derive(Clone, Debug)]
struct ProxyCfg {
    kind: ProxyKind,
    host: String,
    port: u16,
    auth: Option<(String, String)>,
}

fn parse_proxy(s: &str) -> Option<ProxyCfg> {
    let p = crate::util::split_url(s);
    let (kind, default_port) = match p.scheme.to_ascii_lowercase().as_str() {
        "http" => (ProxyKind::Http, 80),
        "https" => (ProxyKind::Https, 443),
        "socks5" | "socks5h" => (ProxyKind::Socks5, 1080),
        "" => (ProxyKind::Http, 80),
        _ => return None,
    };
    // userinfo lives before the host in the raw string
    let after = s.split_once("://").map(|x| x.1).unwrap_or(s);
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    let (auth, hostport) = match authority.rfind('@') {
        Some(i) => {
            let ui = &authority[..i];
            let (u, pw) = ui.split_once(':').unwrap_or((ui, ""));
            (
                Some((crate::util::percent_decode(u), crate::util::percent_decode(pw))),
                &authority[i + 1..],
            )
        }
        None => (None, authority),
    };
    let (host, port) = split_host_port(hostport, default_port);
    if host.is_empty() {
        return None;
    }
    Some(ProxyCfg { kind, host, port, auth })
}

fn split_host_port(hp: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = hp.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let port = rest[end + 1..].strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default_port);
            return (host, port);
        }
    }
    match hp.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().unwrap_or(default_port)),
        _ => (hp.to_string(), default_port),
    }
}

#[derive(Clone)]
pub struct Connector {
    tls: Arc<rustls::ClientConfig>,
    explicit_proxy: Option<ProxyCfg>,
    use_env_proxy: bool,
    sni: Option<String>,
    timeout: Duration,
    h2: bool,
}

pub struct ConnectorOptions<'a> {
    pub proxy: &'a str,
    pub sni: &'a str,
    pub timeout: Duration,
    pub http2: bool,
    pub client_cert: &'a str,
    pub client_key: &'a str,
}

pub fn load_client_cert(cert: &str, key: &str) -> Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert).ok()?.filter_map(|c| c.ok()).collect();
    let key = PrivateKeyDer::from_pem_file(key).ok()?;
    if certs.is_empty() {
        return None;
    }
    Some((certs, key))
}

impl Connector {
    pub fn new(o: ConnectorOptions) -> Connector {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .expect("tls versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)));
        let mut cfg = match (!o.client_cert.is_empty() && !o.client_key.is_empty())
            .then(|| load_client_cert(o.client_cert, o.client_key))
            .flatten()
        {
            Some((certs, key)) => match builder.clone().with_client_auth_cert(certs, key) {
                Ok(c) => c,
                Err(_) => builder.with_no_client_auth(),
            },
            None => builder.with_no_client_auth(),
        };
        cfg.alpn_protocols = if o.http2 { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { vec![] };
        let explicit_proxy = if o.proxy.is_empty() { None } else { parse_proxy(o.proxy) };
        Connector {
            tls: Arc::new(cfg),
            use_env_proxy: o.proxy.is_empty(),
            explicit_proxy,
            sni: if o.sni.is_empty() { None } else { Some(o.sni.to_string()) },
            timeout: o.timeout,
            h2: o.http2,
        }
    }

    fn env_proxy(&self, https: bool, host: &str) -> Option<ProxyCfg> {
        if !self.use_env_proxy {
            return None;
        }
        let get = |names: &[&str]| names.iter().find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()));
        let val = if https { get(&["HTTPS_PROXY", "https_proxy"]) } else { get(&["HTTP_PROXY", "http_proxy"]) }?;
        // Go's ProxyFromEnvironment never proxies localhost / loopback
        let h = host.trim_start_matches('[').trim_end_matches(']');
        if h.eq_ignore_ascii_case("localhost") || h.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false) {
            return None;
        }
        if let Some(np) = get(&["NO_PROXY", "no_proxy"]) {
            for entry in np.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                if entry == "*" {
                    return None;
                }
                let e = entry.split(':').next().unwrap_or(entry).trim_start_matches('.');
                let e = e.trim_start_matches("*.");
                if h.eq_ignore_ascii_case(e) || h.to_ascii_lowercase().ends_with(&format!(".{}", e.to_ascii_lowercase())) {
                    return None;
                }
            }
        }
        let val = if val.contains("://") { val } else { format!("http://{}", val) };
        parse_proxy(&val)
    }

    async fn tcp(&self, host: &str, port: u16) -> Result<TcpStream, BoxError> {
        let addr = format!("{}:{}", host, port);
        let addr = if host.contains(':') && !host.starts_with('[') { format!("[{}]:{}", host, port) } else { addr };
        let dial = async {
            let mut last: Option<std::io::Error> = None;
            for sa in tokio::net::lookup_host(addr.as_str()).await? {
                let sock = if sa.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
                if sa.ip().is_loopback() {
                    fast_fail_loopback(&sock);
                }
                match sock.connect(sa).await {
                    Ok(s) => return Ok(s),
                    Err(e) => last = Some(e),
                }
            }
            Err(last.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such host")))
        };
        let s = tokio::time::timeout(self.timeout, dial)
            .await
            .map_err(|_| -> BoxError { Box::new(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("dial tcp {}: i/o timeout", addr))) })?
            .map_err(|e| -> BoxError { Box::new(std::io::Error::new(e.kind(), format!("dial tcp {}: {}", addr, e))) })?;
        let _ = s.set_nodelay(true);
        Ok(s)
    }

    async fn tls(&self, io: Stream, host: &str, alpn: bool) -> Result<(Stream, bool), BoxError> {
        let name = self.sni.clone().unwrap_or_else(|| host.trim_start_matches('[').trim_end_matches(']').to_string());
        let server_name = ServerName::try_from(name.clone())
            .map_err(|e| -> BoxError { format!("invalid TLS server name {}: {}", name, e).into() })?;
        let cfg = if alpn {
            self.tls.clone()
        } else {
            let mut c = (*self.tls).clone();
            c.alpn_protocols.clear();
            Arc::new(c)
        };
        let conn = tokio_rustls::TlsConnector::from(cfg);
        let s = tokio::time::timeout(self.timeout, conn.connect(server_name, io))
            .await
            .map_err(|_| -> BoxError { Box::new(std::io::Error::new(std::io::ErrorKind::TimedOut, "net/http: TLS handshake timeout")) })??;
        let h2 = s.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok((Stream(Box::new(s)), h2))
    }

    async fn connect(self, uri: http::Uri) -> Result<Conn, BoxError> {
        let https = uri.scheme_str() == Some("https");
        let host = uri.host().ok_or("missing host in URL")?.to_string();
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let proxy = self.explicit_proxy.clone().or_else(|| self.env_proxy(https, &host));
        let Some(proxy) = proxy else {
            let tcp = Stream(Box::new(self.tcp(&host, port).await?));
            if https {
                let (s, h2) = self.tls(tcp, &host, true).await?;
                return Ok(Conn { io: TokioIo::new(s), proxied: false, h2: h2 && self.h2 });
            }
            return Ok(Conn { io: TokioIo::new(tcp), proxied: false, h2: false });
        };
        let mut s = Stream(Box::new(self.tcp(&proxy.host, proxy.port).await?));
        match proxy.kind {
            ProxyKind::Socks5 => {
                socks5_connect(&mut s, &host, port, proxy.auth.as_ref()).await?;
            }
            ProxyKind::Http | ProxyKind::Https => {
                if proxy.kind == ProxyKind::Https {
                    s = self.tls_to_proxy(s, &proxy.host).await?;
                }
                if !https {
                    // plain-http target: send absolute-form requests to the proxy
                    return Ok(Conn { io: TokioIo::new(s), proxied: true, h2: false });
                }
                http_connect(&mut s, &host, port, proxy.auth.as_ref()).await?;
            }
        }
        if https {
            let (t, h2) = self.tls(s, &host, true).await?;
            return Ok(Conn { io: TokioIo::new(t), proxied: false, h2: h2 && self.h2 });
        }
        Ok(Conn { io: TokioIo::new(s), proxied: false, h2: false })
    }

    async fn tls_to_proxy(&self, s: Stream, host: &str) -> Result<Stream, BoxError> {
        let mut c = (*self.tls).clone();
        c.alpn_protocols.clear();
        let name = ServerName::try_from(host.to_string()).map_err(|e| -> BoxError { e.to_string().into() })?;
        let t = tokio_rustls::TlsConnector::from(Arc::new(c)).connect(name, s).await?;
        Ok(Stream(Box::new(t)))
    }
}

/// Windows retransmits a SYN that was answered with RST, so a dial to a
/// closed loopback port takes ~2s to fail. Go's net package sets
/// SIO_TCP_INITIAL_RTO with "no SYN retransmissions" for loopback targets
/// (net/fd_windows.go); we do the same. Remote targets keep the default so a
/// genuinely lost SYN is still retried.
#[cfg(windows)]
fn fast_fail_loopback(sock: &tokio::net::TcpSocket) {
    use std::os::windows::io::AsRawSocket;
    #[repr(C)]
    struct TcpInitialRtoParameters {
        rtt: u16,
        max_syn_retransmissions: u8,
    }
    const SIO_TCP_INITIAL_RTO: u32 = 0x8000_0000 | 0x1800_0000 | 17;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            code: u32,
            inbuf: *const std::ffi::c_void,
            inlen: u32,
            outbuf: *mut std::ffi::c_void,
            outlen: u32,
            returned: *mut u32,
            overlapped: *mut std::ffi::c_void,
            completion: *mut std::ffi::c_void,
        ) -> i32;
    }
    // 0xFE = TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS (Win10 1709+); 1 = oldest
    // supported minimum. Failure is harmless: it's purely an optimisation.
    for retrans in [0xFEu8, 1u8] {
        let p = TcpInitialRtoParameters { rtt: u16::MAX, max_syn_retransmissions: retrans };
        let mut out = 0u32;
        let rc = unsafe {
            WSAIoctl(
                sock.as_raw_socket() as usize,
                SIO_TCP_INITIAL_RTO,
                &p as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<TcpInitialRtoParameters>() as u32,
                std::ptr::null_mut(),
                0,
                &mut out,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == 0 {
            return;
        }
    }
}

#[cfg(not(windows))]
fn fast_fail_loopback(_: &tokio::net::TcpSocket) {}

async fn http_connect(s: &mut Stream, host: &str, port: u16, auth: Option<&(String, String)>) -> Result<(), BoxError> {
    let hp = if host.contains(':') { format!("[{}]:{}", host, port) } else { format!("{}:{}", host, port) };
    let mut req = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n", hp, hp);
    if let Some((u, p)) = auth {
        let tok = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", u, p));
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", tok));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = s.read(&mut b).await?;
        if n == 0 {
            return Err("proxy closed connection during CONNECT".into());
        }
        buf.push(b[0]);
        if buf.len() > 64 * 1024 {
            return Err("proxy CONNECT response too large".into());
        }
    }
    let line = String::from_utf8_lossy(&buf);
    let status = line.split_whitespace().nth(1).unwrap_or("");
    if !status.starts_with('2') {
        return Err(format!("proxyconnect tcp: {}", line.lines().next().unwrap_or("")).into());
    }
    Ok(())
}

async fn socks5_connect(s: &mut Stream, host: &str, port: u16, auth: Option<&(String, String)>) -> Result<(), BoxError> {
    if auth.is_some() {
        s.write_all(&[5, 2, 0, 2]).await?;
    } else {
        s.write_all(&[5, 1, 0]).await?;
    }
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r[0] != 5 {
        return Err("socks connect: unexpected protocol version".into());
    }
    match r[1] {
        0 => {}
        2 => {
            let (u, p) = auth.ok_or("socks connect: proxy requires authentication")?;
            let mut m = vec![1, u.len() as u8];
            m.extend_from_slice(u.as_bytes());
            m.push(p.len() as u8);
            m.extend_from_slice(p.as_bytes());
            s.write_all(&m).await?;
            s.read_exact(&mut r).await?;
            if r[1] != 0 {
                return Err("socks connect: username/password authentication failed".into());
            }
        }
        _ => return Err("socks connect: no acceptable authentication methods".into()),
    }
    let mut m = vec![5, 1, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            m.push(1);
            m.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            m.push(4);
            m.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            m.push(3);
            m.push(host.len() as u8);
            m.extend_from_slice(host.as_bytes());
        }
    }
    m.extend_from_slice(&port.to_be_bytes());
    s.write_all(&m).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(format!("socks connect tcp {}:{}: failed, reply code {}", host, port, head[1]).into());
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize
        }
        _ => return Err("socks connect: unknown address type".into()),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).await?;
    Ok(())
}

impl tower_service::Service<http::Uri> for Connector {
    type Response = Conn;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Conn, BoxError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let me = self.clone();
        Box::pin(me.connect(uri))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxies() {
        let p = parse_proxy("socks5://u:p@127.0.0.1:9050").unwrap();
        assert_eq!(p.kind, ProxyKind::Socks5);
        assert_eq!(p.port, 9050);
        assert_eq!(p.auth, Some(("u".into(), "p".into())));
        let p = parse_proxy("http://[::1]:8080").unwrap();
        assert_eq!(p.host, "::1");
        assert_eq!(p.port, 8080);
    }
}
