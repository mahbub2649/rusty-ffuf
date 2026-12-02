//! Small helpers shared across the crate. Several of these exist purely to
//! reproduce Go standard-library behaviour that ffuf's output and semantics
//! depend on (header canonicalisation, Duration formatting, JSON HTML escaping,
//! url.QueryEscape, csv quoting ...).

use rand::Rng;
use std::path::Path;

pub const VERSION: &str = "0.1.0-rusty";

pub fn version() -> &'static str {
    VERSION
}

pub fn formatted_version() -> String {
    format!("v{}", VERSION)
}

pub fn user_agent() -> String {
    static UA: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    UA.get_or_init(|| format!("Fuzz Faster U Fool v{}", VERSION)).clone()
}

const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

pub fn random_string(n: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

pub fn file_exists(path: &str) -> bool {
    std::fs::metadata(path).map(|m| !m.is_dir()).unwrap_or(false)
}

fn valid_header_field_byte(c: u8) -> bool {
    // RFC 7230 token characters
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// Port of Go's textproto.CanonicalMIMEHeaderKey.
pub fn canonical_header_key(s: &str) -> String {
    let bytes = s.as_bytes();
    // Fast path: already canonical?
    let mut upper = true;
    let mut canonical = true;
    for &c in bytes {
        if !valid_header_field_byte(c) {
            return s.to_string();
        }
        if upper && c.is_ascii_lowercase() || !upper && c.is_ascii_uppercase() {
            canonical = false;
        }
        upper = c == b'-';
    }
    if canonical {
        return s.to_string();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut upper = true;
    for &c in bytes {
        let mut c = c;
        if upper && c.is_ascii_lowercase() {
            c -= 32;
        } else if !upper && c.is_ascii_uppercase() {
            c += 32;
        }
        out.push(c);
        upper = c == b'-';
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Formats a nanosecond duration the way Go's time.Duration.String() does.
pub fn go_duration(nanos: i64) -> String {
    if nanos == 0 {
        return "0s".to_string();
    }
    let neg = nanos < 0;
    let u = nanos.unsigned_abs();
    let mut s = String::new();
    if u < 1_000_000_000 {
        // sub-second: ns, µs or ms with fraction
        let (unit, div) = if u < 1_000 {
            ("ns", 1u64)
        } else if u < 1_000_000 {
            ("µs", 1_000)
        } else {
            ("ms", 1_000_000)
        };
        s.push_str(&fmt_frac(u, div));
        s.push_str(unit);
    } else {
        let total_secs = u / 1_000_000_000;
        let frac_ns = u % 1_000_000_000;
        let hours = total_secs / 3600;
        let mins = (total_secs % 3600) / 60;
        let secs = total_secs % 60;
        if hours > 0 {
            s.push_str(&format!("{}h", hours));
        }
        if hours > 0 || mins > 0 {
            s.push_str(&format!("{}m", mins));
        }
        s.push_str(&fmt_frac(secs * 1_000_000_000 + frac_ns, 1_000_000_000));
        s.push('s');
    }
    if neg {
        format!("-{}", s)
    } else {
        s
    }
}

fn fmt_frac(v: u64, div: u64) -> String {
    let whole = v / div;
    let frac = v % div;
    if frac == 0 {
        return whole.to_string();
    }
    let digits = (div as f64).log10().round() as usize;
    let mut f = format!("{:0width$}", frac, width = digits);
    while f.ends_with('0') {
        f.pop();
    }
    format!("{}.{}", whole, f)
}

/// Go's encoding/json escapes <, >, & (and U+2028/2029) inside strings. Those
/// characters can only appear inside JSON strings, so a textual pass is safe.
pub fn json_go_escape(s: String) -> String {
    if !s.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) {
        return s;
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out
}

pub fn to_go_json<T: serde::Serialize>(v: &T) -> Result<String, serde_json::Error> {
    serde_json::to_string(v).map(json_go_escape)
}

/// Go html.EscapeString
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            _ => out.push(c),
        }
    }
    out
}

/// Go html.UnescapeString (common named + numeric entities)
pub fn html_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if let Some(end) = rest[1..].find(';').map(|e| e + 1) {
            if end <= 32 {
                let ent = &rest[1..end];
                let decoded: Option<String> = if let Some(num) = ent.strip_prefix('#') {
                    let v = if let Some(h) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                        u32::from_str_radix(h, 16).ok()
                    } else {
                        num.parse::<u32>().ok()
                    };
                    v.map(|v| char::from_u32(v).unwrap_or('\u{FFFD}').to_string())
                } else {
                    match ent {
                        "amp" => Some("&".into()),
                        "lt" => Some("<".into()),
                        "gt" => Some(">".into()),
                        "quot" => Some("\"".into()),
                        "apos" => Some("'".into()),
                        "nbsp" => Some("\u{a0}".into()),
                        "copy" => Some("©".into()),
                        "reg" => Some("®".into()),
                        _ => None,
                    }
                };
                if let Some(d) = decoded {
                    out.push_str(&d);
                    rest = &rest[end + 1..];
                    continue;
                }
            }
        }
        out.push('&');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";

/// Go url.QueryEscape
pub fn query_escape(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &c in input {
        if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.' || c == b'~' {
            out.push(c as char);
        } else if c == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(UPPERHEX[(c >> 4) as usize] as char);
            out.push(UPPERHEX[(c & 15) as usize] as char);
        }
    }
    out
}

/// Go url.QueryUnescape
pub fn query_unescape(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                    let end = (i + 3).min(b.len());
                    return Err(format!(
                        "invalid URL escape \"{}\"",
                        String::from_utf8_lossy(&b[i..end])
                    ));
                }
                out.push((hexval(b[i + 1]) << 4) | hexval(b[i + 2]));
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn hexval(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    }
}

/// Go's %q-ish quoting, good enough for error messages.
pub fn go_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Minimal lenient URL splitting (what Go's url.Parse gives us for the parts
/// ffuf actually reads). Never normalises dot segments.
#[allow(dead_code)]
#[derive(Debug, Default, Clone)]
pub struct UrlParts<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
}

pub fn split_url(u: &str) -> UrlParts<'_> {
    let u = match u.find('#') {
        Some(i) => &u[..i],
        None => u,
    };
    let (scheme, rest) = match u.find("://") {
        Some(i) if u[..i].chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) && i > 0 => {
            (&u[..i], &u[i + 3..])
        }
        _ => ("", u),
    };
    let (hostpath, query) = match rest.find('?') {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    if scheme.is_empty() {
        return UrlParts { scheme, host: "", path: hostpath, query };
    }
    let (host, path) = match hostpath.find('/') {
        Some(i) => (&hostpath[..i], &hostpath[i..]),
        None => (hostpath, ""),
    };
    // strip userinfo
    let host = match host.rfind('@') {
        Some(i) => &host[i + 1..],
        None => host,
    };
    UrlParts { scheme, host, path, query }
}

pub fn host_of(u: &str) -> String {
    split_url(u).host.to_string()
}

/// Port of ffuf.HostURLFromRequest: host + path without the last segment.
pub fn host_url_from_request(url: &str, host: &str) -> String {
    let parts = split_url(url);
    let path = percent_decode(parts.path);
    let segs: Vec<&str> = path.split('/').collect();
    let trimmed = segs[..segs.len().saturating_sub(1)].join("/");
    format!("{}{}", host, trimmed.trim())
}

pub fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            out.push((hexval(b[i + 1]) << 4) | hexval(b[i + 2]));
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Go encoding/csv field quoting rule.
pub fn csv_field(f: &str) -> String {
    let needs = if f.is_empty() {
        false
    } else if f == "\\." {
        true
    } else if f.contains([',', '"', '\r', '\n']) {
        true
    } else {
        f.chars().next().map(|c| c.is_whitespace()).unwrap_or(false)
    };
    if !needs {
        return f.to_string();
    }
    let mut out = String::with_capacity(f.len() + 2);
    out.push('"');
    for c in f.chars() {
        if c == '"' {
            out.push_str("\"\"");
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

pub fn csv_line(fields: &[String]) -> String {
    let mut s = fields.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(",");
    s.push('\n');
    s
}

/// Byte-level replace-all (strings.ReplaceAll on byte strings).
pub fn replace_bytes(hay: &[u8], needle: &[u8], rep: &[u8]) -> Vec<u8> {
    if needle.is_empty() || hay.len() < needle.len() {
        return hay.to_vec();
    }
    let finder = memfind(hay, needle);
    if finder.is_none() {
        return hay.to_vec();
    }
    let mut out = Vec::with_capacity(hay.len() + rep.len());
    let mut i = 0;
    while let Some(pos) = memfind(&hay[i..], needle) {
        out.extend_from_slice(&hay[i..i + pos]);
        out.extend_from_slice(rep);
        i += pos + needle.len();
    }
    out.extend_from_slice(&hay[i..]);
    out
}

pub fn memfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > hay.len() {
        return None;
    }
    let first = needle[0];
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        match hay[i..=last].iter().position(|&c| c == first) {
            None => return None,
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    return Some(i);
                }
                i += 1;
            }
        }
    }
    None
}

/// SIMD-accelerated (memchr) equivalent of Go's bytes.Count for one byte.
pub fn count_byte(data: &[u8], b: u8) -> usize {
    memchr::memchr_iter(b, data).count()
}

pub fn abs_path(p: &str) -> String {
    let path = Path::new(p);
    if path.is_absolute() {
        return p.to_string();
    }
    match std::env::current_dir() {
        Ok(cwd) => {
            let joined = cwd.join(path);
            // Clean like filepath.Abs (lexical clean)
            let mut parts: Vec<std::path::Component> = Vec::new();
            for c in joined.components() {
                match c {
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        if matches!(parts.last(), Some(std::path::Component::Normal(_))) {
                            parts.pop();
                        }
                    }
                    other => parts.push(other),
                }
            }
            let pb: std::path::PathBuf = parts.iter().collect();
            pb.to_string_lossy().into_owned()
        }
        Err(_) => p.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical() {
        assert_eq!(canonical_header_key("content-type"), "Content-Type");
        assert_eq!(canonical_header_key("X-FOO-bar"), "X-Foo-Bar");
        assert_eq!(canonical_header_key("bad header"), "bad header");
    }

    #[test]
    fn durations() {
        assert_eq!(go_duration(0), "0s");
        assert_eq!(go_duration(1_500_000), "1.5ms");
        assert_eq!(go_duration(12), "12ns");
        assert_eq!(go_duration(2_000), "2µs");
        assert_eq!(go_duration(61_500_000_000), "1m1.5s");
        assert_eq!(go_duration(3_600_000_000_000), "1h0m0s");
    }

    #[test]
    fn query_esc() {
        assert_eq!(query_escape(b"a b&c=d/"), "a+b%26c%3Dd%2F");
        assert_eq!(query_unescape("a+b%26").unwrap(), b"a b&");
        assert!(query_unescape("%zz").is_err());
    }

    #[test]
    fn replace() {
        assert_eq!(replace_bytes(b"aFUZZbFUZZ", b"FUZZ", b"x"), b"axbx");
        assert_eq!(replace_bytes(b"abc", b"FUZZ", b"x"), b"abc");
    }

    #[test]
    fn hosturl() {
        assert_eq!(host_url_from_request("http://a.com/x/y/z", "a.com"), "a.com/x/y");
    }
}
