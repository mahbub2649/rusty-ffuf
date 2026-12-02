//! Request / Response models and the sniper-mode template expansion.

use crate::config::Config;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

pub type InputMap = BTreeMap<String, Vec<u8>>;

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    pub host: String,
    pub url: String,
    /// Set when a payload was not valid UTF-8: the URL with those bytes
    /// percent-encoded verbatim (what goes on the wire). `url` stays the
    /// lossy display form.
    pub wire_url: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub data: Vec<u8>,
    pub input: Arc<InputMap>,
    pub position: usize,
    pub raw: String,
    pub error: String,
    pub timestamp: Option<DateTime<Utc>>,
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn ts(t: &Option<DateTime<Utc>>) -> String {
    match t {
        Some(t) => t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
        None => "0001-01-01T00:00:00Z".into(),
    }
}

pub fn input_json_b64(input: &InputMap) -> Value {
    let m: serde_json::Map<String, Value> = input.iter().map(|(k, v)| (k.clone(), Value::String(b64(v)))).collect();
    Value::Object(m)
}

impl Request {
    pub fn base(conf: &Config) -> Request {
        Request {
            method: conf.method.clone(),
            url: conf.url.clone(),
            headers: conf.headers.clone(),
            data: conf.data.as_bytes().to_vec(),
            ..Default::default()
        }
    }

    pub fn recursion(conf: &Config, url: &str) -> Request {
        let mut r = Request::base(conf);
        r.url = url.to_string();
        r
    }

    pub fn contains_keyword(&self, kw: &str) -> bool {
        self.host.contains(kw)
            || self.url.contains(kw)
            || self.method.contains(kw)
            || crate::util::memfind(&self.data, kw.as_bytes()).is_some()
            || self.headers.iter().any(|(k, v)| k.contains(kw) || v.contains(kw))
    }

    pub fn audit_json(&self) -> Value {
        json!({
            "Method": self.method,
            "Host": self.host,
            "Url": self.url,
            "Headers": self.headers,
            "Data": b64(&self.data),
            "Input": input_json_b64(&self.input),
            "Position": self.position,
            "Raw": self.raw,
            "Error": self.error,
            "Timestamp": ts(&self.timestamp),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status_code: i64,
    /// canonical header name -> values
    pub headers: BTreeMap<String, Vec<String>>,
    pub data: Vec<u8>,
    pub content_length: i64,
    pub content_words: i64,
    pub content_lines: i64,
    pub content_type: String,
    pub cancelled: bool,
    pub request: Request,
    pub raw: String,
    pub result_file: String,
    pub scraper_data: BTreeMap<String, Vec<String>>,
    /// time to first byte, in nanoseconds
    pub duration_ns: i64,
    pub timestamp: Option<DateTime<Utc>>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.first()).map(|s| s.as_str())
    }

    pub fn redirect_location(&self, absolute: bool) -> String {
        let mut loc = String::new();
        if (300..=399).contains(&self.status_code) {
            if let Some(l) = self.header("Location") {
                loc = l.to_string();
            }
        }
        if !absolute {
            return loc;
        }
        let base = match url::Url::parse(&self.request.url) {
            Ok(u) => u,
            Err(_) => return loc,
        };
        match url::Url::parse(&loc) {
            Ok(r) => {
                // absolute redirect
                let same = r.host_str() == base.host_str()
                    && r.scheme() == base.scheme()
                    && r.port_or_known_default() == base.port_or_known_default();
                if same {
                    let host = match base.port() {
                        Some(p) => format!("{}:{}", base.host_str().unwrap_or(""), p),
                        None => base.host_str().unwrap_or("").to_string(),
                    };
                    format!("{}://{}{}", r.scheme(), host, r.path())
                } else {
                    r.to_string()
                }
            }
            Err(url::ParseError::RelativeUrlWithoutBase) => match base.join(&loc) {
                Ok(j) => j.to_string(),
                Err(_) => loc,
            },
            Err(_) => loc,
        }
    }

    pub fn audit_json(&self) -> Value {
        json!({
            "StatusCode": self.status_code,
            "Headers": self.headers,
            "Data": b64(&self.data),
            "ContentLength": self.content_length,
            "ContentWords": self.content_words,
            "ContentLines": self.content_lines,
            "ContentType": self.content_type,
            "Cancelled": self.cancelled,
            "Request": self.request.audit_json(),
            "Raw": self.raw,
            "ResultFile": self.result_file,
            "ScraperData": self.scraper_data,
            "Duration": self.duration_ns,
            "Timestamp": ts(&self.timestamp),
        })
    }
}

// ---------------------------------------------------------------------------
// Sniper mode
// ---------------------------------------------------------------------------

fn template_locations(template: &str, input: &str) -> Vec<usize> {
    let t = template.chars().next().unwrap_or('\0');
    input
        .chars()
        .enumerate()
        .filter(|(_, c)| *c == t)
        .map(|(i, _)| i)
        .collect()
}

fn inject_keyword(input: &str, keyword: &str, start: usize, end: usize) -> String {
    if start > input.len() || end > input.len() || start > end {
        return input.to_string();
    }
    let chars: Vec<char> = input.chars().collect();
    if end + 1 > chars.len() {
        return input.to_string();
    }
    let mut out: String = chars[..start].iter().collect();
    out.push_str(keyword);
    out.extend(chars[end + 1..].iter());
    out
}

fn scrub(s: &str, template: &str) -> String {
    s.split(template).collect::<Vec<_>>().concat()
}

fn scrub_templates(req: &mut Request, template: &str) {
    req.method = scrub(&req.method, template);
    req.url = scrub(&req.url, template);
    req.data = scrub(&String::from_utf8_lossy(&req.data), template).into_bytes();
    let old = std::mem::take(&mut req.headers);
    for (k, v) in old {
        let kc = k.matches(template).count();
        let k2 = if kc > 0 && kc % 2 == 0 { scrub(&k, template) } else { k };
        let vc = v.matches(template).count();
        let v2 = if vc > 0 && vc % 2 == 0 { scrub(&v, template) } else { v };
        req.headers.insert(k2, v2);
    }
}

pub fn sniper_requests(base: &Request, template: &str) -> Vec<Request> {
    let mut reqs = Vec::new();
    let kw = "FUZZ";
    let expand = |s: &str, set: &dyn Fn(&mut Request, String), reqs: &mut Vec<Request>| {
        let c = s.matches(template).count();
        if c > 0 && c % 2 == 0 {
            let tokens = template_locations(template, s);
            let mut i = 0;
            while i + 1 < tokens.len() {
                let mut nr = base.clone();
                set(&mut nr, inject_keyword(s, kw, tokens[i], tokens[i + 1]));
                scrub_templates(&mut nr, template);
                reqs.push(nr);
                i += 2;
            }
        }
    };
    expand(&base.method, &|r, v| r.method = v, &mut reqs);
    expand(&base.url, &|r, v| r.url = v, &mut reqs);
    let data = String::from_utf8_lossy(&base.data).into_owned();
    expand(&data, &|r, v| r.data = v.into_bytes(), &mut reqs);
    for (k, v) in &base.headers {
        let kk = k.clone();
        let vv = v.clone();
        expand(
            k,
            &move |r, nk| {
                r.headers.remove(&kk);
                r.headers.insert(nk, vv.clone());
            },
            &mut reqs,
        );
        let kk = k.clone();
        expand(v, &move |r, nv| {
            r.headers.insert(kk.clone(), nv);
        }, &mut reqs);
    }
    reqs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniper() {
        let mut base = Request::default();
        base.method = "GET".into();
        base.url = "http://x/?a=§1§&b=§2§".into();
        base.headers.insert("X-H".into(), "§v§".into());
        let reqs = sniper_requests(&base, "§");
        assert_eq!(reqs.len(), 3);
        assert_eq!(reqs[0].url, "http://x/?a=FUZZ&b=2");
        assert_eq!(reqs[1].url, "http://x/?a=1&b=FUZZ");
        assert_eq!(reqs[2].headers["X-H"], "FUZZ");
        assert_eq!(reqs[2].url, "http://x/?a=1&b=2");
    }

    #[test]
    fn redirect() {
        let mut r = Response::default();
        r.status_code = 301;
        r.headers.insert("Location".into(), vec!["/rdir/".into()]);
        r.request.url = "http://127.0.0.1:8080/rdir".into();
        assert_eq!(r.redirect_location(true), "http://127.0.0.1:8080/rdir/");
        assert_eq!(r.redirect_location(false), "/rdir/");
    }
}
