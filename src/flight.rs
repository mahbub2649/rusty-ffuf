//! Reading named values (form field, meta tag, cookie, header) out of a
//! preflight/postflight response, for -preflight-var-auto.

use std::collections::BTreeMap;

pub struct FlightResponse<'a> {
    body: &'a [u8],
    headers: &'a BTreeMap<String, Vec<String>>,
    doc: Option<scraper::Html>,
}

/// "Name: value\r\n" per value, canonical names, sorted (Go's Header.Write).
pub fn header_block(headers: &BTreeMap<String, Vec<String>>) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, vals) in headers {
        for v in vals {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.replace(['\r', '\n'], " ").trim().as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    out
}

impl<'a> FlightResponse<'a> {
    pub fn new(body: &'a [u8], headers: &'a BTreeMap<String, Vec<String>>) -> Self {
        FlightResponse { body, headers, doc: None }
    }

    fn doc(&mut self) -> &scraper::Html {
        if self.doc.is_none() {
            self.doc = Some(scraper::Html::parse_document(&String::from_utf8_lossy(self.body)));
        }
        self.doc.as_ref().unwrap()
    }

    pub fn lookup(&mut self, source: &str, key: &str) -> Option<String> {
        match source {
            "form" => form_value(self.doc(), key),
            "meta" => meta_value(self.doc(), key),
            "cookie" => cookie_value(self.headers, key),
            "header" => {
                let canon = crate::util::canonical_header_key(key);
                self.headers.get(&canon).and_then(|v| v.first()).cloned()
            }
            _ => None,
        }
    }
}

fn form_value(doc: &scraper::Html, key: &str) -> Option<String> {
    let sel = scraper::Selector::parse("input, textarea, select").ok()?;
    for el in doc.select(&sel) {
        let e = el.value();
        if e.attr("name") != Some(key) {
            continue;
        }
        match e.name() {
            "input" => {
                let typ = e.attr("type").unwrap_or("").to_ascii_lowercase();
                if (typ == "radio" || typ == "checkbox") && e.attr("checked").is_none() {
                    continue;
                }
                return Some(e.attr("value").unwrap_or("").to_string());
            }
            "textarea" => return Some(el.text().collect()),
            "select" => {
                let sel_opt = scraper::Selector::parse("option[selected]").ok()?;
                let any_opt = scraper::Selector::parse("option").ok()?;
                let opt = el.select(&sel_opt).next().or_else(|| el.select(&any_opt).next());
                return Some(match opt {
                    Some(o) => match o.value().attr("value") {
                        Some(v) => v.to_string(),
                        None => o.text().collect::<String>().trim().to_string(),
                    },
                    None => String::new(),
                });
            }
            _ => {}
        }
    }
    None
}

fn meta_value(doc: &scraper::Html, key: &str) -> Option<String> {
    let sel = scraper::Selector::parse("meta[name]").ok()?;
    for el in doc.select(&sel) {
        if el.value().attr("name").map(|n| n.eq_ignore_ascii_case(key)).unwrap_or(false) {
            return Some(el.value().attr("content").unwrap_or("").to_string());
        }
    }
    None
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// Last matching Set-Cookie wins; a cookie being deleted (Max-Age <= 0)
/// counts as absent.
fn cookie_value(headers: &BTreeMap<String, Vec<String>>, name: &str) -> Option<String> {
    let mut found: Option<Option<String>> = None;
    for line in headers.get("Set-Cookie").map(|v| v.as_slice()).unwrap_or(&[]) {
        let mut parts = line.split(';');
        let first = parts.next().unwrap_or("").trim();
        let Some((n, v)) = first.split_once('=') else { continue };
        let n = n.trim();
        if !is_token(n) || n != name {
            continue;
        }
        let mut v = v.trim();
        if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            v = &v[1..v.len() - 1];
        }
        let mut deleted = false;
        for attr in parts {
            if let Some((a, val)) = attr.trim().split_once('=') {
                if a.trim().eq_ignore_ascii_case("max-age") {
                    let val = val.trim();
                    if let Ok(secs) = val.parse::<i64>() {
                        if secs != 0 && val.starts_with('0') {
                            continue;
                        }
                        if secs <= 0 {
                            deleted = true;
                        }
                    }
                }
            }
        }
        found = Some(if deleted { None } else { Some(v.to_string()) });
    }
    found.flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups() {
        let body = br#"<html><head><meta name="CSRF-Token" content="m1"></head><body>
            <form><input type="checkbox" name="c" value="no"><input name="tok" value="a&amp;b">
            <select name="s"><option value="1">one</option><option value="2" selected>two</option></select></form></body></html>"#;
        let mut h = BTreeMap::new();
        h.insert("Set-Cookie".to_string(), vec!["sid=abc; Path=/".to_string(), "gone=x; Max-Age=0".to_string()]);
        h.insert("X-Token".to_string(), vec!["hdr".to_string()]);
        let mut fr = FlightResponse::new(body, &h);
        assert_eq!(fr.lookup("form", "tok").as_deref(), Some("a&b"));
        assert_eq!(fr.lookup("form", "c"), None);
        assert_eq!(fr.lookup("form", "s").as_deref(), Some("2"));
        assert_eq!(fr.lookup("meta", "csrf-token").as_deref(), Some("m1"));
        assert_eq!(fr.lookup("cookie", "sid").as_deref(), Some("abc"));
        assert_eq!(fr.lookup("cookie", "gone"), None);
        assert_eq!(fr.lookup("header", "x-token").as_deref(), Some("hdr"));
    }
}
