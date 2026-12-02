//! Port of github.com/ffuf/pencode: chainable payload encoders.

use crate::util;
use base64::Engine;
use md5::Digest;

#[derive(Clone)]
enum Enc {
    B64Encode,
    B64Decode,
    Template(Vec<u8>),
    HexEncode,
    HexDecode,
    HtmlEscape,
    HtmlUnescape,
    JsonEscape,
    JsonUnescape,
    Lower,
    Upper,
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    UnicodeDecode,
    UnicodeEncodeAll,
    UrlEncode,
    UrlDecode,
    UrlEncodeAll,
    Utf16Le,
    Utf16Be,
    XmlEscape,
    XmlUnescape,
}

#[derive(Clone, Default)]
pub struct Chain {
    encs: Vec<Enc>,
}

impl Chain {
    pub fn new(actions: &[&str]) -> Result<Chain, String> {
        let mut encs = Vec::new();
        for a in actions {
            let e = match *a {
                "b64encode" => Enc::B64Encode,
                "b64decode" => Enc::B64Decode,
                "hexencode" => Enc::HexEncode,
                "hexdecode" => Enc::HexDecode,
                "htmlescape" => Enc::HtmlEscape,
                "htmlunescape" => Enc::HtmlUnescape,
                "jsonescape" => Enc::JsonEscape,
                "jsonunescape" => Enc::JsonUnescape,
                "lower" => Enc::Lower,
                "upper" => Enc::Upper,
                "md5" => Enc::Md5,
                "sha1" => Enc::Sha1,
                "sha224" => Enc::Sha224,
                "sha256" => Enc::Sha256,
                "sha384" => Enc::Sha384,
                "sha512" => Enc::Sha512,
                "unicodedecode" => Enc::UnicodeDecode,
                "unicodeencodeall" => Enc::UnicodeEncodeAll,
                "urlencode" => Enc::UrlEncode,
                "urldecode" => Enc::UrlDecode,
                "urlencodeall" => Enc::UrlEncodeAll,
                "utf16" => Enc::Utf16Le,
                "utf16be" => Enc::Utf16Be,
                "xmlescape" => Enc::XmlEscape,
                "xmlunescape" => Enc::XmlUnescape,
                t if t.ends_with(".tmpl") => {
                    let data = std::fs::read(t).map_err(|e| format!("stat {}: {}", t, e))?;
                    Enc::Template(data)
                }
                other => return Err(format!("Encoder {} requested but not found.\n", other)),
            };
            encs.push(e);
        }
        Ok(Chain { encs })
    }

    pub fn encode(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        let mut cur = input.to_vec();
        for e in &self.encs {
            cur = apply(e, &cur)?;
        }
        Ok(cur)
    }
}

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn apply(e: &Enc, input: &[u8]) -> Result<Vec<u8>, String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(match e {
        Enc::B64Encode => b64.encode(input).into_bytes(),
        Enc::B64Decode => b64.decode(input).map_err(|e| e.to_string())?,
        Enc::Template(t) => util::replace_bytes(t, b"#PAYLOAD#", input),
        Enc::HexEncode => hex::encode(input).into_bytes(),
        Enc::HexDecode => {
            let cleaned: String = s(input).chars().filter(|c| !c.is_whitespace()).collect();
            hex::decode(cleaned).map_err(|e| format!("encoding/hex: {}", e))?
        }
        Enc::HtmlEscape => util::html_escape(&s(input)).into_bytes(),
        Enc::HtmlUnescape => util::html_unescape(&s(input)).into_bytes(),
        Enc::JsonEscape => {
            let j = serde_json::to_string(&s(input)).map_err(|e| e.to_string())?;
            j[1..j.len() - 1].as_bytes().to_vec()
        }
        Enc::JsonUnescape => {
            let wrapped = format!("\"{}\"", s(input));
            let v: String = serde_json::from_str(&wrapped).map_err(|e| e.to_string())?;
            v.into_bytes()
        }
        Enc::Lower => s(input).to_lowercase().into_bytes(),
        Enc::Upper => s(input).to_uppercase().into_bytes(),
        Enc::Md5 => hex::encode(md5::Md5::digest(input)).into_bytes(),
        Enc::Sha1 => hex::encode(sha1::Sha1::digest(input)).into_bytes(),
        Enc::Sha224 => hex::encode(sha2::Sha224::digest(input)).into_bytes(),
        Enc::Sha256 => hex::encode(sha2::Sha256::digest(input)).into_bytes(),
        Enc::Sha384 => hex::encode(sha2::Sha384::digest(input)).into_bytes(),
        Enc::Sha512 => hex::encode(sha2::Sha512::digest(input)).into_bytes(),
        Enc::UnicodeDecode => unquote_bytes(input),
        Enc::UnicodeEncodeAll => {
            let mut o = String::new();
            for c in s(input).chars() {
                o.push_str(&format!("\\u{:04x}", c as u32));
            }
            o.into_bytes()
        }
        Enc::UrlEncode => util::query_escape(input).into_bytes(),
        Enc::UrlDecode => util::query_unescape(&s(input))?,
        Enc::UrlEncodeAll => {
            let mut o = String::with_capacity(input.len() * 3);
            for &c in input {
                o.push_str(&format!("%{:02X}", c));
            }
            o.into_bytes()
        }
        Enc::Utf16Le => s(input).encode_utf16().flat_map(|u| u.to_le_bytes()).collect(),
        Enc::Utf16Be => s(input).encode_utf16().flat_map(|u| u.to_be_bytes()).collect(),
        Enc::XmlEscape => {
            let mut o = String::new();
            for c in s(input).chars() {
                match c {
                    '"' => o.push_str("&#34;"),
                    '\'' => o.push_str("&#39;"),
                    '&' => o.push_str("&amp;"),
                    '<' => o.push_str("&lt;"),
                    '>' => o.push_str("&gt;"),
                    '\t' => o.push_str("&#x9;"),
                    '\n' => o.push_str("&#xA;"),
                    '\r' => o.push_str("&#xD;"),
                    c => o.push(c),
                }
            }
            o.into_bytes()
        }
        Enc::XmlUnescape => {
            let st = s(input);
            if st.contains('<') {
                return Err("XML syntax error".into());
            }
            util::html_unescape(&st).into_bytes()
        }
    })
}

fn getu4(s: &[u8]) -> i32 {
    if s.len() < 6 || s[0] != b'\\' || s[1] != b'u' {
        return -1;
    }
    let mut r: i32 = 0;
    for &c in &s[2..6] {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return -1,
        };
        r = r * 16 + v as i32;
    }
    r
}

fn push_char(out: &mut Vec<u8>, c: u32) {
    let ch = char::from_u32(c).unwrap_or('\u{FFFD}');
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
}

fn unquote_bytes(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut r = 0;
    while r < s.len() {
        let c = s[r];
        if c == b'\\' {
            r += 1;
            if r >= s.len() {
                return out;
            }
            match s[r] {
                b'"' | b'\\' | b'/' | b'\'' => {
                    out.push(s[r]);
                    r += 1;
                }
                b'b' => {
                    out.push(8);
                    r += 1;
                }
                b'f' => {
                    out.push(12);
                    r += 1;
                }
                b'n' => {
                    out.push(b'\n');
                    r += 1;
                }
                b'r' => {
                    out.push(b'\r');
                    r += 1;
                }
                b't' => {
                    out.push(b'\t');
                    r += 1;
                }
                b'u' => {
                    r -= 1;
                    let rr = getu4(&s[r..]);
                    if rr < 0 {
                        return out;
                    }
                    r += 6;
                    if (0xD800..0xE000).contains(&rr) {
                        let rr1 = getu4(&s[r..]);
                        if (0xD800..0xDC00).contains(&rr) && (0xDC00..0xE000).contains(&rr1) {
                            let dec = (((rr - 0xD800) << 10) | (rr1 - 0xDC00)) + 0x10000;
                            r += 6;
                            push_char(&mut out, dec as u32);
                            continue;
                        }
                        push_char(&mut out, 0xFFFD);
                        continue;
                    }
                    push_char(&mut out, rr as u32);
                }
                _ => return out,
            }
        } else {
            out.push(c);
            r += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain() {
        let c = Chain::new(&["urlencode", "b64encode"]).unwrap();
        assert_eq!(c.encode(b"a b").unwrap(), b"YSti");
        let c = Chain::new(&["md5"]).unwrap();
        assert_eq!(c.encode(b"a").unwrap(), b"0cc175b9c0f1b6a831c399e269772661");
        assert!(Chain::new(&["nope"]).is_err());
        let c = Chain::new(&["unicodedecode"]).unwrap();
        assert_eq!(c.encode(b"\\u0041\\n").unwrap(), b"A\n");
        let c = Chain::new(&["jsonescape"]).unwrap();
        assert_eq!(c.encode(b"a\"b").unwrap(), b"a\\\"b");
    }
}
