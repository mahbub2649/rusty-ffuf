//! Matchers and filters (status, size, words, lines, regexp, time) and the
//! MatcherManager that combines them.
//!
//! Hot-path note: Go copies every filter map on every `Matches` call, and the
//! regexp filter recompiles its pattern per response. Here the active sets are
//! immutable snapshots behind an `Arc`, swapped atomically on change, and the
//! regexp is precompiled; it is only rebuilt per response when the pattern
//! really contains an input keyword (the only case where Go's per-response
//! substitution changes anything).

use crate::request::Response;
use crate::util;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ValueRange {
    pub min: i64,
    pub max: i64,
}

impl ValueRange {
    pub fn parse(s: &str) -> Result<ValueRange, String> {
        if let Some((a, b)) = s.split_once('-') {
            if !a.is_empty() && !b.is_empty() && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit()) {
                let min: i64 = a.parse().map_err(|_| format!("Invalid value: {}", a))?;
                let max: i64 = b.parse().map_err(|_| format!("Invalid value: {}", b))?;
                if min >= max {
                    return Err("Minimum has to be smaller than maximum".into());
                }
                return Ok(ValueRange { min, max });
            }
        }
        let v: i64 = s.parse().map_err(|_| format!("Invalid value: {}", s))?;
        Ok(ValueRange { min: v, max: v })
    }
}

fn ranges_repr(v: &[ValueRange], with_all: bool) -> String {
    v.iter()
        .map(|r| {
            if with_all && r.min == 0 && r.max == 0 {
                "all".to_string()
            } else if r.min == r.max {
                r.min.to_string()
            } else {
                format!("{}-{}", r.min, r.max)
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn in_ranges(v: &[ValueRange], x: i64) -> bool {
    v.iter().any(|r| r.min <= x && x <= r.max)
}

#[derive(Debug)]
pub enum Filter {
    Status(Vec<ValueRange>),
    Size(Vec<ValueRange>),
    Word(Vec<ValueRange>),
    Line(Vec<ValueRange>),
    Regexp { raw: String, compiled: regex::bytes::Regex },
    Time { ms: i64, gt: bool, raw: String },
}

fn parse_ranges(value: &str, errfmt: &str) -> Result<Vec<ValueRange>, String> {
    let mut out = Vec::new();
    for sv in value.split(',') {
        out.push(ValueRange::parse(sv).map_err(|_| format!("{}{}", errfmt, sv))?);
    }
    Ok(out)
}

impl Filter {
    pub fn new(name: &str, value: &str) -> Result<Filter, String> {
        match name {
            "status" => {
                let mut out = Vec::new();
                for sv in value.split(',') {
                    if sv == "all" {
                        out.push(ValueRange { min: 0, max: 0 });
                    } else {
                        out.push(ValueRange::parse(sv).map_err(|_| {
                            format!("Status filter or matcher (-fc / -mc): invalid value {}", sv)
                        })?);
                    }
                }
                Ok(Filter::Status(out))
            }
            "size" => Ok(Filter::Size(parse_ranges(value, "Size filter or matcher (-fs / -ms): invalid value: ")?)),
            "word" => Ok(Filter::Word(parse_ranges(value, "Word filter or matcher (-fw / -mw): invalid value: ")?)),
            "line" => Ok(Filter::Line(parse_ranges(value, "Line filter or matcher (-fl / -ml): invalid value: ")?)),
            "regexp" => {
                let compiled = regex::bytes::Regex::new(value)
                    .map_err(|_| format!("Regexp filter or matcher (-fr / -mr): invalid value: {}", value))?;
                Ok(Filter::Regexp { raw: value.to_string(), compiled })
            }
            "time" => {
                let gt = value.starts_with('>');
                let lt = value.starts_with('<');
                if gt == lt {
                    return Err(format!("Time filter or matcher (-ft / -mt): invalid value: {}", value));
                }
                let ms: i64 = value[1..]
                    .parse()
                    .map_err(|_| format!("Time filter or matcher (-ft / -mt): invalid value: {}", value))?;
                Ok(Filter::Time { ms, gt, raw: value.to_string() })
            }
            _ => Err(format!("Could not create filter with name {}", name)),
        }
    }

    pub fn filter(&self, r: &Response) -> bool {
        match self {
            Filter::Status(v) => v
                .iter()
                .any(|iv| (iv.min == 0 && iv.max == 0) || (iv.min <= r.status_code && r.status_code <= iv.max)),
            Filter::Size(v) => in_ranges(v, r.content_length),
            Filter::Word(v) => in_ranges(v, util::count_byte(&r.data, b' ') as i64 + 1),
            Filter::Line(v) => in_ranges(v, util::count_byte(&r.data, b'\n') as i64 + 1),
            Filter::Regexp { raw, compiled } => {
                let mut hdr = Vec::with_capacity(256 + r.data.len());
                for (k, vals) in &r.headers {
                    for v in vals {
                        hdr.extend_from_slice(k.as_bytes());
                        hdr.extend_from_slice(b": ");
                        hdr.extend_from_slice(v.as_bytes());
                        hdr.extend_from_slice(b"\r\n");
                    }
                }
                hdr.extend_from_slice(&r.data);
                let needs_subst = r.request.input.keys().any(|k| !k.is_empty() && raw.contains(k.as_str()));
                if !needs_subst {
                    return compiled.is_match(&hdr);
                }
                let mut pattern = raw.clone();
                for (k, v) in r.request.input.iter() {
                    pattern = pattern.replace(k.as_str(), &regex::escape(&String::from_utf8_lossy(v)));
                }
                match regex::bytes::Regex::new(&pattern) {
                    Ok(re) => re.is_match(&hdr),
                    Err(_) => false,
                }
            }
            Filter::Time { ms, gt, .. } => {
                let d = r.duration_ns / 1_000_000;
                if *gt {
                    d > *ms
                } else {
                    d < *ms
                }
            }
        }
    }

    pub fn repr(&self) -> String {
        match self {
            Filter::Status(v) => ranges_repr(v, true),
            Filter::Size(v) | Filter::Word(v) | Filter::Line(v) => ranges_repr(v, false),
            Filter::Regexp { raw, .. } | Filter::Time { raw, .. } => raw.clone(),
        }
    }

    pub fn repr_verbose(&self) -> String {
        match self {
            Filter::Status(_) => format!("Response status: {}", self.repr()),
            Filter::Size(_) => format!("Response size: {}", self.repr()),
            Filter::Word(_) => format!("Response words: {}", self.repr()),
            Filter::Line(_) => format!("Response lines: {}", self.repr()),
            Filter::Regexp { raw, .. } => format!("Regexp: {}", raw),
            Filter::Time { .. } => format!("Response time: {}", self.repr()),
        }
    }
}

pub type FilterSet = BTreeMap<String, Arc<Filter>>;

#[derive(Default, Clone)]
struct PerDomain {
    calibrated: bool,
    filters: Arc<FilterSet>,
}

#[derive(Default)]
struct State {
    calibrated: bool,
    matchers: Arc<FilterSet>,
    filters: Arc<FilterSet>,
    per_domain: HashMap<String, PerDomain>,
}

#[derive(Default)]
pub struct MatcherManager {
    st: RwLock<State>,
}

fn add_to(set: &FilterSet, name: &str, option: &str, replace: bool) -> Result<FilterSet, String> {
    let newf = Filter::new(name, option)?;
    let mut s = set.clone();
    match s.get(name) {
        Some(existing) if !replace => {
            let combined = format!("{},{}", existing.repr(), option);
            if let Ok(f) = Filter::new(name, &combined) {
                s.insert(name.to_string(), Arc::new(f));
            }
        }
        _ => {
            s.insert(name.to_string(), Arc::new(newf));
        }
    }
    Ok(s)
}

impl MatcherManager {
    pub fn new() -> MatcherManager {
        MatcherManager::default()
    }

    pub fn set_calibrated(&self, v: bool) {
        self.st.write().unwrap().calibrated = v;
    }

    pub fn set_calibrated_for_host(&self, host: &str, v: bool) {
        let mut st = self.st.write().unwrap();
        let globals = st.filters.clone();
        match st.per_domain.get_mut(host) {
            Some(pd) => pd.calibrated = v,
            None => {
                st.per_domain.insert(host.to_string(), PerDomain { calibrated: true, filters: globals });
            }
        }
    }

    pub fn add_filter(&self, name: &str, option: &str, replace: bool) -> Result<(), String> {
        let mut st = self.st.write().unwrap();
        let s = add_to(&st.filters, name, option, replace)?;
        st.filters = Arc::new(s);
        Ok(())
    }

    pub fn add_per_domain_filter(&self, domain: &str, name: &str, option: &str) -> Result<(), String> {
        let mut st = self.st.write().unwrap();
        let mut pd = st
            .per_domain
            .get(domain)
            .cloned()
            .unwrap_or_else(|| PerDomain { calibrated: false, filters: st.filters.clone() });
        let res = add_to(&pd.filters, name, option, false);
        if let Ok(s) = &res {
            pd.filters = Arc::new(s.clone());
        }
        st.per_domain.insert(domain.to_string(), pd);
        res.map(|_| ())
    }

    pub fn remove_filter(&self, name: &str) {
        let mut st = self.st.write().unwrap();
        let mut s = (*st.filters).clone();
        s.remove(name);
        st.filters = Arc::new(s);
    }

    pub fn add_matcher(&self, name: &str, option: &str) -> Result<(), String> {
        let mut st = self.st.write().unwrap();
        let s = add_to(&st.matchers, name, option, false)?;
        st.matchers = Arc::new(s);
        Ok(())
    }

    pub fn filters(&self) -> Arc<FilterSet> {
        self.st.read().unwrap().filters.clone()
    }

    pub fn matchers(&self) -> Arc<FilterSet> {
        self.st.read().unwrap().matchers.clone()
    }

    pub fn filters_for_domain(&self, domain: &str) -> Arc<FilterSet> {
        let st = self.st.read().unwrap();
        match st.per_domain.get(domain) {
            Some(pd) => pd.filters.clone(),
            None => st.filters.clone(),
        }
    }

    pub fn calibrated_for_domain(&self, domain: &str) -> bool {
        self.st.read().unwrap().per_domain.get(domain).map(|p| p.calibrated).unwrap_or(false)
    }

    pub fn calibrated(&self) -> bool {
        self.st.read().unwrap().calibrated
    }

    pub fn matches(&self, resp: &Response, per_host: bool, matcher_mode: &str, filter_mode: &str) -> bool {
        let (matchers, filters) = {
            let st = self.st.read().unwrap();
            let f = if per_host {
                let d = util::host_url_from_request(&resp.request.url, &resp.request.host);
                st.per_domain.get(&d).map(|p| p.filters.clone()).unwrap_or_else(|| st.filters.clone())
            } else {
                st.filters.clone()
            };
            (st.matchers.clone(), f)
        };
        let mut matched = false;
        for m in matchers.values() {
            if m.filter(resp) {
                matched = true;
            } else if matcher_mode == "and" {
                return false;
            }
        }
        if !matched {
            return false;
        }
        for f in filters.values() {
            if f.filter(resp) {
                if filter_mode == "or" {
                    return false;
                }
            } else if filter_mode == "and" {
                return true;
            }
        }
        if !filters.is_empty() && filter_mode == "and" {
            return false;
        }
        true
    }

    pub fn to_json(&self) -> Value {
        let st = self.st.read().unwrap();
        let set = |s: &FilterSet| -> Value {
            let m: serde_json::Map<String, Value> =
                s.iter().map(|(k, f)| (k.clone(), json!({ "value": f.repr() }))).collect();
            Value::Object(m)
        };
        let pd: serde_json::Map<String, Value> = st
            .per_domain
            .iter()
            .map(|(k, p)| (k.clone(), json!({ "IsCalibrated": p.calibrated, "Filters": set(&p.filters) })))
            .collect();
        json!({
            "IsCalibrated": st.calibrated,
            "Matchers": set(&st.matchers),
            "Filters": set(&st.filters),
            "PerDomainFilters": Value::Object(pd),
        })
    }
}

/// filter.FromConfig
pub fn from_config(o: &crate::options::ConfigOptions, add_default_status_matcher: bool) -> (MatcherManager, Vec<String>) {
    let mm = MatcherManager::new();
    let mut errs = Vec::new();
    let mut add = |r: Result<(), String>| {
        if let Err(e) = r {
            errs.push(e)
        }
    };
    if add_default_status_matcher {
        add(mm.add_matcher("status", &o.matcher.status));
    }
    let f = &o.filter;
    for (name, v) in [("status", &f.status), ("size", &f.size), ("regexp", &f.regexp), ("word", &f.words), ("line", &f.lines), ("time", &f.time)] {
        if !v.is_empty() {
            add(mm.add_filter(name, v, false));
        }
    }
    let m = &o.matcher;
    for (name, v) in [("size", &m.size), ("regexp", &m.regexp), ("word", &m.words), ("line", &m.lines), ("time", &m.time)] {
        if !v.is_empty() {
            add(mm.add_matcher(name, v));
        }
    }
    (mm, errs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: i64, body: &str) -> Response {
        let mut r = Response::default();
        r.status_code = status;
        r.data = body.as_bytes().to_vec();
        r.content_length = body.len() as i64;
        r
    }

    #[test]
    fn ranges() {
        assert_eq!(ValueRange::parse("1-5").unwrap(), ValueRange { min: 1, max: 5 });
        assert!(ValueRange::parse("5-1").is_err());
        assert!(ValueRange::parse("x").is_err());
    }

    #[test]
    fn matching_modes() {
        let mm = MatcherManager::new();
        mm.add_matcher("status", "200-299").unwrap();
        mm.add_filter("size", "4", false).unwrap();
        assert!(!mm.matches(&resp(200, "junk"), false, "or", "or"));
        assert!(mm.matches(&resp(200, "real!"), false, "or", "or"));
        assert!(!mm.matches(&resp(404, "real!"), false, "or", "or"));
        mm.add_filter("word", "1", false).unwrap();
        // and-mode: filtered only if all filters match
        assert!(mm.matches(&resp(200, "real!"), false, "or", "and"));
        assert!(!mm.matches(&resp(200, "junk"), false, "or", "and"));
    }

    #[test]
    fn append_filter() {
        let mm = MatcherManager::new();
        mm.add_filter("status", "404", false).unwrap();
        mm.add_filter("status", "500", false).unwrap();
        assert_eq!(mm.filters()["status"].repr(), "404,500");
        mm.add_filter("status", "403", true).unwrap();
        assert_eq!(mm.filters()["status"].repr(), "403");
    }

    #[test]
    fn regex_keyword_subst() {
        let f = Filter::new("regexp", "hello FUZZ").unwrap();
        let mut r = resp(200, "hello a.b");
        let mut inp = crate::request::InputMap::new();
        inp.insert("FUZZ".into(), b"a.b".to_vec());
        r.request.input = Arc::new(inp);
        assert!(f.filter(&r));
        r.data = b"hello axb".to_vec();
        assert!(!f.filter(&r));
    }
}
