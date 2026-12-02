//! Scraper rules: extract data from responses with regexes or CSS selectors.

use crate::request::Response;
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Deserialize, Default, Clone)]
pub struct ScraperRule {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub target: String,
    #[serde(rename = "type", default)]
    pub typ: String,
    #[serde(rename = "onlymatched", default)]
    pub only_matched: bool,
    #[serde(default)]
    pub action: Vec<String>,
    #[serde(skip)]
    compiled: Option<regex::Regex>,
    #[serde(skip)]
    selector: Option<scraper::Selector>,
}

#[derive(Debug, Deserialize, Default)]
struct ScraperGroup {
    #[serde(default)]
    rules: Vec<ScraperRule>,
    #[serde(rename = "groupname", default)]
    name: String,
    #[serde(default)]
    active: bool,
}

pub struct ScraperResult {
    pub name: String,
    pub action: Vec<String>,
    pub results: Vec<String>,
}

#[derive(Default)]
pub struct Scraper {
    pub rules: Vec<ScraperRule>,
}

fn read_group(path: &Path) -> Result<ScraperGroup, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&data).map_err(|e| e.to_string())
}

impl ScraperRule {
    fn init(&mut self) -> Result<(), String> {
        if self.typ == "regexp" {
            self.compiled = Some(regex::Regex::new(&self.rule).map_err(|e| e.to_string())?);
        } else if self.typ == "query" {
            self.selector = scraper::Selector::parse(&self.rule).ok();
        }
        Ok(())
    }

    fn check(&self, data: &str) -> Vec<String> {
        match self.typ.as_str() {
            "regexp" => {
                let mut v = Vec::new();
                if let Some(re) = &self.compiled {
                    for caps in re.captures_iter(data) {
                        for g in caps.iter() {
                            v.push(g.map(|m| m.as_str().to_string()).unwrap_or_default());
                        }
                    }
                }
                v
            }
            "query" => {
                let Some(sel) = &self.selector else { return vec![] };
                let doc = scraper::Html::parse_document(data);
                doc.select(sel).map(|e| e.text().collect::<String>()).collect()
            }
            _ => vec![],
        }
    }
}

fn is_active(name: &str, groups: &[String]) -> bool {
    groups.iter().any(|g| *g == name.trim().to_lowercase())
}

impl Scraper {
    pub fn from_dir(dir: &Path, active: &str) -> (Scraper, Vec<String>) {
        let mut s = Scraper::default();
        let mut errs = Vec::new();
        let groups: Vec<String> = active.split(',').map(|v| v.trim().to_lowercase()).collect();
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                errs.push(e.to_string());
                return (s, errs);
            }
        };
        let mut paths: Vec<_> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if !p.is_file() || p.extension().map(|e| e != "json").unwrap_or(true) {
                continue;
            }
            match read_group(&p) {
                Ok(g) => {
                    if (g.active && is_active("all", &groups)) || is_active(&g.name, &groups) {
                        for mut r in g.rules {
                            match r.init() {
                                Ok(_) => s.rules.push(r),
                                Err(e) => errs.push(format!("{} : {}", p.display(), e)),
                            }
                        }
                    }
                }
                Err(e) => errs.push(format!("{} : {}", p.display(), e)),
            }
        }
        (s, errs)
    }

    pub fn append_from_file(&mut self, path: &str) -> Result<(), String> {
        let g = read_group(Path::new(path))?;
        for mut r in g.rules {
            if r.init().is_ok() {
                self.rules.push(r);
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn execute(&self, resp: &Response, matched: bool) -> Vec<ScraperResult> {
        let mut out = Vec::new();
        if self.rules.is_empty() {
            return out;
        }
        let headers = || {
            let mut s = String::new();
            for (k, vals) in &resp.headers {
                for v in vals {
                    s.push_str(k);
                    s.push_str(": ");
                    s.push_str(v);
                    s.push('\n');
                }
            }
            s
        };
        let body = String::from_utf8_lossy(&resp.data);
        for rule in &self.rules {
            if !matched && rule.only_matched {
                continue;
            }
            let src = match rule.target.as_str() {
                "body" => body.to_string(),
                "headers" => headers(),
                _ => headers() + &body,
            };
            let val = rule.check(&src);
            if !val.is_empty() {
                out.push(ScraperResult { name: rule.name.clone(), action: rule.action.clone(), results: val });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        let mut r = ScraperRule { name: "t".into(), rule: "id=(\\d+)".into(), typ: "regexp".into(), ..Default::default() };
        r.init().unwrap();
        assert_eq!(r.check("x id=42 y"), vec!["id=42", "42"]);
        let mut q = ScraperRule { name: "q".into(), rule: "title".into(), typ: "query".into(), ..Default::default() };
        q.init().unwrap();
        assert_eq!(q.check("<html><title>Hi</title></html>"), vec!["Hi"]);
    }
}
