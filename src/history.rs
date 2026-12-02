//! FFUFHASH history: every job's options are stored under a sha256 of their
//! JSON, so a FFUFHASH payload seen out-of-band can be mapped back to the
//! exact request that produced it (`-search`).

use crate::config::{history_dir, Config};
use crate::filter::MatcherManager;
use crate::options::ConfigOptions;
use serde_json::Value;
use sha2::Digest;

pub struct HistoryEntry {
    pub options: ConfigOptions,
    pub time: String,
}

fn history_options(conf: &Config, mm: &MatcherManager, url: &str) -> Option<ConfigOptions> {
    let mut o = conf.options.clone()?;
    o.http.url = url.to_string();
    o.filter.mode = conf.filter_mode.clone();
    o.filter = crate::options::FilterOptions { mode: conf.filter_mode.clone(), ..Default::default() };
    for (name, f) in mm.filters().iter() {
        let r = f.repr();
        match name.as_str() {
            "line" => o.filter.lines = r,
            "regexp" => o.filter.regexp = r,
            "size" => o.filter.size = r,
            "status" => o.filter.status = r,
            "time" => o.filter.time = r,
            "word" => o.filter.words = r,
            _ => {}
        }
    }
    o.matcher = crate::options::FilterOptions { mode: conf.matcher_mode.clone(), ..Default::default() };
    for (name, f) in mm.matchers().iter() {
        let r = f.repr();
        match name.as_str() {
            "line" => o.matcher.lines = r,
            "regexp" => o.matcher.regexp = r,
            "size" => o.matcher.size = r,
            "status" => o.matcher.status = r,
            "time" => o.matcher.time = r,
            "word" => o.matcher.words = r,
            _ => {}
        }
    }
    Some(o)
}

pub fn write_history_entry(conf: &Config, mm: &MatcherManager, url: &str) -> Result<String, String> {
    let o = history_options(conf, mm, url).ok_or("cannot write history entry: config has no source options")?;
    let mut v = serde_json::to_value(&o).map_err(|e| e.to_string())?;
    if let Value::Object(m) = &mut v {
        m.insert(
            "time".into(),
            Value::String(chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)),
        );
    }
    let data = crate::util::to_go_json(&v).map_err(|e| e.to_string())?;
    let hash = hex::encode(sha2::Sha256::digest(data.as_bytes()));
    let dir = history_dir().join(&hash);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("options"), data).map_err(|e| e.to_string())?;
    Ok(hash)
}

pub fn search_hash(hash: &str) -> Result<(Vec<HistoryEntry>, usize), String> {
    if hash.len() < 6 {
        return Err("bad FFUFHASH value".into());
    }
    let part = hash[..5].to_lowercase();
    let pos = usize::from_str_radix(&hash[5..], 16).map_err(|_| "bad positional value in FFUFHASH".to_string())?;
    let entries = std::fs::read_dir(history_dir()).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if e.path().is_dir() && name.starts_with(&part) {
            let Ok(data) = std::fs::read(e.path().join("options")) else { continue };
            let Ok(v) = serde_json::from_slice::<Value>(&data) else { continue };
            let time = v.get("time").and_then(|t| t.as_str()).unwrap_or("").to_string();
            let mut opts = ConfigOptions::new();
            if let Ok(o) = serde_json::from_value::<ConfigOptions>(v) {
                opts = o;
            }
            out.push(HistoryEntry { options: opts, time });
        }
    }
    Ok((out, pos))
}

pub fn replayable(conf: &Config) -> Result<(), String> {
    for w in &conf.wordlists {
        if w == "-" || w.starts_with("-:") {
            return Err("stdin input was used for one of the wordlists".into());
        }
    }
    Ok(())
}
