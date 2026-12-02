//! Runtime configuration (`ffuf.Config` in Go) plus the config directories.

use crate::filter::MatcherManager;
use crate::options::ConfigOptions;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VarExtract {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub regex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    #[serde(skip)]
    pub compiled: Option<regex::bytes::Regex>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PreflightConfig {
    #[serde(default)]
    pub request_file: String,
    #[serde(default)]
    pub vars: Vec<VarExtract>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InputProviderConfig {
    pub name: String,
    pub keyword: String,
    pub value: String,
    pub encoders: String,
    pub template: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct OptRange {
    pub min: f64,
    pub max: f64,
    pub is_range: bool,
    pub has_delay: bool,
}

impl OptRange {
    pub fn parse(value: &str) -> Result<OptRange, String> {
        let mut o = OptRange::default();
        let d: Vec<&str> = value.split('-').collect();
        if d.len() > 2 {
            return Err("Delay needs to be either a single float: \"0.1\" or a range of floats, delimited by dash: \"0.1-0.8\"".into());
        } else if d.len() == 2 {
            o.is_range = true;
            o.has_delay = true;
            match (d[0].parse::<f64>(), d[1].parse::<f64>()) {
                (Ok(a), Ok(b)) => {
                    o.min = a;
                    o.max = b;
                }
                _ => return Err("Delay range min and max values need to be valid floats. For example: 0.1-0.5".into()),
            }
        } else if !value.is_empty() {
            o.has_delay = true;
            o.min = value
                .parse::<f64>()
                .map_err(|_| "Delay needs to be either a single float: \"0.1\" or a range of floats, delimited by dash: \"0.1-0.8\"".to_string())?;
        }
        Ok(o)
    }

    pub fn to_json(&self) -> Value {
        let v = if self.min == self.max {
            format!("{:.2}", self.min)
        } else {
            format!("{:.2}-{:.2}", self.min, self.max)
        };
        json!({ "value": v })
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub audit_log: String,
    pub autocalibration: bool,
    pub autocalibration_keyword: String,
    pub autocalibration_per_host: bool,
    pub autocalibration_strategies: Vec<String>,
    pub autocalibration_strings: Vec<String>,
    pub colors: bool,
    pub command_keywords: Vec<String>,
    pub command_line: String,
    pub config_file: String,
    pub data: String,
    pub debuglog: String,
    pub delay: OptRange,
    pub dirsearch_compat: bool,
    pub encoders: Vec<String>,
    pub extensions: Vec<String>,
    pub filter_mode: String,
    pub follow_redirects: bool,
    /// Sorted, like Go writes request headers on the wire.
    pub headers: BTreeMap<String, String>,
    pub ignore_body: bool,
    pub ignore_wordlist_comments: bool,
    pub input_mode: String,
    pub input_num: i64,
    pub input_providers: Vec<InputProviderConfig>,
    pub input_shell: String,
    pub json: bool,
    pub matcher_mode: String,
    pub maxtime: i64,
    pub maxtime_job: i64,
    pub method: String,
    pub noninteractive: bool,
    pub output_directory: String,
    pub output_file: String,
    pub output_format: String,
    pub output_skip_empty_file: bool,
    pub progress_frequency: u64,
    pub proxy_url: String,
    pub quiet: bool,
    pub rate: i64,
    pub raw: bool,
    pub recursion: bool,
    pub recursion_depth: i64,
    pub recursion_strategy: String,
    pub replay_proxy_url: String,
    pub request_file: String,
    pub request_proto: String,
    pub scraper_file: String,
    pub scrapers: String,
    pub sni: String,
    pub stop_on_403: bool,
    pub stop_on_all: bool,
    pub stop_on_errors: bool,
    pub threads: i64,
    pub timeout: i64,
    pub url: String,
    pub verbose: bool,
    pub wordlists: Vec<String>,
    pub http2: bool,
    pub client_cert: String,
    pub client_key: String,
    pub preflights: Vec<PreflightConfig>,
    pub postflights: Vec<PreflightConfig>,
    pub preflight_mode: String,
    pub preflight_error: String,
    pub preflight_anyhost: bool,
    pub options: Option<ConfigOptions>,
}

impl Config {
    pub fn new() -> Config {
        Config {
            audit_log: String::new(),
            autocalibration: false,
            autocalibration_keyword: "FUZZ".into(),
            autocalibration_per_host: false,
            autocalibration_strategies: vec![],
            autocalibration_strings: vec![],
            colors: false,
            command_keywords: vec![],
            command_line: String::new(),
            config_file: String::new(),
            data: String::new(),
            debuglog: String::new(),
            delay: OptRange::default(),
            dirsearch_compat: false,
            encoders: vec![],
            extensions: vec![],
            filter_mode: "or".into(),
            follow_redirects: false,
            headers: BTreeMap::new(),
            ignore_body: false,
            ignore_wordlist_comments: false,
            input_mode: "clusterbomb".into(),
            input_num: 100,
            input_providers: vec![],
            input_shell: String::new(),
            json: false,
            matcher_mode: "or".into(),
            maxtime: 0,
            maxtime_job: 0,
            method: String::new(),
            noninteractive: false,
            output_directory: String::new(),
            output_file: String::new(),
            output_format: String::new(),
            output_skip_empty_file: false,
            progress_frequency: 125,
            proxy_url: String::new(),
            quiet: false,
            rate: 0,
            raw: false,
            recursion: false,
            recursion_depth: 0,
            recursion_strategy: "default".into(),
            replay_proxy_url: String::new(),
            request_file: String::new(),
            request_proto: "https".into(),
            scraper_file: String::new(),
            scrapers: "all".into(),
            sni: String::new(),
            stop_on_403: false,
            stop_on_all: false,
            stop_on_errors: false,
            threads: 40,
            timeout: 10,
            url: String::new(),
            verbose: false,
            wordlists: vec![],
            http2: false,
            client_cert: String::new(),
            client_key: String::new(),
            preflights: vec![],
            postflights: vec![],
            preflight_mode: "per-request".into(),
            preflight_error: "abort".into(),
            preflight_anyhost: false,
            options: None,
        }
    }

    /// JSON representation matching Go's `json.Marshal(*ffuf.Config)` field
    /// names and order. `url` and `rate` are live values owned by the job.
    pub fn to_json(&self, mm: &MatcherManager, url: &str, rate: i64, output_file: &str) -> Value {
        json!({
            "auditlog": self.audit_log,
            "autocalibration": self.autocalibration,
            "autocalibration_keyword": self.autocalibration_keyword,
            "autocalibration_perhost": self.autocalibration_per_host,
            "autocalibration_strategies": self.autocalibration_strategies,
            "autocalibration_strings": self.autocalibration_strings,
            "colors": self.colors,
            "cmdline": self.command_line,
            "configfile": self.config_file,
            "postdata": self.data,
            "debuglog": self.debuglog,
            "delay": self.delay.to_json(),
            "dirsearch_compatibility": self.dirsearch_compat,
            "encoders": self.encoders,
            "extensions": self.extensions,
            "fmode": self.filter_mode,
            "follow_redirects": self.follow_redirects,
            "headers": self.headers,
            "ignorebody": self.ignore_body,
            "ignore_wordlist_comments": self.ignore_wordlist_comments,
            "inputmode": self.input_mode,
            "cmd_inputnum": self.input_num,
            "inputproviders": self.input_providers,
            "inputshell": self.input_shell,
            "json": self.json,
            "matchers": mm.to_json(),
            "mmode": self.matcher_mode,
            "maxtime": self.maxtime,
            "maxtime_job": self.maxtime_job,
            "method": self.method,
            "noninteractive": self.noninteractive,
            "outputdirectory": self.output_directory,
            "outputfile": output_file,
            "outputformat": self.output_format,
            "OutputSkipEmptyFile": self.output_skip_empty_file,
            "proxyurl": self.proxy_url,
            "quiet": self.quiet,
            "rate": rate,
            "raw": self.raw,
            "recursion": self.recursion,
            "recursion_depth": self.recursion_depth,
            "recursion_strategy": self.recursion_strategy,
            "replayproxyurl": self.replay_proxy_url,
            "requestfile": self.request_file,
            "requestproto": self.request_proto,
            "scraperfile": self.scraper_file,
            "scrapers": self.scrapers,
            "sni": self.sni,
            "stop_403": self.stop_on_403,
            "stop_all": self.stop_on_all,
            "stop_errors": self.stop_on_errors,
            "threads": self.threads,
            "timeout": self.timeout,
            "url": url,
            "verbose": self.verbose,
            "wordlists": self.wordlists,
            "http2": self.http2,
            "client-cert": self.client_cert,
            "client-key": self.client_key,
            "preflights": self.preflights,
            "postflights": self.postflights,
            "preflight_mode": self.preflight_mode,
            "preflight_error": self.preflight_error,
            "preflight_anyhost": self.preflight_anyhost,
        })
    }
}

// ---------------------------------------------------------------------------
// Config directories (adrg/xdg ConfigHome semantics)
// ---------------------------------------------------------------------------

static CONFIG_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn config_dir() -> PathBuf {
    CONFIG_DIR
        .get_or_init(|| {
            let base = if cfg!(windows) {
                dirs::data_local_dir()
            } else if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
                if x.is_empty() {
                    dirs::config_dir()
                } else {
                    Some(PathBuf::from(x))
                }
            } else {
                dirs::config_dir()
            };
            base.unwrap_or_else(|| PathBuf::from(".")).join("ffuf")
        })
        .clone()
}

pub fn history_dir() -> PathBuf {
    config_dir().join("history")
}
pub fn scraper_dir() -> PathBuf {
    config_dir().join("scraper")
}
pub fn autocalib_dir() -> PathBuf {
    config_dir().join("autocalibration")
}

pub fn check_or_create_config_dir() -> std::io::Result<()> {
    for d in [config_dir(), history_dir(), scraper_dir(), autocalib_dir()] {
        std::fs::create_dir_all(d)?;
    }
    setup_default_autocalibration_strategies()
}

fn setup_default_autocalibration_strategies() -> std::io::Result<()> {
    use crate::util::random_string as r;
    let basic = json!({
        "basic_admin": [format!("admin{}", r(16)), format!("admin{}", r(8))],
        "htaccess": [format!(".htaccess{}", r(16)), format!(".htaccess{}", r(8))],
        "basic_random": [r(16), r(8)],
    });
    let advanced = json!({
        "basic_admin": [format!("admin{}", r(16)), format!("admin{}", r(8))],
        "htaccess": [format!(".htaccess{}", r(16)), format!(".htaccess{}", r(8))],
        "basic_random": [r(16), r(8)],
        "admin_dir": [format!("admin{}/", r(16)), format!("admin{}/", r(8))],
        "random_dir": [format!("{}/", r(16)), format!("{}/", r(8))],
    });
    // Go returns after writing basic.json, so advanced.json only appears on the
    // second run; we write both on the first.
    let b = autocalib_dir().join("basic.json");
    if !b.is_file() {
        std::fs::write(&b, basic.to_string())?;
    }
    let a = autocalib_dir().join("advanced.json");
    if !a.is_file() {
        std::fs::write(&a, advanced.to_string())?;
    }
    Ok(())
}
