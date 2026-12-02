//! ConfigOptions (the raw, user-facing option set), its defaults, TOML config
//! file loading, the Go-compatible CLI flag parser, and the validation step
//! that turns options into a runtime `Config` (ConfigFromOptions in Go).

use crate::config::{Config, InputProviderConfig, OptRange, PreflightConfig, VarExtract};
use crate::util::{self, go_quote};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const VAR_SOURCE_AUTO: &str = "auto";
pub const VAR_SOURCES: [&str; 4] = ["form", "meta", "cookie", "header"];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConfigOptions {
    #[serde(rename = "filters")]
    pub filter: FilterOptions,
    pub general: GeneralOptions,
    pub http: HttpOptions,
    pub input: InputOptions,
    #[serde(rename = "matchers")]
    pub matcher: MatcherOptions,
    pub output: OutputOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct HttpOptions {
    #[serde(skip)]
    pub cookies: Vec<String>,
    pub data: String,
    pub follow_redirects: bool,
    pub headers: Vec<String>,
    pub ignore_body: bool,
    pub method: String,
    pub proxy_url: String,
    pub raw: bool,
    pub recursion: bool,
    pub recursion_depth: i64,
    pub recursion_strategy: String,
    pub replay_proxy_url: String,
    pub sni: String,
    pub timeout: i64,
    pub url: String,
    pub http2: bool,
    #[serde(rename = "client-cert")]
    pub client_cert: String,
    #[serde(rename = "client-key")]
    pub client_key: String,
    pub preflights: Vec<PreflightConfig>,
    pub postflights: Vec<PreflightConfig>,
    pub preflight_mode: String,
    pub preflight_error: String,
    pub preflight_anyhost: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GeneralOptions {
    pub autocalibration: bool,
    pub autocalibration_keyword: String,
    pub autocalibration_per_host: bool,
    pub autocalibration_strategies: Vec<String>,
    pub autocalibration_strings: Vec<String>,
    pub colors: bool,
    pub config_file: String,
    pub delay: String,
    pub json: bool,
    pub maxtime: i64,
    pub maxtime_job: i64,
    pub noninteractive: bool,
    pub quiet: bool,
    pub rate: i64,
    pub scraperfile: String,
    pub scrapers: String,
    #[serde(skip)]
    pub searchhash: String,
    #[serde(skip)]
    pub show_version: bool,
    pub stop_on_403: bool,
    pub stop_on_all: bool,
    pub stop_on_errors: bool,
    pub threads: i64,
    pub verbose: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct InputOptions {
    pub dirsearch_compat: bool,
    pub encoders: Vec<String>,
    pub extensions: String,
    pub ignore_wordlist_comments: bool,
    pub input_mode: String,
    pub input_num: i64,
    pub input_shell: String,
    pub input_commands: Vec<String>,
    pub request_file: String,
    pub request_proto: String,
    pub wordlists: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OutputOptions {
    pub audit_log: String,
    pub debug_log: String,
    pub output_directory: String,
    pub output_file: String,
    pub output_format: String,
    pub output_skip_empty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FilterOptions {
    pub mode: String,
    pub lines: String,
    pub regexp: String,
    pub size: String,
    pub status: String,
    pub time: String,
    pub words: String,
}

pub type MatcherOptions = FilterOptions;

impl ConfigOptions {
    pub fn new() -> ConfigOptions {
        let mut c = ConfigOptions::default();
        c.filter.mode = "or".into();
        c.general.autocalibration_keyword = "FUZZ".into();
        c.general.autocalibration_strategies = vec!["basic".into()];
        c.general.scrapers = "all".into();
        c.general.threads = 40;
        c.http.preflight_mode = "per-request".into();
        c.http.preflight_error = "abort".into();
        c.http.recursion_strategy = "default".into();
        c.http.timeout = 10;
        c.input.input_mode = "clusterbomb".into();
        c.input.input_num = 100;
        c.input.request_proto = "https".into();
        c.matcher.mode = "or".into();
        c.matcher.status = "200-299,301,302,307,401,403,405,500".into();
        c.output.output_format = "json".into();
        c
    }
}

// ---------------------------------------------------------------------------
// TOML config files. go-toml v1 matches a key against the `toml` tag, the Go
// field name, or the lower-cased Go field name. We reproduce that key set.
// ---------------------------------------------------------------------------

fn tget<'a>(t: &'a toml::Table, names: &[&str]) -> Option<&'a toml::Value> {
    for n in names {
        if let Some(v) = t.get(*n) {
            return Some(v);
        }
    }
    None
}

macro_rules! tfield {
    ($tbl:expr, $target:expr, str, $($n:expr),+) => {
        if let Some(v) = tget($tbl, &[$($n),+]) {
            $target = v.as_str().map(|s| s.to_string()).ok_or_else(|| format!("{}: expected string", [$($n),+][0]))?;
        }
    };
    ($tbl:expr, $target:expr, bool, $($n:expr),+) => {
        if let Some(v) = tget($tbl, &[$($n),+]) {
            $target = v.as_bool().ok_or_else(|| format!("{}: expected bool", [$($n),+][0]))?;
        }
    };
    ($tbl:expr, $target:expr, int, $($n:expr),+) => {
        if let Some(v) = tget($tbl, &[$($n),+]) {
            $target = v.as_integer().ok_or_else(|| format!("{}: expected integer", [$($n),+][0]))?;
        }
    };
    ($tbl:expr, $target:expr, list, $($n:expr),+) => {
        if let Some(v) = tget($tbl, &[$($n),+]) {
            let arr = v.as_array().ok_or_else(|| format!("{}: expected array", [$($n),+][0]))?;
            $target = arr.iter().map(|x| x.as_str().map(|s| s.to_string()).unwrap_or_else(|| x.to_string())).collect();
        }
    };
}

fn toml_flights(v: Option<&toml::Value>) -> Result<Option<Vec<PreflightConfig>>, String> {
    let v = match v {
        Some(v) => v,
        None => return Ok(None),
    };
    let arr = v.as_array().ok_or("preflights: expected array of tables")?;
    let mut out = Vec::new();
    for item in arr {
        let t = item.as_table().ok_or("preflights: expected table")?;
        let mut pf = PreflightConfig::default();
        tfield!(t, pf.request_file, str, "request_file");
        if let Some(vars) = t.get("vars").and_then(|v| v.as_array()) {
            for var in vars {
                let vt = var.as_table().ok_or("vars: expected table")?;
                let mut ve = VarExtract::default();
                tfield!(vt, ve.name, str, "name");
                tfield!(vt, ve.regex, str, "regex");
                tfield!(vt, ve.source, str, "source");
                tfield!(vt, ve.key, str, "key");
                pf.vars.push(ve);
            }
        }
        out.push(pf);
    }
    Ok(Some(out))
}

pub fn read_config(path: &str) -> (ConfigOptions, Result<(), String>) {
    let mut conf = ConfigOptions::new();
    let data = match std::fs::read_to_string(path) {
        Ok(d) => d,
        Err(e) => return (conf, Err(format!("open {}: {}", path, e))),
    };
    let res = apply_toml(&mut conf, &data);
    (conf, res)
}

fn apply_toml(c: &mut ConfigOptions, data: &str) -> Result<(), String> {
    let root: toml::Table = data.parse::<toml::Table>().map_err(|e| e.to_string())?;
    let empty = toml::Table::new();
    let sec = |names: &[&str]| -> &toml::Table {
        tget(&root, names).and_then(|v| v.as_table()).unwrap_or(&empty)
    };
    let h = sec(&["HTTP", "http"]);
    tfield!(h, c.http.cookies, list, "Cookies", "cookies");
    tfield!(h, c.http.data, str, "Data", "data");
    tfield!(h, c.http.follow_redirects, bool, "FollowRedirects", "followredirects");
    tfield!(h, c.http.headers, list, "Headers", "headers");
    tfield!(h, c.http.ignore_body, bool, "IgnoreBody", "ignorebody");
    tfield!(h, c.http.method, str, "Method", "method");
    tfield!(h, c.http.proxy_url, str, "ProxyURL", "proxyurl");
    tfield!(h, c.http.raw, bool, "Raw", "raw");
    tfield!(h, c.http.recursion, bool, "Recursion", "recursion");
    tfield!(h, c.http.recursion_depth, int, "RecursionDepth", "recursiondepth");
    tfield!(h, c.http.recursion_strategy, str, "RecursionStrategy", "recursionstrategy");
    tfield!(h, c.http.replay_proxy_url, str, "ReplayProxyURL", "replayproxyurl");
    tfield!(h, c.http.sni, str, "SNI", "sni");
    tfield!(h, c.http.timeout, int, "Timeout", "timeout");
    tfield!(h, c.http.url, str, "URL", "url");
    tfield!(h, c.http.http2, bool, "Http2", "http2");
    tfield!(h, c.http.client_cert, str, "ClientCert", "clientcert");
    tfield!(h, c.http.client_key, str, "ClientKey", "clientkey");
    if let Some(p) = toml_flights(h.get("preflights"))? {
        c.http.preflights = p;
    }
    if let Some(p) = toml_flights(h.get("postflights"))? {
        c.http.postflights = p;
    }
    tfield!(h, c.http.preflight_mode, str, "preflight_mode");
    tfield!(h, c.http.preflight_error, str, "preflight_error");
    tfield!(h, c.http.preflight_anyhost, bool, "preflight_anyhost");

    let g = sec(&["General", "general"]);
    tfield!(g, c.general.autocalibration, bool, "AutoCalibration", "autocalibration");
    tfield!(g, c.general.autocalibration_keyword, str, "AutoCalibrationKeyword", "autocalibrationkeyword");
    tfield!(g, c.general.autocalibration_per_host, bool, "AutoCalibrationPerHost", "autocalibrationperhost");
    tfield!(g, c.general.autocalibration_strategies, list, "AutoCalibrationStrategies", "autocalibrationstrategies");
    tfield!(g, c.general.autocalibration_strings, list, "AutoCalibrationStrings", "autocalibrationstrings");
    tfield!(g, c.general.colors, bool, "Colors", "colors");
    tfield!(g, c.general.delay, str, "Delay", "delay");
    tfield!(g, c.general.json, bool, "Json", "json");
    tfield!(g, c.general.maxtime, int, "MaxTime", "maxtime");
    tfield!(g, c.general.maxtime_job, int, "MaxTimeJob", "maxtimejob");
    tfield!(g, c.general.noninteractive, bool, "Noninteractive", "noninteractive");
    tfield!(g, c.general.quiet, bool, "Quiet", "quiet");
    tfield!(g, c.general.rate, int, "Rate", "rate");
    tfield!(g, c.general.scraperfile, str, "ScraperFile", "scraperfile");
    tfield!(g, c.general.scrapers, str, "Scrapers", "scrapers");
    tfield!(g, c.general.stop_on_403, bool, "StopOn403", "stopon403");
    tfield!(g, c.general.stop_on_all, bool, "StopOnAll", "stoponall");
    tfield!(g, c.general.stop_on_errors, bool, "StopOnErrors", "stoponerrors");
    tfield!(g, c.general.threads, int, "Threads", "threads");
    tfield!(g, c.general.verbose, bool, "Verbose", "verbose");

    let i = sec(&["Input", "input"]);
    tfield!(i, c.input.dirsearch_compat, bool, "DirSearchCompat", "dirsearchcompat");
    tfield!(i, c.input.encoders, list, "Encoders", "encoders");
    tfield!(i, c.input.extensions, str, "Extensions", "extensions");
    tfield!(i, c.input.ignore_wordlist_comments, bool, "IgnoreWordlistComments", "ignorewordlistcomments");
    tfield!(i, c.input.input_mode, str, "InputMode", "inputmode");
    tfield!(i, c.input.input_num, int, "InputNum", "inputnum");
    tfield!(i, c.input.input_shell, str, "InputShell", "inputshell");
    tfield!(i, c.input.input_commands, list, "Inputcommands", "inputcommands");
    tfield!(i, c.input.request_file, str, "Request", "request");
    tfield!(i, c.input.request_proto, str, "RequestProto", "requestproto");
    tfield!(i, c.input.wordlists, list, "Wordlists", "wordlists");

    let o = sec(&["Output", "output"]);
    tfield!(o, c.output.audit_log, str, "AuditLog", "auditlog");
    tfield!(o, c.output.debug_log, str, "DebugLog", "debuglog");
    tfield!(o, c.output.output_directory, str, "OutputDirectory", "outputdirectory");
    tfield!(o, c.output.output_file, str, "OutputFile", "outputfile");
    tfield!(o, c.output.output_format, str, "OutputFormat", "outputformat");
    tfield!(o, c.output.output_skip_empty, bool, "OutputSkipEmptyFile", "outputskipemptyfile");

    for (target, names) in [
        (&mut c.filter, ["Filter", "filter"]),
        (&mut c.matcher, ["Matcher", "matcher"]),
    ] {
        let f = sec(&names);
        tfield!(f, target.mode, str, "Mode", "mode");
        tfield!(f, target.lines, str, "Lines", "lines");
        tfield!(f, target.regexp, str, "Regexp", "regexp");
        tfield!(f, target.size, str, "Size", "size");
        tfield!(f, target.status, str, "Status", "status");
        tfield!(f, target.time, str, "Time", "time");
        tfield!(f, target.words, str, "Words", "words");
    }
    Ok(())
}

pub fn read_default_config() -> (ConfigOptions, Result<(), String>) {
    let _ = crate::config::check_or_create_config_dir();
    let mut conffile = crate::config::config_dir().join("ffufrc");
    if !conffile.is_file() {
        if let Some(home) = dirs::home_dir() {
            conffile = home.join(".ffufrc");
        }
    }
    read_config(&conffile.to_string_lossy())
}

// ---------------------------------------------------------------------------
// CLI flags (Go `flag` package semantics)
// ---------------------------------------------------------------------------

pub const SECTION_HTTP: &str = "http";
pub const SECTION_GENERAL: &str = "general";
pub const SECTION_COMPAT: &str = "compat";
pub const SECTION_MATCHER: &str = "matcher";
pub const SECTION_FILTER: &str = "filter";
pub const SECTION_INPUT: &str = "input";
pub const SECTION_OUTPUT: &str = "output";

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Bool,
    Int,
    Str,
    /// appends each occurrence verbatim
    Multi,
    /// appends, comma-splitting each occurrence
    Wordlist,
    /// replaces default on first use, then appends comma-split values
    CsvReplace,
    /// custom callback (preflight family); value required
    Func,
    /// accepted-and-ignored bool
    DummyBool,
}

type Setter = fn(&mut ConfigOptions, &str, &mut FlagState) -> Result<(), String>;
type Getter = fn(&ConfigOptions) -> String;

pub struct FlagDef {
    pub name: &'static str,
    pub section: &'static str,
    pub hidden: bool,
    pub kind: Kind,
    pub usage: &'static str,
    pub set: Setter,
    pub default: Getter,
}

#[derive(Default)]
pub struct FlagState {
    csv_replaced: HashSet<&'static str>,
}

fn parse_go_bool(v: &str) -> Result<bool, String> {
    match v {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err("parse error".into()),
    }
}

fn parse_go_int(v: &str) -> Result<i64, String> {
    let (neg, s) = match v.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, v.strip_prefix('+').unwrap_or(v)),
    };
    let s = s.replace('_', "");
    let r = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(h, 16)
    } else if let Some(b) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        i64::from_str_radix(b, 2)
    } else if let Some(o) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        i64::from_str_radix(o, 8)
    } else if s.len() > 1 && s.starts_with('0') {
        i64::from_str_radix(&s[1..], 8)
    } else {
        s.parse::<i64>()
    };
    r.map(|n| if neg { -n } else { n }).map_err(|_| "parse error".into())
}

macro_rules! fb {
    ($name:expr, $sec:expr, $usage:expr, $($f:ident).+) => {
        FlagDef { name: $name, section: $sec, hidden: false, kind: Kind::Bool, usage: $usage,
            set: |o, v, _| { o.$($f).+ = parse_go_bool(v)?; Ok(()) },
            default: |o| o.$($f).+.to_string() }
    };
}
macro_rules! fi {
    ($name:expr, $sec:expr, $usage:expr, $($f:ident).+) => {
        FlagDef { name: $name, section: $sec, hidden: false, kind: Kind::Int, usage: $usage,
            set: |o, v, _| { o.$($f).+ = parse_go_int(v)?; Ok(()) },
            default: |o| o.$($f).+.to_string() }
    };
}
macro_rules! fs_ {
    ($name:expr, $sec:expr, $usage:expr, $($f:ident).+) => {
        FlagDef { name: $name, section: $sec, hidden: false, kind: Kind::Str, usage: $usage,
            set: |o, v, _| { o.$($f).+ = v.to_string(); Ok(()) },
            default: |o| o.$($f).+.clone() }
    };
}
macro_rules! fm {
    ($name:expr, $sec:expr, $usage:expr, $($f:ident).+) => {
        FlagDef { name: $name, section: $sec, hidden: false, kind: Kind::Multi, usage: $usage,
            set: |o, v, _| { o.$($f).+.push(v.to_string()); Ok(()) },
            default: |_| String::new() }
    };
}
macro_rules! fw {
    ($name:expr, $sec:expr, $usage:expr, $($f:ident).+) => {
        FlagDef { name: $name, section: $sec, hidden: false, kind: Kind::Wordlist, usage: $usage,
            set: |o, v, _| { o.$($f).+.extend(v.split(',').map(|s| s.to_string())); Ok(()) },
            default: |_| String::new() }
    };
}

fn hidden(mut f: FlagDef, name: &'static str) -> FlagDef {
    f.name = name;
    f.section = SECTION_COMPAT;
    f.hidden = true;
    f
}

pub fn flag_registry() -> Vec<FlagDef> {
    use SECTION_FILTER as FI;
    use SECTION_GENERAL as G;
    use SECTION_HTTP as H;
    use SECTION_INPUT as I;
    use SECTION_MATCHER as M;
    use SECTION_OUTPUT as O;
    let cookie_usage = "Cookie data \"NAME1=VALUE1; NAME2=VALUE2\" for copy as curl functionality.";
    let mut v: Vec<FlagDef> = vec![
        fm!("b", H, "Cookie data \"NAME1=VALUE1; NAME2=VALUE2\" for copy as curl functionality.", http.cookies),
        fs_!("d", H, "POST data", http.data),
        fb!("r", H, "Follow redirects", http.follow_redirects),
        fm!("H", H, "Header \"Name: Value\", separated by colon. Multiple -H flags are accepted.", http.headers),
        fb!("ignore-body", H, "Do not fetch the response content.", http.ignore_body),
        fs_!("X", H, "HTTP method to use", http.method),
        fs_!("x", H, "Proxy URL (SOCKS5 or HTTP). For example: http://127.0.0.1:8080 or socks5://127.0.0.1:8080", http.proxy_url),
        fb!("raw", H, "Do not encode URI", http.raw),
        fb!("recursion", H, "Scan recursively. Only FUZZ keyword is supported, and URL (-u) has to end in it.", http.recursion),
        fi!("recursion-depth", H, "Maximum recursion depth.", http.recursion_depth),
        fs_!("recursion-strategy", H, "Recursion strategy: \"default\" for a redirect based, and \"greedy\" to recurse on all matches", http.recursion_strategy),
        fs_!("replay-proxy", H, "Replay matched requests using this proxy.", http.replay_proxy_url),
        fs_!("sni", H, "Target TLS SNI, does not support FUZZ keyword", http.sni),
        fi!("timeout", H, "HTTP request timeout in seconds.", http.timeout),
        fs_!("u", H, "Target URL", http.url),
        fb!("http2", H, "Use HTTP2 protocol", http.http2),
        fs_!("cc", H, "Client cert for authentication. Client key needs to be defined as well for this to work", http.client_cert),
        fs_!("ck", H, "Client key for authentication. Client certificate needs to be defined as well for this to work", http.client_key),
        fs_!("preflight-mode", H, "Preflight execution mode: \"per-request\" or \"per-thread\"", http.preflight_mode),
        fs_!("preflight-error", H, "Preflight error handling: \"abort\" or \"ignore\"", http.preflight_error),
        fb!("preflight-anyhost", H, "Allow a -preflight-var value to change a flight request's scheme, host or port. Off by default: those values come from the scanned target.", http.preflight_anyhost),
        // general
        fb!("ac", G, "Automatically calibrate filtering options", general.autocalibration),
        fs_!("ack", G, "Autocalibration keyword", general.autocalibration_keyword),
        fb!("ach", G, "Per host autocalibration", general.autocalibration_per_host),
        FlagDef { name: "acs", section: G, hidden: false, kind: Kind::CsvReplace,
            usage: "Custom auto-calibration strategies. Can be used multiple times. Implies -ac",
            set: |o, v, st| {
                if st.csv_replaced.insert("acs") { o.general.autocalibration_strategies.clear(); }
                o.general.autocalibration_strategies.extend(v.split(',').map(|s| s.to_string()));
                Ok(())
            }, default: |_| String::new() },
        fm!("acc", G, "Custom auto-calibration string. Can be used multiple times. Implies -ac", general.autocalibration_strings),
        fb!("c", G, "Colorize output.", general.colors),
        fs_!("config", G, "Load configuration from a file", general.config_file),
        fs_!("p", G, "Seconds of delay between requests, or a range of random delay. For example \"0.1\" or \"0.1-2.0\"", general.delay),
        fb!("json", G, "JSON output, printing newline-delimited JSON records", general.json),
        fi!("maxtime", G, "Maximum running time in seconds for entire process.", general.maxtime),
        fi!("maxtime-job", G, "Maximum running time in seconds per job.", general.maxtime_job),
        fb!("noninteractive", G, "Disable the interactive console functionality", general.noninteractive),
        fb!("s", G, "Do not print additional information (silent mode)", general.quiet),
        fi!("rate", G, "Rate of requests per second", general.rate),
        fs_!("scraperfile", G, "Custom scraper file path", general.scraperfile),
        fs_!("scrapers", G, "Active scraper groups", general.scrapers),
        fs_!("search", G, "Search for a FFUFHASH payload from ffuf history", general.searchhash),
        fb!("V", G, "Show version information.", general.show_version),
        fb!("sf", G, "Stop when > 95% of responses return 403 Forbidden", general.stop_on_403),
        fb!("sa", G, "Stop on all error cases. Implies -sf and -se.", general.stop_on_all),
        fb!("se", G, "Stop on spurious errors", general.stop_on_errors),
        fi!("t", G, "Number of concurrent threads.", general.threads),
        fb!("v", G, "Verbose output, printing full URL and redirect location (if any) with the results.", general.verbose),
        // input
        fb!("D", I, "DirSearch wordlist compatibility mode. Used in conjunction with -e flag.", input.dirsearch_compat),
        fw!("enc", I, "Encoders for keywords, eg. 'FUZZ:urlencode b64encode'", input.encoders),
        fs_!("e", I, "Comma separated list of extensions. Extends FUZZ keyword.", input.extensions),
        fb!("ic", I, "Ignore wordlist comments", input.ignore_wordlist_comments),
        fs_!("mode", I, "Multi-wordlist operation mode. Available modes: clusterbomb, pitchfork, sniper", input.input_mode),
        fi!("input-num", I, "Number of inputs to test. Used in conjunction with --input-cmd.", input.input_num),
        fs_!("input-shell", I, "Shell to be used for running command", input.input_shell),
        fm!("input-cmd", I, "Command producing the input. --input-num is required when using this input method. Overrides -w.", input.input_commands),
        fs_!("request", I, "File containing the raw http request", input.request_file),
        fs_!("request-proto", I, "Protocol to use along with raw request", input.request_proto),
        fw!("w", I, "Wordlist file path and (optional) keyword separated by colon. eg. '/path/to/wordlist:KEYWORD'", input.wordlists),
        // output
        fs_!("audit-log", O, "Write audit log containing all requests, responses and config", output.audit_log),
        fs_!("debug-log", O, "Write all of the internal logging to the specified file.", output.debug_log),
        fs_!("od", O, "Directory path to store matched results to.", output.output_directory),
        fs_!("o", O, "Write output to file", output.output_file),
        fs_!("of", O, "Output file format. Available formats: json, ejson, html, md, csv, ecsv (or, 'all' for all formats)", output.output_format),
        fb!("or", O, "Don't create the output file if we don't have results", output.output_skip_empty),
        // filter
        fs_!("fmode", FI, "Filter set operator. Either of: and, or", filter.mode),
        fs_!("fl", FI, "Filter by amount of lines in response. Comma separated list of line counts and ranges", filter.lines),
        fs_!("fr", FI, "Filter regexp", filter.regexp),
        fs_!("fs", FI, "Filter HTTP response size. Comma separated list of sizes and ranges", filter.size),
        fs_!("fc", FI, "Filter HTTP status codes from response. Comma separated list of codes and ranges", filter.status),
        fs_!("ft", FI, "Filter by number of milliseconds to the first response byte, either greater or less than. EG: >100 or <100", filter.time),
        fs_!("fw", FI, "Filter by amount of words in response. Comma separated list of word counts and ranges", filter.words),
        // matcher
        fs_!("mmode", M, "Matcher set operator. Either of: and, or", matcher.mode),
        fs_!("ml", M, "Match amount of lines in response", matcher.lines),
        fs_!("mr", M, "Match regexp", matcher.regexp),
        fs_!("ms", M, "Match HTTP response size", matcher.size),
        fs_!("mc", M, "Match HTTP status codes, or \"all\" for everything.", matcher.status),
        fs_!("mt", M, "Match how many milliseconds to the first response byte, either greater or less than. EG: >100 or <100", matcher.time),
        fs_!("mw", M, "Match amount of words in response", matcher.words),
    ];
    // compat aliases (bind the same field, hidden)
    v.push(hidden(fm!("b", H, "", http.cookies), "cookie"));
    v.last_mut().unwrap().usage = cookie_usage;
    for alias in ["data", "data-ascii", "data-binary"] {
        v.push(hidden(fs_!("d", H, "POST data", http.data), alias));
    }
    // dummy compat flags
    for (n, def) in [("compressed", true), ("i", true), ("k", false)] {
        v.push(FlagDef {
            name: n,
            section: SECTION_COMPAT,
            hidden: true,
            kind: Kind::DummyBool,
            usage: if n == "k" { "Dummy flag for backwards compatibility" } else { "Dummy flag for copy as curl functionality (ignored)" },
            set: |_, v, _| parse_go_bool(v).map(|_| ()),
            default: if def { |_| "true".to_string() } else { |_| "false".to_string() },
        });
    }
    // preflight family
    v.push(FlagDef { name: "preflight", section: H, hidden: false, kind: Kind::Func,
        usage: "Raw HTTP request file to run before each fuzzing request (repeatable, order matters). Inherits main config headers, including -H auth and -b cookies.",
        set: |o, v, _| {
            if v.is_empty() { return Err("-preflight requires a request file path".into()); }
            o.http.preflights.push(PreflightConfig { request_file: v.into(), vars: vec![] });
            Ok(())
        }, default: |_| String::new() });
    v.push(FlagDef { name: "preflight-var", section: H, hidden: false, kind: Kind::Func,
        usage: "Extract a variable from the preceding -preflight response: \"NAME:regex\", matched against the body, then the headers (repeatable)",
        set: |o, v, _| append_flight_var(&mut o.http.preflights, "-preflight-var", "-preflight", v),
        default: |_| String::new() });
    v.push(FlagDef { name: "postflight", section: H, hidden: false, kind: Kind::Func,
        usage: "Raw HTTP request file to run after each fuzzing request (repeatable, order matters). Inherits main config headers, including -H auth and -b cookies.",
        set: |o, v, _| {
            if v.is_empty() { return Err("-postflight requires a request file path".into()); }
            o.http.postflights.push(PreflightConfig { request_file: v.into(), vars: vec![] });
            Ok(())
        }, default: |_| String::new() });
    v.push(FlagDef { name: "postflight-var", section: H, hidden: false, kind: Kind::Func,
        usage: "Extract a variable from the preceding -postflight response: \"NAME:regex\", matched against the body, then the headers (repeatable)",
        set: |o, v, _| append_flight_var(&mut o.http.postflights, "-postflight-var", "-postflight", v),
        default: |_| String::new() });
    v.push(FlagDef { name: "preflight-var-auto", section: H, hidden: false, kind: Kind::Func,
        usage: "Extract a variable from the preceding -preflight response by name: \"NAME:key\" tries form field, meta tag, cookie and header; \"NAME:[form|meta|cookie|header]key\" pins the source (repeatable)",
        set: |o, v, _| append_flight_var_auto(&mut o.http.preflights, "-preflight-var-auto", "-preflight", v),
        default: |_| String::new() });
    v.push(FlagDef { name: "postflight-var-auto", section: H, hidden: false, kind: Kind::Func,
        usage: "Extract a variable from the preceding -postflight response by name, like -preflight-var-auto (repeatable)",
        set: |o, v, _| append_flight_var_auto(&mut o.http.postflights, "-postflight-var-auto", "-postflight", v),
        default: |_| String::new() });
    v
}

fn parse_var_spec(spec: &str) -> Option<(String, String)> {
    let idx = spec.find(':')?;
    if idx == 0 || idx == spec.len() - 1 {
        return None;
    }
    Some((spec[..idx].to_string(), spec[idx + 1..].to_string()))
}

fn append_flight_var(chain: &mut [PreflightConfig], var_flag: &str, file_flag: &str, spec: &str) -> Result<(), String> {
    let last = chain
        .last_mut()
        .ok_or_else(|| format!("{} {} has no preceding {}", var_flag, go_quote(spec), file_flag))?;
    let (name, regex) = parse_var_spec(spec).ok_or_else(|| {
        format!("{} value {} must be \"NAME:regex\" with a non-empty name and regex", var_flag, go_quote(spec))
    })?;
    last.vars.push(VarExtract { name, regex, ..Default::default() });
    Ok(())
}

fn append_flight_var_auto(chain: &mut [PreflightConfig], var_flag: &str, file_flag: &str, spec: &str) -> Result<(), String> {
    let last = chain
        .last_mut()
        .ok_or_else(|| format!("{} {} has no preceding {}", var_flag, go_quote(spec), file_flag))?;
    let (name, sel) = parse_var_spec(spec).ok_or_else(|| {
        format!(
            "{} value {} must be \"NAME:key\" or \"NAME:[source]key\" with a non-empty name and key",
            var_flag,
            go_quote(spec)
        )
    })?;
    let (source, key) = parse_var_selector(&sel).map_err(|e| format!("{} value {}: {}", var_flag, go_quote(spec), e))?;
    last.vars.push(VarExtract { name, source, key, ..Default::default() });
    Ok(())
}

pub fn parse_var_selector(sel: &str) -> Result<(String, String), String> {
    if !sel.starts_with('[') {
        return Ok((VAR_SOURCE_AUTO.into(), sel.into()));
    }
    let end = sel
        .find(']')
        .ok_or_else(|| format!("unterminated source tag, want [{}]key", VAR_SOURCES.join("|")))?;
    let (source, key) = (&sel[1..end], &sel[end + 1..]);
    validate_var_source(source, key)?;
    Ok((source.into(), key.into()))
}

pub fn validate_var_source(source: &str, key: &str) -> Result<(), String> {
    if source != VAR_SOURCE_AUTO && !VAR_SOURCES.contains(&source) {
        return Err(format!("unknown source {}, want one of {}", go_quote(source), VAR_SOURCES.join(", ")));
    }
    if key.is_empty() {
        return Err(format!("source {} needs a non-empty key", go_quote(source)));
    }
    Ok(())
}

pub enum ParseOutcome {
    Ok(HashSet<String>),
    Help,
    Error(String),
}

/// Parses `args` (without argv[0]) into `opts` with Go `flag` semantics.
/// Returns the set of flag names explicitly given on the command line.
pub fn parse_flags(args: &[String], opts: &mut ConfigOptions) -> ParseOutcome {
    let reg = flag_registry();
    let mut state = FlagState::default();
    let mut seen = HashSet::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.len() < 2 || !a.starts_with('-') {
            break; // first non-flag argument terminates parsing
        }
        let mut name = &a[1..];
        if name.starts_with('-') {
            name = &name[1..];
            if name.is_empty() {
                break; // "--" terminator
            }
        }
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            return ParseOutcome::Error(format!("bad flag syntax: {}", a));
        }
        let (name, inline_val) = match name.find('=') {
            Some(p) => (&name[..p], Some(&name[p + 1..])),
            None => (name, None),
        };
        i += 1;
        let def = match reg.iter().find(|f| f.name == name) {
            Some(d) => d,
            None => {
                if name == "help" || name == "h" {
                    return ParseOutcome::Help;
                }
                return ParseOutcome::Error(format!("flag provided but not defined: -{}", name));
            }
        };
        let value: String = if matches!(def.kind, Kind::Bool | Kind::DummyBool) {
            inline_val.unwrap_or("true").to_string()
        } else if let Some(v) = inline_val {
            v.to_string()
        } else if i < args.len() {
            i += 1;
            args[i - 1].clone()
        } else {
            return ParseOutcome::Error(format!("flag needs an argument: -{}", name));
        };
        if let Err(e) = (def.set)(opts, &value, &mut state) {
            let msg = if matches!(def.kind, Kind::Bool | Kind::DummyBool | Kind::Int) {
                format!("invalid value {} for flag -{}: {}", go_quote(&value), name, e)
            } else {
                format!("invalid value {} for flag -{}: {}", go_quote(&value), name, e)
            };
            return ParseOutcome::Error(msg);
        }
        seen.insert(name.to_string());
    }
    ParseOutcome::Ok(seen)
}

// ---------------------------------------------------------------------------
// ConfigFromOptions
// ---------------------------------------------------------------------------

pub struct MultiError(pub Vec<String>);

impl MultiError {
    pub fn new() -> Self {
        MultiError(vec![])
    }
    pub fn add(&mut self, e: impl Into<String>) {
        self.0.push(e.into())
    }
    pub fn error_or_none(&self) -> Option<String> {
        if self.0.is_empty() {
            return None;
        }
        let mut s = format!("{} errors occured.\n", self.0.len());
        for e in &self.0 {
            s.push_str(&format!("\t* {}\n", e));
        }
        Some(s)
    }
}

pub fn config_from_options(p: &ConfigOptions, cmdline: &str) -> (Config, Option<String>) {
    let mut errs = MultiError::new();
    let mut conf = Config::new();

    if p.http.url.is_empty() && p.input.request_file.is_empty() {
        errs.add("-u flag or -request flag is required");
    }
    if !p.input.extensions.is_empty() {
        conf.extensions = p.input.extensions.split(',').map(String::from).collect();
    }
    let mut effective_headers = p.http.headers.clone();
    if !p.http.cookies.is_empty() {
        effective_headers.push(format!("Cookie: {}", p.http.cookies.join("; ")));
    }

    conf.input_mode = p.input.input_mode.clone();
    if !["clusterbomb", "pitchfork", "sniper"].contains(&conf.input_mode.as_str()) {
        errs.add(format!("Input mode (-mode) {} not recognized", conf.input_mode));
    }
    let mut template = "";
    if conf.input_mode == "sniper" {
        template = "§";
        if p.input.wordlists.len() > 1 {
            errs.add("sniper mode only supports one wordlist");
        }
        if p.input.input_commands.len() > 1 {
            errs.add("sniper mode only supports one input command");
        }
    }
    let mut tmp_encoders = std::collections::HashMap::new();
    for e in &p.input.encoders {
        if e.contains(':') {
            let mut sp = e.split(':');
            let k = sp.next().unwrap_or("").to_string();
            let v = sp.next().unwrap_or("").to_string();
            tmp_encoders.insert(k, v);
        }
    }
    let mut tmp_wordlists = Vec::new();
    for v in &p.input.wordlists {
        let mut wl: Vec<String> = if cfg!(windows) {
            if util::file_exists(v) {
                vec![v.clone()]
            } else {
                let filepart = match v.rfind(':') {
                    Some(i) => &v[..i],
                    None => v.as_str(),
                };
                if util::file_exists(filepart) {
                    let kw = &v[v.rfind(':').map(|i| i + 1).unwrap_or(0)..];
                    vec![filepart.to_string(), kw.to_string()]
                } else {
                    vec![v.clone()]
                }
            }
        } else {
            v.splitn(2, ':').map(String::from).collect()
        };
        if wl[0] != "-" {
            wl[0] = util::abs_path(&wl[0]);
        }
        if wl.len() == 2 {
            if conf.input_mode == "sniper" {
                errs.add("sniper mode does not support wordlist keywords");
            } else {
                conf.input_providers.push(InputProviderConfig {
                    name: "wordlist".into(),
                    value: wl[0].clone(),
                    keyword: wl[1].clone(),
                    encoders: tmp_encoders.get(&wl[1]).cloned().unwrap_or_default(),
                    template: String::new(),
                });
            }
        } else {
            conf.input_providers.push(InputProviderConfig {
                name: "wordlist".into(),
                value: wl[0].clone(),
                keyword: "FUZZ".into(),
                encoders: tmp_encoders.get("FUZZ").cloned().unwrap_or_default(),
                template: template.into(),
            });
        }
        tmp_wordlists.push(wl.join(":"));
    }
    conf.wordlists = tmp_wordlists;

    for v in &p.input.input_commands {
        let ic: Vec<&str> = v.splitn(2, ':').collect();
        if ic.len() == 2 {
            if conf.input_mode == "sniper" {
                errs.add("sniper mode does not support command keywords");
            } else {
                conf.input_providers.push(InputProviderConfig {
                    name: "command".into(),
                    value: ic[0].into(),
                    keyword: ic[1].into(),
                    encoders: tmp_encoders.get(ic[1]).cloned().unwrap_or_default(),
                    template: String::new(),
                });
                // NB: Go records the command (ic[0]) here, not the keyword. Kept for parity.
                conf.command_keywords.push(ic[0].into());
            }
        } else {
            conf.input_providers.push(InputProviderConfig {
                name: "command".into(),
                value: ic[0].into(),
                keyword: "FUZZ".into(),
                encoders: tmp_encoders.get("FUZZ").cloned().unwrap_or_default(),
                template: template.into(),
            });
            conf.command_keywords.push("FUZZ".into());
        }
    }
    if conf.input_providers.is_empty() {
        errs.add("Either -w or --input-cmd flag is required");
    }

    if !p.input.request_file.is_empty() {
        if let Err(e) = parse_raw_request(p, &mut conf) {
            errs.add(format!("Could not parse raw request: {}", e));
        }
    }
    if !p.http.url.is_empty() {
        conf.url = p.http.url.clone();
    }
    if !p.http.sni.is_empty() {
        conf.sni = p.http.sni.clone();
    }
    if !p.http.client_cert.is_empty() {
        conf.client_cert = p.http.client_cert.clone();
    }
    if !p.http.client_key.is_empty() {
        conf.client_key = p.http.client_key.clone();
    }

    for v in &effective_headers {
        let hs: Vec<&str> = v.splitn(2, ':').collect();
        if hs.len() == 2 {
            let mut canonical = true;
            for a in &conf.command_keywords {
                if hs[0].contains(a.as_str()) {
                    canonical = false;
                }
            }
            if canonical {
                for b in &conf.input_providers {
                    if hs[0].contains(b.keyword.as_str()) {
                        canonical = false;
                    }
                }
            }
            let key = if canonical {
                util::canonical_header_key(hs[0].trim())
            } else {
                hs[0].trim().to_string()
            };
            conf.headers.insert(key, hs[1].trim().to_string());
        } else {
            errs.add("Header defined by -H needs to have a value. \":\" should be used as a separator");
        }
    }

    // delay
    match OptRange::parse(&p.general.delay) {
        Ok(d) => conf.delay = d,
        Err(e) => errs.add(e),
    }

    if !p.http.proxy_url.is_empty() {
        let pu = util::split_url(&p.http.proxy_url);
        if !["http", "https", "socks5"].contains(&pu.scheme) || pu.host.is_empty() && !p.http.proxy_url.contains("//") {
            errs.add("Bad proxy url (-x) format. Expected http, https or socks5 url");
        } else {
            conf.proxy_url = p.http.proxy_url.clone();
        }
    }
    if !p.http.replay_proxy_url.is_empty() {
        let pu = util::split_url(&p.http.replay_proxy_url);
        if !["http", "https", "socks5", "socks5h"].contains(&pu.scheme) {
            errs.add("Bad replay-proxy url (-replay-proxy) format. Expected http, https or socks5 url");
        } else {
            conf.replay_proxy_url = p.http.replay_proxy_url.clone();
        }
    }

    if !p.output.output_file.is_empty() {
        let formats = ["all", "json", "ejson", "html", "md", "csv", "ecsv"];
        if formats.contains(&p.output.output_format.as_str()) {
            conf.output_format = p.output.output_format.clone();
        } else {
            errs.add(format!("Unknown output file format (-of): {}", p.output.output_format));
        }
    }

    if !p.general.autocalibration_strings.is_empty() {
        conf.autocalibration_strings = p.general.autocalibration_strings.clone();
    }
    conf.rate = p.general.rate.max(0);

    if conf.method.is_empty() {
        conf.method = if p.http.method.is_empty() { "GET".into() } else { p.http.method.clone() };
    } else if !p.http.method.is_empty() {
        conf.method = p.http.method.clone();
    }
    if !p.http.data.is_empty() {
        conf.data = p.http.data.clone();
    }

    conf.ignore_wordlist_comments = p.input.ignore_wordlist_comments;
    conf.dirsearch_compat = p.input.dirsearch_compat;
    conf.colors = p.general.colors;
    conf.input_num = p.input.input_num;
    conf.input_shell = p.input.input_shell.clone();
    conf.audit_log = p.output.audit_log.clone();
    conf.output_file = p.output.output_file.clone();
    conf.output_directory = p.output.output_directory.clone();
    conf.output_skip_empty_file = p.output.output_skip_empty;
    conf.ignore_body = p.http.ignore_body;
    conf.quiet = p.general.quiet;
    conf.scraper_file = p.general.scraperfile.clone();
    conf.scrapers = p.general.scrapers.clone();
    conf.stop_on_403 = p.general.stop_on_403;
    conf.stop_on_all = p.general.stop_on_all;
    conf.stop_on_errors = p.general.stop_on_errors;
    conf.follow_redirects = p.http.follow_redirects;
    conf.raw = p.http.raw;
    conf.recursion = p.http.recursion;
    conf.recursion_depth = p.http.recursion_depth;
    conf.recursion_strategy = p.http.recursion_strategy.clone();
    conf.autocalibration = p.general.autocalibration;
    conf.autocalibration_per_host = p.general.autocalibration_per_host;
    conf.autocalibration_strategies = p.general.autocalibration_strategies.clone();
    conf.autocalibration_keyword = p.general.autocalibration_keyword.clone();
    conf.threads = p.general.threads;
    conf.timeout = p.http.timeout;
    conf.maxtime = p.general.maxtime;
    conf.maxtime_job = p.general.maxtime_job;
    conf.noninteractive = p.general.noninteractive;
    conf.verbose = p.general.verbose;
    conf.json = p.general.json;
    conf.http2 = p.http.http2;
    conf.preflight_anyhost = p.http.preflight_anyhost;
    conf.preflights = p.http.preflights.clone();
    conf.postflights = p.http.postflights.clone();

    // NB: in Go the -acc/-acs "imply -ac" assignments are overwritten by the
    // plain `conf.AutoCalibration = parseOpts.General.AutoCalibration` copy
    // that follows them, so -acs alone does not enable calibration (the default
    // strategy list is non-empty). -acc is honoured by the engine through
    // autocalibration_strings. We keep the observable Go behaviour but honour
    // the documented "implies -ac" for -acc, which Go's engine also does
    // implicitly when strings are present.
    if !p.general.autocalibration_strings.is_empty() {
        conf.autocalibration = true;
    }

    match p.http.preflight_mode.as_str() {
        "" | "per-request" => conf.preflight_mode = "per-request".into(),
        "per-thread" => conf.preflight_mode = "per-thread".into(),
        other => errs.add(format!(
            "-preflight-mode must be \"per-request\" or \"per-thread\", got {}",
            go_quote(other)
        )),
    }
    match p.http.preflight_error.as_str() {
        "" | "abort" => conf.preflight_error = "abort".into(),
        "ignore" => conf.preflight_error = "ignore".into(),
        other => errs.add(format!("-preflight-error must be \"abort\" or \"ignore\", got {}", go_quote(other))),
    }

    for (kind, flights) in [("preflight", &mut conf.preflights), ("postflight", &mut conf.postflights)] {
        for (i, pf) in flights.iter_mut().enumerate() {
            if let Err(e) = std::fs::metadata(&pf.request_file) {
                errs.add(format!("{} request file #{} {}: {}", kind, i + 1, go_quote(&pf.request_file), e));
            }
            for ve in pf.vars.iter_mut() {
                if !ve.source.is_empty() {
                    if !ve.regex.is_empty() {
                        errs.add(format!("{} #{} var {}: set either regex or source, not both", kind, i + 1, go_quote(&ve.name)));
                    } else if let Err(e) = validate_var_source(&ve.source, &ve.key) {
                        errs.add(format!("{} #{} var {}: {}", kind, i + 1, go_quote(&ve.name), e));
                    }
                    continue;
                }
                if ve.regex.is_empty() {
                    errs.add(format!("{} #{} var {}: needs a regex or a source", kind, i + 1, go_quote(&ve.name)));
                    continue;
                }
                match regex::bytes::Regex::new(&ve.regex) {
                    Ok(re) => ve.compiled = Some(re),
                    Err(e) => errs.add(format!(
                        "{} #{} var {}: invalid regex {}: {}",
                        kind,
                        i + 1,
                        go_quote(&ve.name),
                        go_quote(&ve.regex),
                        e
                    )),
                }
            }
        }
    }

    let fmode_ok = ["and", "or"].contains(&p.filter.mode.as_str());
    let mmode_ok = ["and", "or"].contains(&p.matcher.mode.as_str());
    if !fmode_ok {
        errs.add(format!("Unrecognized value for parameter fmode: {}, valid values are: and, or", p.filter.mode));
    }
    if !mmode_ok {
        errs.add(format!("Unrecognized value for parameter mmode: {}, valid values are: and, or", p.matcher.mode));
    }
    conf.filter_mode = p.filter.mode.clone();
    conf.matcher_mode = p.matcher.mode.clone();

    if conf.autocalibration_per_host {
        conf.autocalibration = true;
    }

    if !conf.data.is_empty() && conf.method == "GET" && p.input.request_file.is_empty() {
        conf.method = "POST".into();
    }
    conf.command_line = cmdline.to_string();

    let mut new_providers = Vec::new();
    for provider in std::mem::take(&mut conf.input_providers) {
        if !provider.template.is_empty() {
            if !template_present(&provider.template, &conf) {
                errs.add(format!(
                    "Template {} defined, but not found in pairs in headers, method, URL or POST data.",
                    provider.template
                ));
            } else {
                new_providers.push(provider);
            }
        } else if !keyword_present(&provider.keyword, &conf) {
            eprintln!(
                "Keyword {} defined, but not found in headers, method, URL or POST data.",
                provider.keyword
            );
        } else {
            new_providers.push(provider);
        }
    }
    conf.input_providers = new_providers;

    if conf.input_mode == "sniper" && keyword_present("FUZZ", &conf) {
        errs.add("FUZZ keyword defined, but we are using sniper mode.");
    }
    if p.http.recursion && !conf.url.ends_with("FUZZ") {
        errs.add("When using -recursion the URL (-u) must end with FUZZ keyword.");
    }
    if p.general.verbose && p.general.json {
        errs.add("Cannot have -json and -v");
    }
    if conf.threads < 1 {
        // Go would deadlock on a zero-capacity limiter channel; refuse instead.
        errs.add("Number of threads (-t) needs to be at least 1");
    }

    let mut snapshot = p.clone();
    snapshot.http.headers = effective_headers;
    conf.options = Some(snapshot);
    (conf, errs.error_or_none())
}

fn parse_raw_request(p: &ConfigOptions, conf: &mut Config) -> Result<(), String> {
    conf.request_file = p.input.request_file.clone();
    conf.request_proto = p.input.request_proto.clone();
    let content = std::fs::read(&p.input.request_file).map_err(|e| format!("could not open request file: {}", e))?;
    let mut pos = 0usize;
    let read_line = |pos: &mut usize| -> Option<String> {
        if *pos >= content.len() {
            return None;
        }
        let end = content[*pos..].iter().position(|&c| c == b'\n');
        match end {
            Some(e) => {
                let l = String::from_utf8_lossy(&content[*pos..*pos + e + 1]).into_owned();
                *pos += e + 1;
                Some(l)
            }
            None => {
                // Go's ReadString returns data + io.EOF here: treated as error
                let l = String::from_utf8_lossy(&content[*pos..]).into_owned();
                *pos = content.len();
                Some(l + "\u{0}EOF")
            }
        }
    };
    let first = read_line(&mut pos).ok_or("could not read request: EOF")?;
    if first.ends_with("\u{0}EOF") {
        return Err("could not read request: EOF".into());
    }
    let parts: Vec<&str> = first.split(' ').collect();
    if parts.len() < 3 {
        return Err("malformed request supplied".into());
    }
    conf.method = parts[0].to_string();
    loop {
        let line = match read_line(&mut pos) {
            Some(l) => l,
            None => break,
        };
        let eof = line.ends_with("\u{0}EOF");
        let line = line.trim_end_matches("\u{0}EOF").trim().to_string();
        if eof || line.is_empty() {
            break;
        }
        let kv: Vec<&str> = line.splitn(2, ':').collect();
        if kv.len() != 2 {
            continue;
        }
        if kv[0].eq_ignore_ascii_case("content-length") {
            continue;
        }
        conf.headers.insert(kv[0].trim().to_string(), kv[1].trim().to_string());
    }
    if parts[1].starts_with("http") {
        conf.url = parts[1].to_string();
        conf.headers.insert("Host".into(), util::host_of(parts[1]));
    } else {
        conf.url = format!(
            "{}://{}{}",
            p.input.request_proto,
            conf.headers.get("Host").cloned().unwrap_or_default(),
            parts[1]
        );
    }
    let mut body = String::from_utf8_lossy(&content[pos.min(content.len())..]).into_owned();
    if body.ends_with("\r\n") {
        body.truncate(body.len() - 2);
    } else if body.ends_with('\n') {
        body.truncate(body.len() - 1);
    }
    conf.data = body;
    Ok(())
}

pub fn keyword_present(keyword: &str, conf: &Config) -> bool {
    conf.method.contains(keyword)
        || conf.url.contains(keyword)
        || conf.data.contains(keyword)
        || conf.headers.iter().any(|(k, v)| k.contains(keyword) || v.contains(keyword))
}

fn template_present(template: &str, conf: &Config) -> bool {
    let mut sane = false;
    let mut check = |s: &str| -> bool {
        let c = s.matches(template).count();
        if c > 0 {
            if c % 2 != 0 {
                return false;
            }
            sane = true;
        }
        true
    };
    if !check(&conf.method) || !check(&conf.url) || !check(&conf.data) {
        return false;
    }
    for (k, v) in &conf.headers {
        if !check(k) || !check(v) {
            return false;
        }
    }
    sane
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn go_flag_semantics() {
        let mut o = ConfigOptions::new();
        let r = parse_flags(&args(&["-u", "http://x/FUZZ", "-w", "a.txt,b.txt", "-H", "A: b", "-H", "C: d", "--t=5", "-v", "-acs", "x,y"]), &mut o);
        let seen = match r { ParseOutcome::Ok(s) => s, _ => panic!() };
        assert!(seen.contains("u"));
        assert_eq!(o.input.wordlists, vec!["a.txt", "b.txt"]);
        assert_eq!(o.http.headers.len(), 2);
        assert_eq!(o.general.threads, 5);
        assert!(o.general.verbose);
        assert_eq!(o.general.autocalibration_strategies, vec!["x", "y"]);
    }

    #[test]
    fn unknown_flag() {
        let mut o = ConfigOptions::new();
        assert!(matches!(parse_flags(&args(&["-nope"]), &mut o), ParseOutcome::Error(_)));
    }

    #[test]
    fn preflight_var_requires_preflight() {
        let mut o = ConfigOptions::new();
        assert!(matches!(parse_flags(&args(&["-preflight-var", "A:b"]), &mut o), ParseOutcome::Error(_)));
        let mut o = ConfigOptions::new();
        let r = parse_flags(&args(&["-preflight", "f.txt", "-preflight-var", "TOK:x=(\\w+)", "-preflight-var-auto", "C:[cookie]sid"]), &mut o);
        assert!(matches!(r, ParseOutcome::Ok(_)));
        assert_eq!(o.http.preflights[0].vars.len(), 2);
        assert_eq!(o.http.preflights[0].vars[1].source, "cookie");
    }

    #[test]
    fn go_int_parse() {
        assert_eq!(parse_go_int("0x10").unwrap(), 16);
        assert_eq!(parse_go_int("010").unwrap(), 8);
        assert_eq!(parse_go_int("-5").unwrap(), -5);
    }
}
