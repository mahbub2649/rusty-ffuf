//! Terminal output (banner, progress, results) and the output-file writers
//! (json, ejson, html, md, csv, ecsv), plus the audit logger.

use crate::config::Config;
use crate::filter::MatcherManager;
use crate::request::{input_json_b64, InputMap, Response};
use crate::util::{self, go_duration, html_escape};
use md5::Digest;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub const BANNER_HEADER: &str = r"
        /'___\  /'___\           /'___\
       /\ \__/ /\ \__/  __  __  /\ \__/
       \ \ ,__\\ \ ,__\/\ \/\ \ \ \ ,__\
        \ \ \_/ \ \ \_/\ \ \_\ \ \ \ \_/
         \ \_\   \ \_\  \ \____/  \ \_\
          \/_/    \/_/   \/___/    \/_/
";
pub const BANNER_SEP: &str = "________________________________________________";

#[cfg(not(windows))]
mod term {
    pub const CLEAR_LINE: &str = "\r\x1b[2K";
    pub const ANSI_CLEAR: &str = "\x1b[0m";
    pub const ANSI_RED: &str = "\x1b[31m";
    pub const ANSI_GREEN: &str = "\x1b[32m";
    pub const ANSI_BLUE: &str = "\x1b[34m";
    pub const ANSI_YELLOW: &str = "\x1b[33m";
}
#[cfg(windows)]
mod term {
    pub const CLEAR_LINE: &str = "\r\r";
    pub const ANSI_CLEAR: &str = "";
    pub const ANSI_RED: &str = "";
    pub const ANSI_GREEN: &str = "";
    pub const ANSI_BLUE: &str = "";
    pub const ANSI_YELLOW: &str = "";
}
use term::*;

#[derive(Debug, Clone, Default)]
pub struct FfufResult {
    pub input: Arc<InputMap>,
    pub position: usize,
    pub status_code: i64,
    pub content_length: i64,
    pub content_words: i64,
    pub content_lines: i64,
    pub content_type: String,
    pub redirect_location: String,
    pub url: String,
    pub duration_ns: i64,
    pub scraper_data: BTreeMap<String, Vec<String>>,
    pub result_file: String,
    pub host: String,
    pub printed: bool,
}

impl FfufResult {
    fn to_json(&self) -> Value {
        json!({
            "input": input_json_b64(&self.input),
            "position": self.position,
            "status": self.status_code,
            "length": self.content_length,
            "words": self.content_words,
            "lines": self.content_lines,
            "content-type": self.content_type,
            "redirectlocation": self.redirect_location,
            "url": self.url,
            "duration": self.duration_ns,
            "scraper": self.scraper_data,
            "resultfile": self.result_file,
            "host": self.host,
        })
    }
}

pub struct Progress {
    pub started_at: Instant,
    pub req_count: usize,
    pub req_total: usize,
    pub req_sec: i64,
    pub queue_pos: usize,
    pub queue_total: usize,
    pub error_count: usize,
}

#[derive(Default)]
struct ResultsState {
    results: Vec<FfufResult>,
    current: Vec<FfufResult>,
    paused: bool,
}

pub struct Stdoutput {
    conf: Arc<Config>,
    mm: Arc<MatcherManager>,
    fuzzkeywords: Vec<String>,
    state: Mutex<ResultsState>,
    stdout_term: bool,
    stderr_term: bool,
    /// serialises terminal writes so progress and result lines never interleave
    term_lock: Mutex<()>,
    pub live_rate: std::sync::atomic::AtomicI64,
}

impl Stdoutput {
    pub fn new(conf: Arc<Config>, mm: Arc<MatcherManager>) -> Stdoutput {
        let mut kws: Vec<String> = conf.input_providers.iter().map(|p| p.keyword.clone()).collect();
        kws.sort();
        let rate = conf.rate;
        Stdoutput {
            conf,
            mm,
            fuzzkeywords: kws,
            state: Mutex::new(ResultsState::default()),
            stdout_term: std::io::stdout().is_terminal(),
            stderr_term: std::io::stderr().is_terminal(),
            term_lock: Mutex::new(()),
            live_rate: std::sync::atomic::AtomicI64::new(rate),
        }
    }

    fn stderr_clear(&self) -> &'static str {
        if self.stderr_term {
            CLEAR_LINE
        } else {
            ""
        }
    }
    fn stdout_clear(&self) -> &'static str {
        if self.stdout_term {
            CLEAR_LINE
        } else {
            ""
        }
    }
    fn ansi_clear(&self) -> &'static str {
        if self.conf.colors {
            ANSI_CLEAR
        } else {
            ""
        }
    }

    fn err_write(&self, s: &str) {
        let _g = self.term_lock.lock().unwrap();
        let mut e = std::io::stderr().lock();
        let _ = e.write_all(s.as_bytes());
        let _ = e.flush();
    }

    fn out_write(&self, s: &str) {
        let _g = self.term_lock.lock().unwrap();
        let mut o = std::io::stdout().lock();
        let _ = o.write_all(s.as_bytes());
        let _ = o.flush();
    }

    pub fn banner(&self, url: &str) {
        let mut s = format!("{}\n       {}\n{}\n\n", BANNER_HEADER, util::formatted_version(), BANNER_SEP);
        let mut opt = |n: &str, v: &str| s.push_str(&format!(" :: {:<16} : {}\n", n, v));
        opt("Method", &self.conf.method);
        opt("URL", url);
        for p in &self.conf.input_providers {
            if p.name == "wordlist" {
                opt("Wordlist", &format!("{}: {}", p.keyword, p.value));
            }
        }
        for (k, v) in &self.conf.headers {
            opt("Header", &format!("{}: {}", k, v));
        }
        if !self.conf.data.is_empty() {
            opt("Data", &self.conf.data);
        }
        if !self.conf.extensions.is_empty() {
            let exts: String = self.conf.extensions.iter().map(|e| format!("{} ", e)).collect();
            opt("Extensions", &exts);
        }
        if !self.conf.output_file.is_empty() {
            let mut f = self.conf.output_file.clone();
            if self.conf.output_format == "all" {
                f.push_str(".{json,ejson,html,md,csv,ecsv}");
            }
            opt("Output file", &f);
            opt("File format", &self.conf.output_format);
        }
        opt("Follow redirects", &self.conf.follow_redirects.to_string());
        opt("Calibration", &self.conf.autocalibration.to_string());
        if !self.conf.proxy_url.is_empty() {
            opt("Proxy", &self.conf.proxy_url);
        }
        if !self.conf.replay_proxy_url.is_empty() {
            opt("ReplayProxy", &self.conf.replay_proxy_url);
        }
        opt("Timeout", &self.conf.timeout.to_string());
        opt("Threads", &self.conf.threads.to_string());
        if self.conf.delay.has_delay {
            let d = if self.conf.delay.is_range {
                format!("{:.2} - {:.2} seconds", self.conf.delay.min, self.conf.delay.max)
            } else {
                format!("{:.2} seconds", self.conf.delay.min)
            };
            opt("Delay", &d);
        }
        for f in self.mm.matchers().values() {
            opt("Matcher", &f.repr_verbose());
        }
        for f in self.mm.filters().values() {
            opt("Filter", &f.repr_verbose());
        }
        s.push_str(&format!("{}\n\n", BANNER_SEP));
        self.err_write(&s);
    }

    pub fn reset(&self) {
        self.state.lock().unwrap().current.clear();
    }

    pub fn cycle(&self) {
        let mut st = self.state.lock().unwrap();
        let cur = std::mem::take(&mut st.current);
        st.results.extend(cur);
    }

    pub fn current_results(&self) -> Vec<FfufResult> {
        self.state.lock().unwrap().current.clone()
    }

    pub fn filter_current_results(&self, keep: impl Fn(&FfufResult) -> bool) {
        self.state.lock().unwrap().current.retain(|r| keep(r));
    }

    pub fn set_paused(&self, paused: bool) {
        let mut st = self.state.lock().unwrap();
        st.paused = paused;
        if !paused {
            for r in st.current.iter_mut() {
                r.printed = true;
            }
        }
    }

    pub fn pending_results(&self) -> usize {
        self.state.lock().unwrap().current.iter().filter(|r| !r.printed).count()
    }

    pub fn progress(&self, p: &Progress) {
        if self.conf.quiet {
            return;
        }
        let dur = p.started_at.elapsed();
        let secs_total = dur.as_secs();
        let rate = if secs_total > 0 { p.req_sec } else { 0 };
        let (h, m, s) = (secs_total / 3600, (secs_total % 3600) / 60, secs_total % 60);
        self.err_write(&format!(
            "{}:: Progress: [{}/{}] :: Job [{}/{}] :: {} req/sec :: Duration: [{}:{:02}:{:02}] :: Errors: {} ::",
            self.stderr_clear(),
            p.req_count,
            p.req_total,
            p.queue_pos,
            p.queue_total,
            rate,
            h,
            m,
            s,
            p.error_count
        ));
    }

    pub fn info(&self, s: &str) {
        if self.conf.quiet {
            self.err_write(s);
        } else if !self.conf.colors {
            self.err_write(&format!("{}[INFO] {}\n\n", self.stderr_clear(), s));
        } else {
            self.err_write(&format!("{}[{}INFO{}] {}\n\n", self.stderr_clear(), ANSI_BLUE, ANSI_CLEAR, s));
        }
    }

    pub fn error(&self, s: &str) {
        if self.conf.quiet {
            self.err_write(s);
        } else if !self.conf.colors {
            self.err_write(&format!("{}[ERR] {}\n", self.stderr_clear(), s));
        } else {
            self.err_write(&format!("{}[{}ERR{}] {}\n", self.stderr_clear(), ANSI_RED, ANSI_CLEAR, s));
        }
    }

    pub fn warning(&self, s: &str) {
        if self.conf.quiet {
            self.err_write(s);
        } else if !self.conf.colors {
            self.err_write(&format!("{}[WARN] {}\n", self.stderr_clear(), s));
        } else {
            self.err_write(&format!("{}[{}WARN{}] {}\n", self.stderr_clear(), ANSI_RED, ANSI_CLEAR, s));
        }
    }

    pub fn raw(&self, s: &str) {
        self.err_write(&format!("{}{}", self.stderr_clear(), s));
    }

    pub fn result(&self, mut resp: Response) {
        if !self.conf.output_directory.is_empty() {
            resp.result_file = self.write_result_to_file(&resp);
        }
        let mut r = FfufResult {
            input: resp.request.input.clone(),
            position: resp.request.position,
            status_code: resp.status_code,
            content_length: resp.content_length,
            content_words: resp.content_words,
            content_lines: resp.content_lines,
            content_type: resp.content_type.clone(),
            redirect_location: resp.redirect_location(false),
            url: resp.request.url.clone(),
            duration_ns: resp.duration_ns,
            scraper_data: std::mem::take(&mut resp.scraper_data),
            result_file: resp.result_file.clone(),
            host: resp.request.host.clone(),
            printed: false,
        };
        let paused = {
            let mut st = self.state.lock().unwrap();
            let paused = st.paused;
            r.printed = !paused;
            st.current.push(r.clone());
            paused
        };
        if !paused {
            self.print_result(&r);
        }
    }

    fn write_result_to_file(&self, resp: &Response) -> String {
        if let Err(e) = std::fs::create_dir_all(&self.conf.output_directory) {
            self.error(&e.to_string());
            return String::new();
        }
        let content = format!("{}\n---- ↑ Request ---- Response ↓ ----\n\n{}", resp.request.raw, resp.raw);
        let name = hex::encode(md5::Md5::digest(content.as_bytes()));
        let path = std::path::Path::new(&self.conf.output_directory).join(&name);
        if let Err(e) = std::fs::write(&path, content) {
            self.error(&e.to_string());
        }
        name
    }

    pub fn print_result(&self, r: &FfufResult) {
        if self.conf.json {
            match util::to_go_json(&r.to_json()) {
                Ok(s) => {
                    if self.stderr_term {
                        self.err_write(self.stderr_clear());
                    }
                    self.out_write(&format!("{}\n", s));
                }
                Err(e) => self.error(&e.to_string()),
            }
        } else if self.conf.quiet {
            self.out_write(&format!("{}\n", self.inputs_one_line(r)));
        } else if self.fuzzkeywords.len() > 1 || self.conf.verbose || !self.conf.output_directory.is_empty() || !r.scraper_data.is_empty() {
            self.result_multiline(r);
        } else {
            self.out_write(&format!(
                "{}{}{:<23} [Status: {}, Size: {}, Words: {}, Lines: {}, Duration: {}ms]{}\n",
                self.stdout_clear(),
                self.colorize(r.status_code),
                self.inputs_one_line(r),
                r.status_code,
                r.content_length,
                r.content_words,
                r.content_lines,
                r.duration_ns / 1_000_000,
                self.ansi_clear()
            ));
        }
    }

    fn input_str(&self, r: &FfufResult, k: &str) -> String {
        if self.conf.command_keywords.iter().any(|c| c == k) {
            r.position.to_string()
        } else {
            r.input.get(k).map(|v| String::from_utf8_lossy(v).into_owned()).unwrap_or_default()
        }
    }

    fn inputs_one_line(&self, r: &FfufResult) -> String {
        if self.fuzzkeywords.len() > 1 {
            self.fuzzkeywords.iter().map(|k| format!("{} : {} ", k, self.input_str(r, k))).collect()
        } else {
            self.fuzzkeywords.last().map(|k| self.input_str(r, k)).unwrap_or_default()
        }
    }

    fn result_multiline(&self, r: &FfufResult) {
        let c = self.stdout_clear();
        let hdr = format!(
            "{}{}[Status: {}, Size: {}, Words: {}, Lines: {}, Duration: {}ms]{}",
            c,
            self.colorize(r.status_code),
            r.status_code,
            r.content_length,
            r.content_words,
            r.content_lines,
            r.duration_ns / 1_000_000,
            self.ansi_clear()
        );
        let mut lines = String::new();
        if self.conf.verbose {
            lines.push_str(&format!("{}| URL | {}\n", c, r.url));
            if !r.redirect_location.is_empty() {
                lines.push_str(&format!("{}| --> | {}\n", c, r.redirect_location));
            }
        }
        if !r.result_file.is_empty() {
            lines.push_str(&format!("{}| RES | {}\n", c, r.result_file));
        }
        for k in &self.fuzzkeywords {
            lines.push_str(&format!("{}    * {}: {}\n", c, k, self.input_str(r, k)));
        }
        if !r.scraper_data.is_empty() {
            lines.push_str(&format!("{}| SCR |\n", c));
            for (k, vs) in &r.scraper_data {
                for v in vs {
                    lines.push_str(&format!("{}    * {}: {}\n", c, k, v));
                }
            }
        }
        self.out_write(&format!("{}\n{}\n", hdr, lines));
    }

    fn colorize(&self, status: i64) -> &'static str {
        if !self.conf.colors {
            return "";
        }
        match status {
            200..=299 => ANSI_GREEN,
            300..=399 => ANSI_BLUE,
            400..=499 => ANSI_YELLOW,
            500..=599 => ANSI_RED,
            _ => ANSI_CLEAR,
        }
    }

    // ------------------------------------------------------------------
    // files
    // ------------------------------------------------------------------

    pub fn save_file(&self, filename: &str, format: &str, url: &str) -> Result<(), String> {
        let all: Vec<FfufResult> = {
            let st = self.state.lock().unwrap();
            st.results.iter().chain(st.current.iter()).cloned().collect()
        };
        if self.conf.output_skip_empty_file && all.is_empty() {
            self.info("No results and -or defined, output file not written.");
            return Ok(());
        }
        let w = Writers { conf: &self.conf, mm: &self.mm, url, rate: self.live_rate.load(std::sync::atomic::Ordering::Relaxed) };
        if format == "all" {
            let base = &self.conf.output_file;
            for ext in ["json", "ejson", "html", "md", "csv", "ecsv"] {
                if let Err(e) = w.write(ext, &format!("{}.{}", base, ext), &all) {
                    self.error(&e);
                }
            }
            return Ok(());
        }
        w.write(format, filename, &all)
    }

    pub fn finalize(&self, url: &str) {
        if !self.conf.output_file.is_empty() {
            if let Err(e) = self.save_file(&self.conf.output_file, &self.conf.output_format, url) {
                self.error(&e);
            }
        }
        if !self.conf.quiet {
            self.err_write("\n");
        }
    }
}

struct Writers<'a> {
    conf: &'a Config,
    mm: &'a MatcherManager,
    url: &'a str,
    rate: i64,
}

fn now_rfc3339() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn split_inputs(r: &FfufResult) -> (BTreeMap<String, String>, String) {
    let mut m = BTreeMap::new();
    let mut hash = String::new();
    for (k, v) in r.input.iter() {
        if k == "FFUFHASH" {
            hash = String::from_utf8_lossy(v).into_owned();
        } else {
            m.insert(k.clone(), String::from_utf8_lossy(v).into_owned());
        }
    }
    (m, hash)
}

fn write_file(name: &str, data: &[u8]) -> Result<(), String> {
    std::fs::write(name, data).map_err(|e| format!("open {}: {}", name, e))
}

impl<'a> Writers<'a> {
    fn write(&self, format: &str, filename: &str, res: &[FfufResult]) -> Result<(), String> {
        match format {
            "json" => self.json(filename, res),
            "ejson" => self.ejson(filename, res),
            "html" => self.html(filename, res),
            "md" => self.markdown(filename, res),
            "csv" => self.csv(filename, res),
            "ecsv" => self.ecsv(filename, res),
            _ => Ok(()),
        }
    }

    fn json(&self, filename: &str, res: &[FfufResult]) -> Result<(), String> {
        let results: Vec<Value> = res
            .iter()
            .map(|r| {
                let strinput: BTreeMap<String, String> =
                    r.input.iter().map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned())).collect();
                json!({
                    "input": strinput,
                    "position": r.position,
                    "status": r.status_code,
                    "length": r.content_length,
                    "words": r.content_words,
                    "lines": r.content_lines,
                    "content-type": r.content_type,
                    "redirectlocation": r.redirect_location,
                    "scraper": r.scraper_data,
                    "duration": r.duration_ns,
                    "resultfile": r.result_file,
                    "url": r.url,
                    "host": r.host,
                })
            })
            .collect();
        let out = json!({
            "commandline": self.conf.command_line,
            "time": now_rfc3339(),
            "results": results,
            "config": self.conf.to_json(self.mm, self.url, self.rate, filename),
        });
        write_file(filename, util::to_go_json(&out).map_err(|e| e.to_string())?.as_bytes())
    }

    fn ejson(&self, filename: &str, res: &[FfufResult]) -> Result<(), String> {
        let out = json!({
            "commandline": self.conf.command_line,
            "time": now_rfc3339(),
            "results": res.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            "config": Value::Null,
        });
        write_file(filename, util::to_go_json(&out).map_err(|e| e.to_string())?.as_bytes())
    }

    fn keys(&self) -> Vec<String> {
        self.conf.input_providers.iter().map(|p| p.keyword.clone()).collect()
    }

    fn csv_inner(&self, filename: &str, res: &[FfufResult], encode: bool) -> Result<(), String> {
        let mut out = String::new();
        let keys = self.keys();
        let mut header: Vec<String> = keys.clone();
        for h in ["url", "redirectlocation", "position", "status_code", "content_length", "content_words", "content_lines", "content_type", "duration", "resultfile", "Ffufhash"] {
            header.push(h.to_string());
        }
        out.push_str(&util::csv_line(&header));
        let b64 = |v: &[u8]| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(v)
        };
        for r in res {
            let mut row = Vec::new();
            // Go ranges the input map (random order); we use the header order.
            for k in &keys {
                let v = r.input.get(k).map(|v| v.as_slice()).unwrap_or(b"");
                row.push(if encode { b64(v) } else { String::from_utf8_lossy(v).into_owned() });
            }
            let hash = r.input.get("FFUFHASH").map(|v| if encode { b64(v) } else { String::from_utf8_lossy(v).into_owned() }).unwrap_or_default();
            row.push(r.url.clone());
            row.push(r.redirect_location.clone());
            row.push(r.position.to_string());
            row.push(r.status_code.to_string());
            row.push(r.content_length.to_string());
            row.push(r.content_words.to_string());
            row.push(r.content_lines.to_string());
            row.push(r.content_type.clone());
            row.push(go_duration(r.duration_ns));
            row.push(r.result_file.clone());
            row.push(hash);
            out.push_str(&util::csv_line(&row));
        }
        write_file(filename, out.as_bytes())
    }

    fn csv(&self, filename: &str, res: &[FfufResult]) -> Result<(), String> {
        self.csv_inner(filename, res, false)
    }

    fn ecsv(&self, filename: &str, res: &[FfufResult]) -> Result<(), String> {
        self.csv_inner(filename, res, true)
    }

    fn markdown(&self, filename: &str, res: &[FfufResult]) -> Result<(), String> {
        let e = html_escape;
        let keys = self.keys();
        let mut s = String::new();
        s.push_str("# FFUF Report\n\n");
        s.push_str(&format!("  Command line : `{}`\n", e(&self.conf.command_line)));
        s.push_str(&format!("  Time: {}\n\n", e(&now_rfc3339())));
        s.push_str("  ");
        for k in &keys {
            s.push_str(&format!("| {} ", e(k)));
        }
        s.push_str("| URL | Redirectlocation | Position | Status Code | Content Length | Content Words | Content Lines | Content Type | Duration | ResultFile | ScraperData | Ffufhash\n  ");
        for _ in &keys {
            s.push_str("| :- ");
        }
        s.push_str("| :-- | :--------------- | :---- | :------- | :---------- | :------------- | :------------ | :--------- | :----------- | :------------ | :-------- |\n  ");
        for r in res {
            let (inputs, hash) = split_inputs(r);
            for v in inputs.values() {
                s.push_str(&format!("| {} ", e(v)));
            }
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}\n  ",
                e(&r.url),
                e(&r.redirect_location),
                r.position,
                r.status_code,
                r.content_length,
                r.content_words,
                r.content_lines,
                e(&r.content_type),
                e(&go_duration(r.duration_ns)),
                e(&r.result_file),
                e(&scraper_html(r, false)),
                e(&hash)
            ));
        }
        write_file(filename, s.as_bytes())
    }

    fn html(&self, filename: &str, res: &[FfufResult]) -> Result<(), String> {
        let e = html_escape;
        let keys = self.keys();
        let mut rows = String::new();
        for r in res {
            let (inputs, hash) = split_inputs(r);
            let color = match r.status_code {
                200..=299 => "#adea9e",
                300..=399 => "#bbbbe6",
                400..=499 => "#d2cb7e",
                500..=599 => "#de8dc1",
                _ => "black",
            };
            let scr = scraper_html(r, true);
            let dur = go_duration(r.duration_ns);
            rows.push_str("\n                <div style=\"display:none\">\n|result_raw|");
            rows.push_str(&r.status_code.to_string());
            for v in inputs.values() {
                rows.push_str(&format!("|{}", e(v)));
            }
            rows.push_str(&format!(
                "|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|\n                </div>\n",
                e(&r.url), e(&r.redirect_location), r.position, r.content_length, r.content_words, r.content_lines,
                e(&r.content_type), e(&dur), e(&r.result_file), e(&scr), e(&hash)
            ));
            rows.push_str(&format!(
                "                <tr class=\"result-{}\" style=\"background-color: {};\">\n                    <td><font color=\"black\" class=\"status-code\">{}</font></td>\n                    ",
                r.status_code, color, r.status_code
            ));
            for v in inputs.values() {
                rows.push_str(&format!("\n                        <td>{}</td>\n                    ", e(v)));
            }
            rows.push_str(&format!(
                "\n                    <td><a href=\"{}\">{}</a></td>\n                    <td><a href=\"{}\">{}</a></td>\n                    <td>{}</td>\n                    <td>{}</td>\n                    <td>{}</td>\n\t\t\t\t\t<td>{}</td>\n\t\t\t\t\t<td>{}</td>\n\t\t\t\t\t<td>{}</td>\n                    <td>{}</td>\n\t\t\t\t\t<td>{}</td>\n\t\t\t\t\t<td>{}</td>\n                </tr>\n            ",
                safe_href(&r.url), e(&r.url), safe_href(&r.redirect_location), e(&r.redirect_location),
                r.position, r.content_length, r.content_words, r.content_lines, e(&r.content_type), e(&dur),
                e(&r.result_file), e(&scr), e(&hash)
            ));
        }
        let key_raw: String = keys.iter().map(|k| format!("|{}", e(k))).collect();
        let key_th: String = keys.iter().map(|k| format!("              <th>{}</th>", e(k))).collect();
        let page = HTML_TEMPLATE
            .replace("{{CMDLINE}}", &e(&self.conf.command_line))
            .replace("{{TIME}}", &e(&now_rfc3339()))
            .replace("{{KEYS_RAW}}", &key_raw)
            .replace("{{KEYS_TH}}", &key_th)
            .replace("{{ROWS}}", &rows);
        write_file(filename, page.as_bytes())
    }
}

fn safe_href(u: &str) -> String {
    let lower = u.trim().to_ascii_lowercase();
    if let Some(i) = lower.find(':') {
        let scheme = &lower[..i];
        if !scheme.contains('/') && !["http", "https", "mailto"].contains(&scheme) {
            return "#ZgotmplZ".into();
        }
    }
    html_escape(u)
}

fn scraper_html(r: &FfufResult, escape: bool) -> String {
    let mut s = String::new();
    for (k, v) in &r.scraper_data {
        if v.is_empty() {
            continue;
        }
        let ek = if escape { html_escape(k) } else { k.clone() };
        s.push_str(&format!("<p><b>{}:</b><br />", ek));
        let vals: Vec<String> = v.iter().map(|x| if escape { html_escape(x) } else { x.clone() }).collect();
        s.push_str(&vals.join("<br />"));
        s.push_str("</p>");
    }
    s
}

const HTML_TEMPLATE: &str = r##"
<!DOCTYPE html>
<html>
  <head>
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
    <meta
      name="viewport"
      content="width=device-width, initial-scale=1, maximum-scale=1.0"
    />
    <title>FFUF Report - </title>

    <!-- CSS  -->
    <link
      href="https://fonts.googleapis.com/icon?family=Material+Icons"
      rel="stylesheet"
    />
    <link
      rel="stylesheet"
      href="https://cdnjs.cloudflare.com/ajax/libs/materialize/1.0.0/css/materialize.min.css"
	/>
	<link
	  rel="stylesheet"
	  type="text/css"
	  href="https://cdn.datatables.net/1.10.20/css/jquery.dataTables.css"
	/>

  </head>

  <body>
    <nav>
      <div class="nav-wrapper">
        <a href="#" class="brand-logo">FFUF</a>
        <ul id="nav-mobile" class="right hide-on-med-and-down">
        </ul>
      </div>
    </nav>

    <main class="section no-pad-bot" id="index-banner">
      <div class="container">
        <br /><br />
        <h1 class="header center ">FFUF Report</h1>
        <div class="row center">

		<pre>{{CMDLINE}}</pre>
		<pre>{{TIME}}</pre>

   <table id="ffufreport">
        <thead>
        <div style="display:none">
|result_raw|StatusCode{{KEYS_RAW}}|Url|RedirectLocation|Position|ContentLength|ContentWords|ContentLines|ContentType|Duration|Resultfile|ScraperData|FfufHash|
        </div>
          <tr>
              <th>Status</th>
{{KEYS_TH}}
			  <th>URL</th>
			  <th>Redirect location</th>
              <th>Position</th>
              <th>Length</th>
              <th>Words</th>
			  <th>Lines</th>
			  <th>Type</th>
              <th>Duration</th>
			  <th>Resultfile</th>
              <th>Scraper data</th>
              <th>Ffuf Hash</th>
          </tr>
        </thead>

        <tbody>
			{{ROWS}}
        </tbody>
      </table>

        </div>
        <br /><br />
      </div>
    </main>

    <!--JavaScript at end of body for optimized loading-->
	<script src="https://code.jquery.com/jquery-3.4.1.min.js" integrity="sha256-CSXorXvZcTkaix6Yvo6HppcZGetbYMGWSFlBw8HfCJo=" crossorigin="anonymous"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/materialize/1.0.0/js/materialize.min.js"></script>
    <script type="text/javascript" charset="utf8" src="https://cdn.datatables.net/1.10.20/js/jquery.dataTables.js"></script>
    <script>
    $(document).ready(function() {
        $('#ffufreport').DataTable(
            {
                "aLengthMenu": [
                    [250, 500, 1000, 2500, -1],
                    [250, 500, 1000, 2500, "All"]
                ]
            }
        )
        $('select').formSelect();
        });
    </script>
    <style>
      body {
        display: flex;
        min-height: 100vh;
        flex-direction: column;
      }

      main {
        flex: 1 0 auto;
      }
    </style>
  </body>
</html>

	"##;

pub struct AuditLogger {
    file: Mutex<std::io::BufWriter<std::fs::File>>,
}

impl AuditLogger {
    pub fn new(path: &str) -> Result<AuditLogger, String> {
        let f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("open {}: {}", path, e))?;
        Ok(AuditLogger { file: Mutex::new(std::io::BufWriter::new(f)) })
    }

    pub fn write(&self, typ: &str, data: Value) -> Result<(), String> {
        let line = util::to_go_json(&json!({ "Type": typ, "Data": data }))
            .map_err(|e| format!("could not marshal json data: {}", e))?;
        let mut f = self.file.lock().unwrap();
        f.write_all(line.as_bytes()).map_err(|e| format!("could not write json data to audit log: {}", e))?;
        f.write_all(b"\n").map_err(|e| format!("could not write newline to underlying io.Writer: {}", e))?;
        Ok(())
    }

    pub fn close(&self) {
        let _ = self.file.lock().unwrap().flush();
    }
}
