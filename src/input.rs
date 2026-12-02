//! Input providers: wordlists, external commands, and the multi-provider
//! iteration modes (clusterbomb / pitchfork / sniper).

use crate::config::{Config, InputProviderConfig};
use crate::encoders::Chain;
use crate::request::InputMap;
use std::collections::HashMap;
use std::io::Read;

const MAX_WORDLIST_LINE: usize = 512 * 1024;

/// Wordlist entries packed into a single buffer + offsets. A 1M-word list
/// costs one allocation instead of a million.
pub struct WordlistInput {
    active: bool,
    keyword: String,
    buf: Vec<u8>,
    offsets: Vec<(u32, u32)>, // (start, len) — start can exceed u32 for >4GB lists, see push
    big: Vec<(usize, usize)>,
    position: usize,
}

impl WordlistInput {
    fn push(&mut self, item: &[u8]) {
        let start = self.buf.len();
        self.buf.extend_from_slice(item);
        if start + item.len() <= u32::MAX as usize && self.big.is_empty() {
            self.offsets.push((start as u32, item.len() as u32));
        } else {
            if self.big.is_empty() {
                self.big = self.offsets.iter().map(|&(s, l)| (s as usize, l as usize)).collect();
                self.offsets.clear();
            }
            self.big.push((start, item.len()));
        }
    }

    fn len(&self) -> usize {
        if self.big.is_empty() {
            self.offsets.len()
        } else {
            self.big.len()
        }
    }

    fn get(&self, i: usize) -> &[u8] {
        let (s, l) = if self.big.is_empty() {
            let (s, l) = self.offsets[i];
            (s as usize, l as usize)
        } else {
            self.big[i]
        };
        &self.buf[s..s + l]
    }

    pub fn new(keyword: &str, value: &str, conf: &Config) -> Result<WordlistInput, String> {
        let mut wl = WordlistInput {
            active: true,
            keyword: keyword.to_string(),
            buf: Vec::new(),
            offsets: Vec::new(),
            big: Vec::new(),
            position: 0,
        };
        let content = if value == "-" {
            let mut v = Vec::new();
            std::io::stdin().read_to_end(&mut v).map_err(|e| e.to_string())?;
            v
        } else {
            std::fs::read(value).map_err(|e| format!("open {}: {}", value, os_err(&e)))?
        };
        wl.buf.reserve(content.len() + content.len() / 8);
        let ext_re = regex::bytes::Regex::new("(?i)%ext%").unwrap();
        let mut start = 0;
        let n = content.len();
        while start < n {
            let end = memchr_nl(&content[start..]).map(|e| start + e);
            let (mut line, next) = match end {
                Some(e) => (&content[start..e], e + 1),
                None => (&content[start..], n),
            };
            if line.len() > MAX_WORDLIST_LINE {
                return Err("bufio.Scanner: token too long".into());
            }
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            start = next;
            if conf.dirsearch_compat && !conf.extensions.is_empty() && ext_re.is_match(line) {
                for ext in &conf.extensions {
                    let r = ext_re.replace_all(line, regex::bytes::NoExpand(ext.as_bytes()));
                    wl.push(&r);
                }
                continue;
            }
            let text: &[u8] = if conf.ignore_wordlist_comments {
                match strip_comments(line) {
                    Some(t) => t,
                    None => continue,
                }
            } else {
                line
            };
            wl.push(text);
            if !conf.dirsearch_compat && wl.keyword == "FUZZ" && !conf.extensions.is_empty() {
                for ext in &conf.extensions {
                    let mut v = text.to_vec();
                    v.extend_from_slice(ext.as_bytes());
                    wl.push(&v);
                }
            }
        }
        wl.buf.shrink_to_fit();
        Ok(wl)
    }
}

fn os_err(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => {
            if cfg!(windows) {
                "The system cannot find the file specified.".into()
            } else {
                "no such file or directory".into()
            }
        }
        _ => e.to_string(),
    }
}

fn memchr_nl(b: &[u8]) -> Option<usize> {
    b.iter().position(|&c| c == b'\n')
}

fn strip_comments(text: &[u8]) -> Option<&[u8]> {
    let trimmed = {
        let mut i = 0;
        while i < text.len() && text[i] == b' ' {
            i += 1;
        }
        &text[i..]
    };
    if trimmed.first() == Some(&b'#') {
        return None;
    }
    match crate::util::memfind(text, b" #") {
        Some(i) => Some(&text[..i]),
        None => Some(text),
    }
}

pub struct CommandInput {
    active: bool,
    keyword: String,
    command: String,
    shell: String,
    count: usize,
    input_num: usize,
}

#[cfg(windows)]
const SHELL: (&str, &str) = ("cmd.exe", "/C");
#[cfg(not(windows))]
const SHELL: (&str, &str) = ("/bin/sh", "-c");

impl CommandInput {
    fn value(&self) -> Vec<u8> {
        let shell = if self.shell.is_empty() { SHELL.0 } else { &self.shell };
        match std::process::Command::new(shell)
            .arg(SHELL.1)
            .arg(&self.command)
            .env("FFUF_NUM", self.count.to_string())
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
        {
            Ok(o) if o.status.success() => o.stdout,
            _ => Vec::new(),
        }
    }
}

pub enum Provider {
    Wordlist(WordlistInput),
    Command(CommandInput),
}

impl Provider {
    fn keyword(&self) -> &str {
        match self {
            Provider::Wordlist(w) => &w.keyword,
            Provider::Command(c) => &c.keyword,
        }
    }
    fn active(&self) -> bool {
        match self {
            Provider::Wordlist(w) => w.active,
            Provider::Command(c) => c.active,
        }
    }
    fn set_active(&mut self, v: bool) {
        match self {
            Provider::Wordlist(w) => w.active = v,
            Provider::Command(c) => c.active = v,
        }
    }
    fn pos(&mut self) -> &mut usize {
        match self {
            Provider::Wordlist(w) => &mut w.position,
            Provider::Command(c) => &mut c.count,
        }
    }
    fn has_next(&self) -> bool {
        match self {
            Provider::Wordlist(w) => w.position < w.len(),
            Provider::Command(c) => c.count < c.input_num,
        }
    }
    fn value(&self) -> Vec<u8> {
        match self {
            Provider::Wordlist(w) => w.get(w.position).to_vec(),
            Provider::Command(c) => c.value(),
        }
    }
    fn total(&self) -> usize {
        match self {
            Provider::Wordlist(w) => w.len(),
            Provider::Command(c) => c.input_num,
        }
    }
}

pub struct MainInputProvider {
    pub providers: Vec<Provider>,
    encoders: HashMap<String, Chain>,
    mode: String,
    position: usize,
    msb_iterator: usize,
}

impl MainInputProvider {
    pub fn new(conf: &Config) -> (MainInputProvider, Vec<String>) {
        let mut errs = Vec::new();
        let mut m = MainInputProvider {
            providers: Vec::new(),
            encoders: HashMap::new(),
            mode: conf.input_mode.clone(),
            position: 0,
            msb_iterator: 0,
        };
        if !["clusterbomb", "pitchfork", "sniper"].contains(&conf.input_mode.as_str()) {
            errs.push(format!("Input mode (-mode) {} not recognized", conf.input_mode));
            return (m, errs);
        }
        for p in &conf.input_providers {
            if let Err(e) = m.add_provider(p, conf) {
                errs.push(e);
            }
        }
        (m, errs)
    }

    fn add_provider(&mut self, p: &InputProviderConfig, conf: &Config) -> Result<(), String> {
        if p.name == "command" {
            self.providers.push(Provider::Command(CommandInput {
                active: true,
                keyword: p.keyword.clone(),
                command: p.value.clone(),
                shell: conf.input_shell.clone(),
                count: 0,
                input_num: conf.input_num.max(0) as usize,
            }));
        } else {
            self.providers.push(Provider::Wordlist(WordlistInput::new(&p.keyword, &p.value, conf)?));
        }
        if !p.encoders.is_empty() {
            let actions: Vec<&str> = p.encoders.trim().split(' ').collect();
            let chain = Chain::new(&actions)?;
            self.encoders.insert(p.keyword.clone(), chain);
        }
        Ok(())
    }

    pub fn has_command(&self) -> bool {
        self.providers.iter().any(|p| matches!(p, Provider::Command(_)))
    }

    pub fn activate_keywords(&mut self, kws: &[String]) {
        for p in self.providers.iter_mut() {
            let on = kws.iter().any(|k| k == p.keyword());
            p.set_active(on);
        }
    }

    pub fn keywords(&self) -> Vec<String> {
        self.providers.iter().map(|p| p.keyword().to_string()).collect()
    }

    pub fn position(&self) -> usize {
        self.position
    }

    pub fn next(&mut self) -> bool {
        if self.position >= self.total() {
            return false;
        }
        self.position += 1;
        true
    }

    pub fn reset(&mut self) {
        for p in self.providers.iter_mut() {
            *p.pos() = 0;
        }
        self.position = 0;
        self.msb_iterator = 0;
    }

    pub fn set_position(&mut self, pos: usize) {
        if self.mode == "pitchfork" {
            for p in self.providers.iter_mut() {
                *p.pos() = pos;
            }
        } else {
            self.reset();
            if pos > self.total() {
                return;
            }
            while self.position + 1 < pos {
                self.next();
                self.value();
            }
        }
    }

    pub fn total(&self) -> usize {
        if self.mode == "pitchfork" {
            self.providers.iter().filter(|p| p.active()).map(|p| p.total()).max().unwrap_or(0)
        } else {
            self.providers.iter().filter(|p| p.active()).map(|p| p.total()).product()
        }
    }

    pub fn value(&mut self) -> InputMap {
        let mut ret = if self.mode == "pitchfork" {
            self.pitchfork_value()
        } else {
            self.clusterbomb_value()
        };
        if !self.encoders.is_empty() {
            for (k, v) in ret.iter_mut() {
                if let Some(chain) = self.encoders.get(k) {
                    match chain.encode(v) {
                        Ok(e) => *v = e,
                        Err(e) => {
                            println!("ERROR: {}", e);
                            *v = Vec::new();
                        }
                    }
                }
            }
        }
        ret
    }

    fn pitchfork_value(&mut self) -> InputMap {
        let mut values = InputMap::new();
        for p in self.providers.iter_mut() {
            if !p.active() {
                continue;
            }
            if !p.has_next() {
                *p.pos() = 0;
            }
            if p.total() == 0 {
                continue;
            }
            values.insert(p.keyword().to_string(), p.value());
            *p.pos() += 1;
        }
        values
    }

    fn clusterbomb_value(&mut self) -> InputMap {
        // Guard: an empty active provider makes total()==0, so next() never
        // lets us get here; but be defensive against unbounded recursion.
        for _ in 0..=self.providers.len() + 1 {
            let mut values = InputMap::new();
            let mut signal_next = false;
            let mut first = true;
            let mut index = 0;
            let mut restart = false;
            let msb = self.msb_iterator;
            for p in self.providers.iter_mut() {
                if !p.active() {
                    continue;
                }
                if signal_next {
                    *p.pos() += 1;
                    signal_next = false;
                }
                if !p.has_next() {
                    if index == msb {
                        restart = true;
                        break;
                    }
                    *p.pos() = 0;
                    signal_next = true;
                }
                if p.total() == 0 {
                    return values;
                }
                values.insert(p.keyword().to_string(), p.value());
                if first {
                    *p.pos() += 1;
                    first = false;
                }
                index += 1;
            }
            if !restart {
                return values;
            }
            self.msb_iterator += 1;
            self.clusterbomb_iterator_reset();
        }
        InputMap::new()
    }

    fn clusterbomb_iterator_reset(&mut self) {
        let msb = self.msb_iterator;
        let mut index = 0;
        for p in self.providers.iter_mut() {
            if !p.active() {
                continue;
            }
            if index < msb {
                *p.pos() = 0;
            }
            if index == msb {
                *p.pos() += 1;
            }
            index += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wl(words: &[&str], kw: &str) -> Provider {
        let mut w = WordlistInput { active: true, keyword: kw.into(), buf: vec![], offsets: vec![], big: vec![], position: 0 };
        for x in words {
            w.push(x.as_bytes());
        }
        Provider::Wordlist(w)
    }

    fn mip(mode: &str, ps: Vec<Provider>) -> MainInputProvider {
        MainInputProvider { providers: ps, encoders: HashMap::new(), mode: mode.into(), position: 0, msb_iterator: 0 }
    }

    fn collect(m: &mut MainInputProvider) -> Vec<String> {
        let mut out = vec![];
        while m.next() {
            let v = m.value();
            out.push(v.iter().map(|(k, v)| format!("{}={}", k, String::from_utf8_lossy(v))).collect::<Vec<_>>().join(","));
        }
        out
    }

    #[test]
    fn clusterbomb_all_combinations() {
        let mut m = mip("clusterbomb", vec![wl(&["a", "b"], "A"), wl(&["1", "2", "3"], "B")]);
        assert_eq!(m.total(), 6);
        let mut got = collect(&mut m);
        got.sort();
        got.dedup();
        assert_eq!(got.len(), 6, "{:?}", got);
    }

    #[test]
    fn pitchfork_lockstep() {
        let mut m = mip("pitchfork", vec![wl(&["a", "b", "c"], "A"), wl(&["1", "2"], "B")]);
        assert_eq!(m.total(), 3);
        assert_eq!(collect(&mut m), vec!["A=a,B=1", "A=b,B=2", "A=c,B=1"]);
    }

    #[test]
    fn single_list_order() {
        let mut m = mip("clusterbomb", vec![wl(&["x", "y", "z"], "FUZZ")]);
        assert_eq!(collect(&mut m), vec!["FUZZ=x", "FUZZ=y", "FUZZ=z"]);
    }

    #[test]
    fn comments() {
        assert_eq!(strip_comments(b"  # x"), None);
        assert_eq!(strip_comments(b"word #c"), Some(&b"word"[..]));
    }
}
