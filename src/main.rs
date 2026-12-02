#![recursion_limit = "256"]
//! ffuf - Fuzz Faster U Fool, ported to Rust.

mod config;
mod encoders;
mod engine;
mod filter;
mod flight;
mod history;
mod input;
mod interactive;
mod net;
mod options;
mod output;
mod request;
mod runner;
mod scraper_rules;
mod util;

use options::{ConfigOptions, Kind, ParseOutcome};
use std::collections::HashSet;
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use tokio_util::sync::CancellationToken;

static DEBUG_LOG: OnceLock<Mutex<std::fs::File>> = OnceLock::new();

/// Go `log.Printf` to the -debug-log file (discarded when unset).
pub fn debuglog(msg: &str) {
    if let Some(f) = DEBUG_LOG.get() {
        let ts = chrono::Local::now().format("%Y/%m/%d %H:%M:%S");
        if let Ok(mut f) = f.lock() {
            let _ = writeln!(f, "{} {}", ts, msg.trim_end_matches('\n'));
        }
    }
}

fn usage(opts: &ConfigOptions) {
    let reg = options::flag_registry();
    let sections = [
        ("HTTP OPTIONS", options::SECTION_HTTP, false),
        ("GENERAL OPTIONS", options::SECTION_GENERAL, false),
        ("COMPATIBILITY OPTIONS", options::SECTION_COMPAT, true),
        ("MATCHER OPTIONS", options::SECTION_MATCHER, false),
        ("FILTER OPTIONS", options::SECTION_FILTER, false),
        ("INPUT OPTIONS", options::SECTION_INPUT, false),
        ("OUTPUT OPTIONS", options::SECTION_OUTPUT, false),
    ];
    let mut flags: Vec<&options::FlagDef> = reg.iter().collect();
    flags.sort_by(|a, b| a.name.cmp(b.name));
    let max = flags.iter().map(|f| f.name.len()).max().unwrap_or(0);
    let mut s = format!("Fuzz Faster U Fool - {}\n\n", util::formatted_version());
    for (title, key, hidden) in sections {
        if hidden {
            continue;
        }
        s.push_str(&format!("{}:\n", title));
        for f in flags.iter().filter(|f| f.section == key) {
            let def = match f.kind {
                Kind::Multi | Kind::Wordlist | Kind::CsvReplace | Kind::Func => String::new(),
                _ => (f.default)(opts),
            };
            if def.is_empty() {
                s.push_str(&format!("  -{:<w$} {}\n", f.name, f.usage, w = max));
            } else {
                s.push_str(&format!("  -{:<w$} {} (default: {})\n", f.name, f.usage, def, w = max));
            }
        }
        s.push('\n');
    }
    s.push_str("EXAMPLE USAGE:\n");
    s.push_str("  Fuzz file paths from wordlist.txt, match all responses but filter out those with content-size 42.\n");
    s.push_str("  Colored, verbose output.\n");
    s.push_str("    ffuf -w wordlist.txt -u https://example.org/FUZZ -mc all -fs 42 -c -v\n\n");
    s.push_str("  Fuzz Host-header, match HTTP 200 responses.\n");
    s.push_str("    ffuf -w hosts.txt -u https://example.org/ -H \"Host: FUZZ\" -mc 200\n\n");
    s.push_str("  Fuzz POST JSON data. Match all responses not containing text \"error\".\n");
    s.push_str("    ffuf -w entries.txt -u https://example.org/ -X POST -H \"Content-Type: application/json\" \\\n");
    s.push_str("      -d '{\"name\": \"FUZZ\", \"anotherkey\": \"anothervalue\"}' -fr \"error\"\n\n");
    s.push_str("  Fuzz multiple locations. Match only responses reflecting the value of \"VAL\" keyword. Colored.\n");
    s.push_str("    ffuf -w params.txt:PARAM -w values.txt:VAL -u https://example.org/?PARAM=VAL -mr \"VAL\" -c\n\n");
    s.push_str("  More information and examples: https://github.com/ffuf/ffuf\n\n");
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(s.as_bytes());
    let _ = o.flush();
}

fn parse_or_exit(args: &[String], opts: &mut ConfigOptions) -> HashSet<String> {
    let defaults = opts.clone();
    match options::parse_flags(args, opts) {
        ParseOutcome::Ok(s) => s,
        ParseOutcome::Help => {
            usage(&defaults);
            std::process::exit(0);
        }
        ParseOutcome::Error(e) => {
            eprintln!("{}", e);
            usage(&defaults);
            std::process::exit(2);
        }
    }
}

fn fail(msg: &str, opts: &ConfigOptions) -> ! {
    eprintln!("Encountered error(s): {}", msg);
    usage(opts);
    eprintln!("Encountered error(s): {}", msg);
    std::process::exit(1);
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let args = &argv[1..];
    let cmdline = argv.join(" ");

    let (mut opts, opterr) = options::read_default_config();
    let mut seen = parse_or_exit(args, &mut opts);

    if !opts.general.searchhash.is_empty() {
        search(&opts.general.searchhash, &cmdline);
        std::process::exit(0);
    }
    if opts.general.show_version {
        println!("ffuf version: {}", util::version());
        std::process::exit(0);
    }
    if !opts.output.debug_log.is_empty() {
        match std::fs::OpenOptions::new().append(true).create(true).open(&opts.output.debug_log) {
            Ok(f) => {
                let _ = DEBUG_LOG.set(Mutex::new(f));
            }
            Err(e) => eprintln!("Disabling logging, encountered error(s): {}", e),
        }
    }
    if let Err(e) = opterr {
        debuglog(&format!("Error while opening default config file: {}", e));
    }
    if !opts.general.config_file.is_empty() {
        let (o, r) = options::read_config(&opts.general.config_file);
        if let Err(e) = r {
            fail(&e, &opts);
        }
        opts = o;
        seen = parse_or_exit(args, &mut opts);
    }

    let (conf, err) = options::config_from_options(&opts, &cmdline);
    if let Some(e) = err {
        fail(&e, &opts);
    }

    // Filters: the default status matcher is installed unless another matcher
    // was explicitly passed on the CLI.
    let status_set = seen.contains("mc");
    let matcher_set = ["ms", "ml", "mw", "mr", "mt"].iter().any(|m| seen.contains(*m));
    let response_matcher_set = ["ms", "ml", "mw"].iter().any(|m| seen.contains(*m));
    let (mm, ferrs) = filter::from_config(&opts, status_set || !matcher_set);
    let mm = Arc::new(mm);

    let conf = Arc::new(conf);
    // ffuf is network-bound: extra tokio worker threads mostly burn CPU
    // parking/unparking (measured: -t 40 gets the same req/s at 8 and 32
    // threads, with +45% CPU at 32). TOKIO_WORKER_THREADS overrides.
    let mut rtb = tokio::runtime::Builder::new_multi_thread();
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        // measured: 8 threads is the sweet spot up to ~-t 50; at -t 200, 16
        // threads gain ~20% throughput for ~20% more CPU, 32 gain nothing more.
        let cap = if opts.general.threads > 50 { 16 } else { 8 };
        rtb.worker_threads(cpus.clamp(1, cap));
    }
    let rt = rtb.enable_all().build().expect("tokio runtime");
    let _guard = rt.enter();

    let cancel = CancellationToken::new();
    let mut errs = options::MultiError::new();
    let (input, ierrs) = input::MainInputProvider::new(&conf);
    for e in ierrs {
        errs.add(e);
    }
    let runner = Arc::new(runner::SimpleRunner::new(conf.clone(), false, cancel.clone()));
    let replay = if conf.replay_proxy_url.is_empty() {
        None
    } else {
        Some(Arc::new(runner::SimpleRunner::new(conf.clone(), true, cancel.clone())))
    };
    let out = Arc::new(output::Stdoutput::new(conf.clone(), mm.clone()));
    let audit = if conf.audit_log.is_empty() {
        None
    } else {
        match output::AuditLogger::new(&conf.audit_log) {
            Ok(a) => {
                if let Err(e) = a.write("*ffuf.Config", conf.to_json(&mm, &conf.url, conf.rate, &conf.output_file)) {
                    errs.add(e);
                }
                Some(a)
            }
            Err(e) => {
                errs.add(e);
                None
            }
        }
    };
    let (mut scr, serrs) = scraper_rules::Scraper::from_dir(&config::scraper_dir(), &conf.scrapers);
    if !serrs.is_empty() {
        let mut m = options::MultiError::new();
        for e in serrs {
            m.add(e);
        }
        errs.add(m.error_or_none().unwrap_or_default());
    }
    if !conf.scraper_file.is_empty() {
        if let Err(e) = scr.append_from_file(&conf.scraper_file) {
            errs.add(e);
        }
    }
    if let Some(e) = errs.error_or_none() {
        fail(&e, &opts);
    }
    if !ferrs.is_empty() {
        let mut m = options::MultiError::new();
        for e in ferrs {
            m.add(e);
        }
        fail(&m.error_or_none().unwrap_or_default(), &opts);
    }
    let warn_ignore_body = response_matcher_set || !opts.filter.size.is_empty() || !opts.filter.lines.is_empty() || !opts.filter.words.is_empty();
    if conf.ignore_body && warn_ignore_body {
        println!("*** Warning: possible undesired combination of -ignore-body and the response options: fl,fs,fw,ml,ms and mw.");
    }

    let job = engine::Job::new(conf.clone(), mm, input, runner, replay, scr, out, audit, cancel);
    if !conf.noninteractive {
        interactive::spawn(job.clone());
    }
    rt.block_on(job.start());
    rt.shutdown_timeout(std::time::Duration::from_millis(200));
}

fn search(hash: &str, cmdline: &str) {
    let (entries, pos) = match history::search_hash(hash) {
        Ok(x) => x,
        Err(e) => {
            println!("[ERR] {}", e);
            std::process::exit(1);
        }
    };
    if !entries.is_empty() {
        println!("Request candidate(s) for hash {}", hash);
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    let _g = rt.enter();
    for e in entries {
        let (conf, err) = options::config_from_options(&e.options, cmdline);
        if err.is_some() {
            continue;
        }
        if let Err(reason) = history::replayable(&conf) {
            println!("[ERR] Hash cannot be mapped back because {}", reason);
            continue;
        }
        let (mut inp, ierrs) = input::MainInputProvider::new(&conf);
        if !ierrs.is_empty() {
            println!("-------------------------------------------");
            println!("Encountered error that prevents reproduction of the request:");
            let mut m = options::MultiError::new();
            for x in ierrs {
                m.add(x);
            }
            println!("{}", m.error_or_none().unwrap_or_default());
            continue;
        }
        inp.set_position(pos);
        let mut data = inp.value();
        data.insert("FFUFHASH".into(), hash.as_bytes().to_vec());
        let conf = Arc::new(conf);
        let base = request::Request::base(&conf);
        let r = runner::SimpleRunner::new(conf.clone(), false, CancellationToken::new());
        let mut req = r.prepare(Arc::new(data), &base);
        let raw = r.dump(&mut req);
        println!("-------------------------------------------");
        println!("ffuf job started at: {}\n", e.time);
        println!("{}", raw);
    }
}
