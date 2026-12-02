//! Interactive console: press ENTER while a job runs to pause it and adjust
//! filters, rate, or the recursion queue.

use crate::engine::Job;
use crate::output::FfufResult;
use crate::request::Response;
use std::io::BufRead;
use std::sync::Arc;

fn open_tty() -> std::io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        std::fs::OpenOptions::new().read(true).write(true).open("CONIN$")
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open("/dev/tty")
    }
}

pub fn spawn(job: Arc<Job>) {
    std::thread::spawn(move || {
        let tty = match open_tty() {
            Ok(t) => t,
            Err(e) => {
                crate::debuglog(&format!("Error while trying to initialize interactive session: {}", e));
                return;
            }
        };
        let mut i = Interactive { job, paused: false };
        for line in std::io::BufReader::new(tty).lines() {
            match line {
                Ok(l) => i.handle(&l),
                Err(_) => return,
            }
        }
    });
}

struct Interactive {
    job: Arc<Job>,
    paused: bool,
}

fn probe(r: &FfufResult) -> Response {
    Response {
        status_code: r.status_code,
        content_lines: r.content_lines,
        content_words: r.content_words,
        content_length: r.content_length,
        ..Default::default()
    }
}

impl Interactive {
    fn handle(&mut self, line: &str) {
        let out = self.job.output.clone();
        let args: Vec<&str> = line.trim().split(' ').collect();
        if args.len() == 1 && args[0].is_empty() {
            self.paused = !self.paused;
            if self.paused {
                out.set_paused(true);
                self.job.pause();
                out.raw("entering interactive mode\ntype \"help\" for a list of commands, or ENTER to resume.\n");
            } else {
                self.resume();
            }
        } else {
            let one_arg = |what: &str, cmd: &str| -> Option<String> {
                if args.len() < 2 {
                    out.error(what);
                    None
                } else if args.len() > 2 {
                    out.error(&format!("Too many arguments for \"{}\"", cmd));
                    None
                } else {
                    Some(args[1].to_string())
                }
            };
            match args[0] {
                "?" | "help" => self.help(),
                "resume" => {
                    self.paused = false;
                    self.resume();
                }
                "restart" => {
                    self.job.reset(false);
                    self.paused = false;
                    out.set_paused(false);
                    out.info("Restarting the current ffuf job!");
                    self.job.resume();
                }
                "show" => {
                    for r in out.current_results() {
                        out.print_result(&r);
                    }
                }
                "savejson" => {
                    if let Some(f) = one_arg("Please define the filename", "savejson") {
                        match out.save_file(&f, "json", &self.job.url()) {
                            Ok(_) => out.info("Output file successfully saved!"),
                            Err(e) => out.error(&e),
                        }
                    }
                }
                cmd @ ("fc" | "fl" | "fw" | "fs" | "ft") => {
                    let (name, label) = filter_name(cmd);
                    if let Some(v) = one_arg(&format!("Please define a value for {} filter, or \"none\" for removing it", label), cmd) {
                        self.update_filter(name, &v, true);
                        out.info(&format!("New {} filter value set", label));
                    }
                }
                cmd @ ("afc" | "afl" | "afw" | "afs" | "aft") => {
                    let (name, label) = filter_name(&cmd[1..]);
                    if let Some(v) = one_arg(&format!("Please define a value to append to {} filter", label), cmd) {
                        self.update_filter(name, &v, false);
                        out.info(&format!("New {} filter value set", label));
                    }
                }
                "queueshow" => self.print_queue(),
                "queuedel" => {
                    if let Some(v) = one_arg("Please define the index of a queued job to remove. Use \"queueshow\" for listing of jobs.", "queuedel") {
                        self.delete_queue(&v);
                    }
                }
                "queueskip" => {
                    self.job.skip_queue();
                    out.info("Skipping to the next queued job");
                }
                "rate" => {
                    if let Some(v) = one_arg("Please define the new rate", "rate") {
                        match v.parse::<i64>() {
                            Ok(r) => {
                                self.job.rate.change_rate(r);
                                out.live_rate.store(r.max(0), std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(e) => out.error(&format!("Could not adjust rate: strconv.Atoi: parsing {}: {}", crate::util::go_quote(&v), e)),
                        }
                    }
                }
                other => {
                    if self.paused {
                        out.warning(&format!("Unknown command: \"{}\". Enter \"help\" for a list of available commands", other));
                    } else {
                        out.error("NOPE");
                    }
                }
            }
        }
        if self.paused {
            let n = out.pending_results();
            if n > 0 {
                out.raw(&format!("[{} new] > ", n));
            } else {
                out.raw("> ");
            }
        }
    }

    fn resume(&self) {
        let out = &self.job.output;
        let n = out.pending_results();
        if n > 0 {
            out.info(&format!("{} new match(es) found while paused. Type \"show\" to display them.", n));
        }
        out.set_paused(false);
        self.job.resume();
    }

    fn update_filter(&self, name: &str, value: &str, replace: bool) {
        if value == "none" {
            self.job.mm.remove_filter(name);
        } else {
            let _ = self.job.mm.add_filter(name, value, replace);
        }
        let filters = self.job.mm.filters();
        self.job.output.filter_current_results(|r| {
            let p = probe(r);
            !filters.values().any(|f| f.filter(&p))
        });
    }

    fn print_queue(&self) {
        let jobs = self.job.queued_jobs();
        if jobs.is_empty() {
            self.job.output.info("Job queue is empty");
            return;
        }
        self.job.output.raw("Queued jobs:\n");
        for (i, j) in jobs.iter().enumerate() {
            let post = if i == 0 { " (active job)" } else { "" };
            self.job.output.raw(&format!(" [{}] : {}{}\n", i, j.url, post));
        }
    }

    fn delete_queue(&self, v: &str) {
        let out = &self.job.output;
        match v.parse::<i64>() {
            Err(_) => out.warning(&format!("Not a number: {}", v)),
            Ok(i) if i < 0 || i as usize >= self.job.queued_jobs().len() => {
                out.warning("No such queued job. Use \"queueshow\" to list the jobs in queue")
            }
            Ok(0) => out.warning("Cannot delete the currently running job. Use \"queueskip\" to advance to the next one"),
            Ok(i) => {
                self.job.delete_queue_item(i as usize);
                out.info("Job successfully deleted!");
            }
        }
    }

    fn help(&self) {
        let mut act = std::collections::HashMap::new();
        for (name, f) in self.job.mm.filters().iter() {
            act.insert(name.clone(), format!("(active: {})", f.repr()));
        }
        let g = |n: &str| act.get(n).cloned().unwrap_or_default();
        let (fc, fl, fw, fs, ft) = (g("status"), g("line"), g("word"), g("size"), g("time"));
        let rate = format!("(active: {})", self.job.rate.configured_rate());
        self.job.output.raw(&format!(
            "
available commands:
 afc  [value]             - append to status code filter {fc}
 fc   [value]             - (re)configure status code filter {fc}
 afl  [value]             - append to line count filter {fl}
 fl   [value]             - (re)configure line count filter {fl}
 afw  [value]             - append to word count filter {fw}
 fw   [value]             - (re)configure word count filter {fw}
 afs  [value]             - append to size filter {fs}
 fs   [value]             - (re)configure size filter {fs}
 aft  [value]             - append to time filter {ft}
 ft   [value]             - (re)configure time filter {ft}
 rate [value]             - adjust rate of requests per second {rate}
 queueshow                - show job queue
 queuedel [number]        - delete a job in the queue
 queueskip                - advance to the next queued job
 restart                  - restart and resume the current ffuf job
 resume                   - resume current ffuf job (or: ENTER)
 show                     - show results for the current job
 savejson [filename]      - save current matches to a file
 help                     - you are looking at it
"
        ));
    }
}

fn filter_name(cmd: &str) -> (&'static str, &'static str) {
    match cmd {
        "fc" => ("status", "status code"),
        "fl" => ("line", "line count"),
        "fw" => ("word", "word count"),
        "fs" => ("size", "response size"),
        _ => ("time", "response time"),
    }
}
