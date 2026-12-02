//! The job engine: queue of (recursion / sniper) jobs, the dispatch loop,
//! rate limiting, stop conditions, pause/resume, autocalibration, recursion
//! and FFUFHASH history.

use crate::config::Config;
use crate::filter::MatcherManager;
use crate::input::MainInputProvider;
use crate::output::{AuditLogger, Progress, Stdoutput};
use crate::request::{sniper_requests, InputMap, Request, Response};
use crate::runner::SimpleRunner;
use crate::scraper_rules::Scraper;
use crate::util;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering::*};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// Rate throttle
// ---------------------------------------------------------------------------

pub struct RateThrottle {
    rate: AtomicI64,
    threads: i64,
    next: Mutex<Instant>,
    ring: Mutex<VecDeque<i64>>,
    ring_cap: AtomicUsize,
    epoch: Instant,
}

impl RateThrottle {
    pub fn new(rate: i64, threads: i64) -> RateThrottle {
        let cap = if rate > 0 { rate * 5 } else { threads * 5 } as usize;
        RateThrottle {
            rate: AtomicI64::new(rate),
            threads,
            next: Mutex::new(Instant::now()),
            ring: Mutex::new(VecDeque::with_capacity(cap.max(1))),
            ring_cap: AtomicUsize::new(cap.max(1)),
            epoch: Instant::now(),
        }
    }

    /// Blocks until the configured rate allows another request. Like Go's
    /// ticker, idle time does not accumulate into a burst.
    pub async fn acquire(&self) {
        let rate = self.rate.load(Relaxed);
        if rate <= 0 {
            return;
        }
        let period = Duration::from_micros((1_000_000 / rate).max(1) as u64);
        let at = {
            let mut next = self.next.lock().unwrap();
            let now = Instant::now();
            let t = if *next > now { *next } else { now };
            *next = t + period;
            t
        };
        tokio::time::sleep_until(at.into()).await;
    }

    pub fn tick(&self) {
        let now = self.epoch.elapsed().as_micros() as i64;
        let cap = self.ring_cap.load(Relaxed);
        let mut r = self.ring.lock().unwrap();
        while r.len() >= cap {
            r.pop_front();
        }
        r.push_back(now);
    }

    pub fn current_rate(&self) -> i64 {
        let r = self.ring.lock().unwrap();
        let n = r.len() as i64;
        if n == 0 {
            return 0;
        }
        let lo = *r.iter().min().unwrap();
        let hi = *r.iter().max().unwrap();
        let elapsed_ms = (hi - lo) / 1000;
        if n > 0 && elapsed_ms > 1 {
            1000 * n / elapsed_ms
        } else {
            0
        }
    }

    pub fn configured_rate(&self) -> i64 {
        self.rate.load(Relaxed)
    }

    pub fn change_rate(&self, rate: i64) {
        let cap = if rate > 0 { rate * 5 } else { self.threads * 5 } as usize;
        self.ring_cap.store(cap.max(1), Relaxed);
        self.ring.lock().unwrap().clear();
        self.rate.store(rate.max(0), Relaxed);
        *self.next.lock().unwrap() = Instant::now();
    }
}

// ---------------------------------------------------------------------------
// Queue
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct QueueJob {
    pub url: String,
    pub depth: i64,
    pub req: Arc<Request>,
}

#[derive(Default)]
struct JobQueue {
    jobs: Vec<QueueJob>,
    pos: usize,
}

#[derive(Clone)]
struct JobContext {
    basereq: Arc<Request>,
    depth: i64,
}

// ---------------------------------------------------------------------------
// Job
// ---------------------------------------------------------------------------

pub struct Job {
    pub conf: Arc<Config>,
    pub mm: Arc<MatcherManager>,
    pub input: Mutex<MainInputProvider>,
    pub runner: Arc<SimpleRunner>,
    pub replay_runner: Option<Arc<SimpleRunner>>,
    pub scraper: Scraper,
    pub output: Arc<Stdoutput>,
    pub audit: Option<AuditLogger>,
    pub rate: Arc<RateThrottle>,
    pub cancel: CancellationToken,

    jobhash: Mutex<String>,
    queue: Mutex<JobQueue>,
    current_url: Mutex<String>,
    input_total: AtomicUsize,

    counter: AtomicUsize,
    error_counter: AtomicUsize,
    spurious_errors: AtomicUsize,
    count403: AtomicUsize,
    count429: AtomicUsize,
    running: AtomicBool,
    running_job: AtomicBool,
    skip_queue: AtomicBool,

    start_time: Mutex<Option<Instant>>,
    start_time_job: Mutex<Instant>,
    error_msg: Mutex<String>,
    calib: tokio::sync::Mutex<()>,
    pause_state: Mutex<bool>,
    pause_tx: watch::Sender<bool>,
}

fn json_or(v: &Option<AuditLogger>, out: &Stdoutput, typ: &str, data: impl FnOnce() -> serde_json::Value, what: &str) {
    if let Some(a) = v {
        if let Err(e) = a.write(typ, data()) {
            out.error(&format!("Encountered error while writing {} audit log: {}\n", what, e));
        }
    }
}

impl Job {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        conf: Arc<Config>,
        mm: Arc<MatcherManager>,
        input: MainInputProvider,
        runner: Arc<SimpleRunner>,
        replay_runner: Option<Arc<SimpleRunner>>,
        scraper: Scraper,
        output: Arc<Stdoutput>,
        audit: Option<AuditLogger>,
        cancel: CancellationToken,
    ) -> Arc<Job> {
        let rate = Arc::new(RateThrottle::new(conf.rate, conf.threads));
        // preflight/postflight requests are metered by the same limiter
        let r2 = rate.clone();
        let _ = runner.rate_limit.set(Arc::new(move || {
            let r = r2.clone();
            Box::pin(async move { r.acquire().await })
        }));
        let (pause_tx, _) = watch::channel(false);
        let total = input.total();
        Arc::new(Job {
            current_url: Mutex::new(conf.url.clone()),
            conf,
            mm,
            input: Mutex::new(input),
            runner,
            replay_runner,
            scraper,
            output,
            audit,
            rate,
            cancel,
            jobhash: Mutex::new(String::new()),
            queue: Mutex::new(JobQueue::default()),
            input_total: AtomicUsize::new(total),
            counter: AtomicUsize::new(0),
            error_counter: AtomicUsize::new(0),
            spurious_errors: AtomicUsize::new(0),
            count403: AtomicUsize::new(0),
            count429: AtomicUsize::new(0),
            running: AtomicBool::new(false),
            running_job: AtomicBool::new(false),
            skip_queue: AtomicBool::new(false),
            start_time: Mutex::new(None),
            start_time_job: Mutex::new(Instant::now()),
            error_msg: Mutex::new(String::new()),
            calib: tokio::sync::Mutex::new(()),
            pause_state: Mutex::new(false),
            pause_tx,
        })
    }

    fn set_error(&self, s: &str) {
        *self.error_msg.lock().unwrap() = s.to_string();
    }

    fn get_error(&self) -> String {
        self.error_msg.lock().unwrap().clone()
    }

    pub fn url(&self) -> String {
        self.current_url.lock().unwrap().clone()
    }

    pub fn queued_jobs(&self) -> Vec<QueueJob> {
        let q = self.queue.lock().unwrap();
        let start = q.pos.saturating_sub(1);
        if q.pos == 0 || start > q.jobs.len() {
            return vec![];
        }
        q.jobs[start..].to_vec()
    }

    pub fn delete_queue_item(&self, offset: usize) -> bool {
        let mut q = self.queue.lock().unwrap();
        let idx = q.pos + offset;
        if idx == 0 || idx - 1 >= q.jobs.len() {
            return false;
        }
        q.jobs.remove(idx - 1);
        true
    }

    fn queue_position(&self) -> usize {
        self.queue.lock().unwrap().pos
    }

    fn queue_total(&self) -> usize {
        self.queue.lock().unwrap().jobs.len()
    }

    fn push_job(&self, j: QueueJob) {
        self.queue.lock().unwrap().jobs.push(j);
    }

    pub fn skip_queue(&self) {
        self.skip_queue.store(true, SeqCst);
    }

    pub async fn start(self: &Arc<Self>) {
        {
            let mut st = self.start_time.lock().unwrap();
            if st.is_none() {
                *st = Some(Instant::now());
            }
        }
        let base = Request::base(&self.conf);
        if self.conf.input_mode == "sniper" {
            let tmpl = self.conf.input_providers.first().map(|p| p.template.clone()).unwrap_or_default();
            for r in sniper_requests(&base, &tmpl) {
                self.push_job(QueueJob { url: self.conf.url.clone(), depth: 0, req: Arc::new(r) });
            }
        } else {
            self.push_job(QueueJob { url: self.conf.url.clone(), depth: 0, req: Arc::new(base) });
        }
        self.running.store(true, SeqCst);
        self.running_job.store(true, SeqCst);
        if !self.conf.quiet {
            self.output.banner(&self.conf.url);
        }
        self.interrupt_monitor();
        loop {
            let has = {
                let q = self.queue.lock().unwrap();
                q.pos < q.jobs.len()
            };
            if !has || !self.running.load(SeqCst) {
                break;
            }
            let ctx = self.prepare_queue_job();
            self.reset(true);
            self.running_job.store(true, SeqCst);
            self.start_execution(ctx).await;
        }
        self.stop();
        self.output.finalize(&self.url());
        if let Some(a) = &self.audit {
            a.close();
        }
    }

    pub fn reset(&self, cycle: bool) {
        self.input.lock().unwrap().reset();
        self.counter.store(0, SeqCst);
        self.skip_queue.store(false, SeqCst);
        *self.start_time_job.lock().unwrap() = Instant::now();
        if cycle {
            self.output.cycle();
        } else {
            self.output.reset();
        }
    }

    fn prepare_queue_job(&self) -> JobContext {
        let job = {
            let mut q = self.queue.lock().unwrap();
            let j = q.jobs[q.pos].clone();
            q.pos += 1;
            j
        };
        *self.current_url.lock().unwrap() = job.url.clone();
        {
            let mut inp = self.input.lock().unwrap();
            let found: Vec<String> = inp.keywords().into_iter().filter(|k| job.req.contains_keyword(k)).collect();
            inp.activate_keywords(&found);
            self.input_total.store(inp.total(), SeqCst);
        }
        let hash = crate::history::write_history_entry(&self.conf, &self.mm, &job.url).unwrap_or_default();
        *self.jobhash.lock().unwrap() = hash;
        JobContext { basereq: job.req, depth: job.depth }
    }

    fn ffuf_hash(&self, pos: usize) -> Vec<u8> {
        let jh = self.jobhash.lock().unwrap();
        let prefix: String = if jh.chars().count() > 5 { jh.chars().take(5).collect() } else { String::new() };
        format!("{}{:x}", prefix, pos).into_bytes()
    }

    pub fn pause(&self) {
        let mut p = self.pause_state.lock().unwrap();
        if !self.running.load(SeqCst) {
            return;
        }
        if !*p {
            *p = true;
            let _ = self.pause_tx.send(true);
            self.output.info("------ PAUSING ------");
        }
    }

    pub fn resume(&self) {
        let mut p = self.pause_state.lock().unwrap();
        if *p {
            *p = false;
            let _ = self.pause_tx.send(false);
            self.output.info("------ RESUMING -----");
        }
    }

    async fn pause_checkpoint(&self) {
        let mut rx = self.pause_tx.subscribe();
        while *rx.borrow_and_update() {
            tokio::select! {
                r = rx.changed() => if r.is_err() { return },
                _ = self.cancel.cancelled() => return,
            }
        }
    }

    pub fn stop(&self) {
        self.running.store(false, SeqCst);
        self.cancel.cancel();
        self.resume();
    }

    pub fn next_job(&self) {
        self.running_job.store(false, SeqCst);
    }

    fn interrupt_monitor(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                if tokio::signal::ctrl_c().await.is_err() {
                    return;
                }
                me.set_error("Caught keyboard interrupt (Ctrl-C)\n");
                me.stop();
            }
        });
    }

    fn check_stop(&self) {
        let counter = self.counter.load(SeqCst);
        if counter > 50 {
            if (self.conf.stop_on_403 || self.conf.stop_on_all) && self.count403.load(SeqCst) as f64 / counter as f64 > 0.95 {
                self.set_error("Getting an unusual amount of 403 responses, exiting.");
                self.stop();
            }
            if (self.conf.stop_on_errors || self.conf.stop_on_all) && self.spurious_errors.load(SeqCst) as i64 > self.conf.threads * 2 {
                self.set_error("Receiving spurious errors, exiting.");
                self.stop();
            }
            if self.conf.stop_on_all && self.count429.load(SeqCst) as f64 / counter as f64 > 0.2 {
                self.set_error("Getting an unusual amount of 429 responses, exiting.");
                self.stop();
            }
        }
        self.check_time_limits();
    }

    fn check_time_limits(&self) {
        if self.conf.maxtime > 0 {
            if let Some(st) = *self.start_time.lock().unwrap() {
                if st.elapsed().as_secs() as i64 >= self.conf.maxtime {
                    self.set_error("Maximum running time for entire process reached, exiting.");
                    self.stop();
                }
            }
        }
        if self.conf.maxtime_job > 0 && self.start_time_job.lock().unwrap().elapsed().as_secs() as i64 >= self.conf.maxtime_job {
            self.set_error("Maximum running time for this job reached, continuing with next job if one exists.");
            self.next_job();
        }
    }

    fn update_progress(&self) {
        self.output.progress(&Progress {
            started_at: *self.start_time_job.lock().unwrap(),
            req_count: self.counter.load(SeqCst),
            req_total: self.input_total.load(SeqCst),
            req_sec: self.rate.current_rate(),
            queue_pos: self.queue_position(),
            queue_total: self.queue_total(),
            error_count: self.error_counter.load(SeqCst),
        });
    }

    async fn start_execution(self: &Arc<Self>, ctx: JobContext) {
        let done = CancellationToken::new();
        let bg = {
            let me = self.clone();
            let done = done.clone();
            tokio::spawn(async move { me.background_tasks(done).await })
        };
        let qpos = self.queue_position();
        if qpos > 1 {
            if self.conf.input_mode == "sniper" {
                self.output.info(&format!("Starting queued sniper job ({} of {}) on target: {}", qpos, self.queue_total(), self.url()));
            } else {
                self.output.info(&format!("Starting queued job on target: {}", self.url()));
            }
        }
        // Worker pool: `-t` long-lived tasks, each pulling its next input
        // straight from the shared provider. Same concurrency bound as Go's
        // goroutine-per-request + limiter channel, but the hot path never
        // leaves a worker thread (no per-request spawn, no cross-thread
        // permit handoff).
        let threads = self.conf.threads.max(1) as usize;
        let warn = Arc::new(AtomicBool::new(false));
        let blocking_input = self.input.lock().unwrap().has_command();
        let mut workers = Vec::with_capacity(threads);
        for _ in 0..threads {
            let me = self.clone();
            let c = ctx.clone();
            let w = warn.clone();
            workers.push(tokio::spawn(async move { me.worker(c, w, blocking_input).await }));
        }
        for w in workers {
            if let Err(e) = w.await {
                // a panicking request handler must not take the scan down
                self.output.error(&format!("worker task failed: {}", e));
            }
        }
        done.cancel();
        let _ = bg.await;
        self.update_progress();
        if warn.load(SeqCst) {
            self.output.warning(&self.get_error());
        }
    }

    async fn worker(self: Arc<Self>, ctx: JobContext, warn: Arc<AtomicBool>, blocking_input: bool) {
        loop {
            if self.skip_queue.load(SeqCst) {
                return;
            }
            self.check_stop();
            if !self.running.load(SeqCst) {
                warn.store(true, SeqCst);
                return;
            }
            if !self.running_job.load(SeqCst) {
                warn.store(true, SeqCst);
                return;
            }
            self.pause_checkpoint().await;
            self.rate.acquire().await;
            let next = {
                let take = || {
                    let mut i = self.input.lock().unwrap();
                    if i.next() {
                        Some((i.value(), i.position()))
                    } else {
                        None
                    }
                };
                if blocking_input {
                    tokio::task::block_in_place(take)
                } else {
                    take()
                }
            };
            let Some((mut input, position)) = next else { return };
            if self.cancel.is_cancelled() {
                warn.store(true, SeqCst);
                return;
            }
            input.insert("FFUFHASH".to_string(), self.ffuf_hash(position));
            self.counter.fetch_add(1, SeqCst);
            let input = Arc::new(input);
            // Run inline (no task hop), but isolate panics per request so one
            // pathological response cannot take a worker - or the scan - down.
            let fut = std::panic::AssertUnwindSafe(self.run_task(&ctx, input, position));
            if let Err(p) = futures_util::FutureExt::catch_unwind(fut).await {
                let msg = p
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".into());
                self.inc_error();
                self.output.error(&format!("request handler panicked (request skipped): {}", msg));
            }
            self.sleep_if_needed().await;
            self.rate.tick();
        }
    }

    async fn background_tasks(self: Arc<Self>, done: CancellationToken) {
        let total = self.input_total.load(SeqCst);
        let freq = Duration::from_millis(self.conf.progress_frequency);
        let mut show_progress = true;
        loop {
            self.pause_checkpoint().await;
            if !self.running.load(SeqCst) || done.is_cancelled() {
                return;
            }
            if show_progress {
                if self.counter.load(SeqCst) > total || self.skip_queue.load(SeqCst) {
                    show_progress = false;
                } else {
                    self.update_progress();
                    if self.counter.load(SeqCst) == total || !self.running_job.load(SeqCst) {
                        show_progress = false;
                    }
                }
            }
            // reliability: keep enforcing -maxtime / -maxtime-job even while
            // every worker is stuck in a slow request (Go only checks these in
            // its dispatch loop, so a hung target overruns -maxtime).
            self.check_time_limits();
            tokio::select! {
                _ = tokio::time::sleep(freq) => {}
                _ = done.cancelled() => return,
            }
        }
    }

    async fn sleep_if_needed(&self) {
        let d = &self.conf.delay;
        if !d.has_delay {
            return;
        }
        let secs = if d.is_range { d.min + rand::random::<f64>() * (d.max - d.min) } else { d.min };
        let dur = Duration::from_millis((secs * 1000.0).max(0.0) as u64);
        tokio::select! {
            _ = tokio::time::sleep(dur) => {}
            _ = self.cancel.cancelled() => {}
        }
    }

    fn inc_error(&self) {
        self.error_counter.fetch_add(1, SeqCst);
        self.spurious_errors.fetch_add(1, SeqCst);
    }

    pub fn is_match(&self, resp: &Response) -> bool {
        self.mm.matches(resp, self.conf.autocalibration_per_host, &self.conf.matcher_mode, &self.conf.filter_mode)
    }

    async fn run_task(self: &Arc<Self>, ctx: &JobContext, input: Arc<InputMap>, position: usize) {
        let mut retried = false;
        let resp = loop {
            let mut req = self.runner.prepare(input.clone(), &ctx.basereq);
            req.timestamp = Some(chrono::Utc::now());
            req.position = position;
            match self.runner.execute(req).await {
                Ok(resp) => {
                    json_or(&self.audit, &self.output, "*ffuf.Request", || resp.request.audit_json(), "request");
                    break resp;
                }
                Err((e, mut req)) => {
                    req.error = e.msg.clone();
                    json_or(&self.audit, &self.output, "*ffuf.Request", || req.audit_json(), "request");
                    if !retried && !self.cancel.is_cancelled() {
                        retried = true;
                        continue;
                    }
                    self.inc_error();
                    crate::debuglog(&e.msg);
                    if e.timeout {
                        let inputmsg = || -> String {
                            input.iter().map(|(k, v)| format!("{} : {}  // ", k, String::from_utf8_lossy(v))).collect()
                        };
                        if self.mm.matchers().contains_key("time") {
                            self.output.info(&format!("Timeout while 'time' matcher is active: {}", inputmsg()));
                        } else if self.mm.filters().contains_key("time") {
                            self.output.info(&format!("Timeout while 'time' filter is active: {}", inputmsg()));
                        }
                    }
                    return;
                }
            }
        };
        let mut resp = resp;
        json_or(&self.audit, &self.output, "*ffuf.Response", || resp.audit_json(), "response");
        if self.spurious_errors.load(SeqCst) > 0 {
            self.spurious_errors.store(0, SeqCst);
        }
        if (self.conf.stop_on_403 || self.conf.stop_on_all) && resp.status_code == 403 {
            self.count403.fetch_add(1, SeqCst);
        }
        if self.conf.stop_on_all && resp.status_code == 429 {
            self.count429.fetch_add(1, SeqCst);
        }
        self.pause_checkpoint().await;

        if self.conf.autocalibration {
            let host_key = util::host_url_from_request(&resp.request.url, &resp.request.host);
            self.calibrate_if_needed(&host_key, &input).await;
        }

        let mut matched = self.is_match(&resp);
        if !self.scraper.is_empty() {
            for sres in self.scraper.execute(&resp, matched) {
                resp.scraper_data.insert(sres.name.clone(), sres.results.clone());
                let _ = &sres.action; // "output" action: already recorded above
            }
            matched = self.is_match(&resp);
        }

        let req_url = resp.request.url.clone();
        let redirect_rel = resp.redirect_location(false);
        let redirect_abs = if self.conf.recursion && self.conf.recursion_strategy == "default" && !redirect_rel.is_empty() {
            Some(resp.redirect_location(true))
        } else {
            None
        };

        if matched {
            if let Some(rr) = &self.replay_runner {
                let mut rreq = rr.prepare(input.clone(), &ctx.basereq);
                rreq.position = position;
                let _ = rr.execute(rreq).await;
            }
            self.output.result(resp);
            self.update_progress();
            if self.conf.recursion && self.conf.recursion_strategy == "greedy" {
                self.handle_greedy(ctx, &req_url);
            }
        } else if !resp.scraper_data.is_empty() {
            self.output.result(resp);
        }
        if let Some(abs) = redirect_abs {
            self.handle_default(ctx, &req_url, &abs);
        }
    }

    fn handle_greedy(&self, ctx: &JobContext, url: &str) {
        if self.conf.recursion_depth == 0 || ctx.depth < self.conf.recursion_depth {
            let rec = format!("{}/FUZZ", url);
            self.push_job(QueueJob { url: rec.clone(), depth: ctx.depth + 1, req: Arc::new(Request::recursion(&self.conf, &rec)) });
            self.output.info(&format!("Adding a new job to the queue: {}", rec));
        } else {
            self.output.warning(&format!("Maximum recursion depth reached. Ignoring: {}", url));
        }
    }

    fn handle_default(&self, ctx: &JobContext, url: &str, redirect_abs: &str) {
        let rec = format!("{}/FUZZ", url);
        if format!("{}/", url) != redirect_abs {
            return;
        }
        if self.conf.recursion_depth == 0 || ctx.depth < self.conf.recursion_depth {
            self.push_job(QueueJob { url: rec.clone(), depth: ctx.depth + 1, req: Arc::new(Request::recursion(&self.conf, &rec)) });
            self.output.info(&format!("Adding a new job to the queue: {}", rec));
        } else {
            self.output.warning(&format!("Directory found, but recursion depth exceeded. Ignoring: {}", redirect_abs));
        }
    }

    // ------------------------------------------------------------------
    // autocalibration
    // ------------------------------------------------------------------

    fn autocalibration_strings(&self) -> BTreeMap<String, Vec<String>> {
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if !self.conf.autocalibration_strings.is_empty() {
            out.insert("custom".into(), self.conf.autocalibration_strings.clone());
            return out;
        }
        for strategy in &self.conf.autocalibration_strategies {
            let path = crate::config::autocalib_dir().join(format!("{}.json", strategy));
            let parsed: Result<BTreeMap<String, Vec<String>>, String> = std::fs::read(&path)
                .map_err(|e| format!("open {}: {}", path.display(), e))
                .and_then(|d| serde_json::from_slice(&d).map_err(|e| e.to_string()));
            match parsed {
                Ok(m) => {
                    for (k, v) in m {
                        let e = out.entry(k).or_default();
                        for x in v {
                            if !e.contains(&x) {
                                e.push(x);
                            }
                        }
                    }
                }
                Err(e) => self.output.warning(&format!("Skipping strategy \"{}\" because of error: {}\n", strategy, e)),
            }
        }
        out
    }

    async fn calibration_request(&self, inputs: &InputMap) -> Result<Response, ()> {
        let base = Request::base(&self.conf);
        let req = self.runner.prepare(Arc::new(inputs.clone()), &base);
        match self.runner.execute(req).await {
            Ok(resp) => {
                if self.is_match(&resp) {
                    Ok(resp)
                } else {
                    Err(())
                }
            }
            Err((e, _)) => {
                self.output.error(&format!("Encountered an error while executing autocalibration request: {}\n", e));
                self.inc_error();
                Err(())
            }
        }
    }

    async fn calibrate_if_needed(&self, host: &str, input: &InputMap) {
        if !self.conf.autocalibration {
            return;
        }
        // fast path: no lock once calibrated (Go takes a global mutex on
        // every single response here)
        if self.conf.autocalibration_per_host {
            if self.mm.calibrated_for_domain(host) {
                return;
            }
        } else if self.mm.calibrated() {
            return;
        }
        let _g = self.calib.lock().await;
        if self.conf.autocalibration_per_host {
            if self.mm.calibrated_for_domain(host) {
                return;
            }
            if !input.contains_key(&self.conf.autocalibration_keyword) {
                return;
            }
            let mut cinput = input.clone();
            for (_, v) in self.autocalibration_strings() {
                let mut responses = Vec::new();
                for cs in v {
                    cinput.insert(self.conf.autocalibration_keyword.clone(), cs.into_bytes());
                    if let Ok(r) = self.calibration_request(&cinput).await {
                        responses.push(r);
                        if let Err(e) = self.calibrate_filters(&responses, true) {
                            self.output.error(&e);
                        }
                    }
                }
            }
            self.mm.set_calibrated_for_host(host, true);
        } else {
            if self.mm.calibrated() {
                return;
            }
            let mut cinput = input.clone();
            for (_, v) in self.autocalibration_strings() {
                let mut responses = Vec::new();
                for cs in v {
                    cinput.insert(self.conf.autocalibration_keyword.clone(), cs.into_bytes());
                    if let Ok(r) = self.calibration_request(&cinput).await {
                        responses.push(r);
                    }
                }
                let _ = self.calibrate_filters(&responses, false);
            }
            self.mm.set_calibrated(true);
        }
    }

    fn calibrate_filters(&self, responses: &[Response], per_host: bool) -> Result<(), String> {
        let Some(first) = responses.first() else {
            return Err("No common filtering values found".into());
        };
        let domain = util::host_url_from_request(&first.request.url, &first.request.host);
        let checks: [(&str, fn(&Response) -> i64); 3] =
            [("size", |r| r.content_length), ("word", |r| r.content_words), ("line", |r| r.content_lines)];
        for (name, get) in checks {
            let base = get(first);
            if responses.iter().all(|r| get(r) == base) {
                let existing = if per_host { self.mm.filters_for_domain(&domain) } else { self.mm.filters() };
                if existing.values().any(|f| f.filter(first)) {
                    return Ok(());
                }
                let _ = if per_host {
                    self.mm.add_per_domain_filter(&domain, name, &base.to_string())
                } else {
                    self.mm.add_filter(name, &base.to_string(), false)
                };
                return Ok(());
            }
        }
        Err("No common filtering values found".into())
    }
}
