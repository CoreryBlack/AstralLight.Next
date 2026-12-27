//! Opt in with ASTRAL_PHASE_DIR pointing at an empty directory. Both fixtures
//! run on current-thread Tokio runtimes. Only completions on that thread count.
use std::{
    cell::RefCell,
    fs::File,
    io::{self, BufWriter, Write},
    time::Instant,
};
use tracing::{
    field::{Field, Visit},
    Event, Subscriber,
};
use tracing_subscriber::{layer::Context, prelude::*};

thread_local! {
    static ACTIVE: RefCell<Option<Timeline>> = const { RefCell::new(None) };
}

// A missing or unsupported CPU clock leaves the CSV cell empty.
fn thread_cpu() -> Option<u128> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let mut value = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: value is a writable, aligned timespec for this synchronous call.
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut value) } == 0 {
            return Some(value.tv_sec as u128 * 1_000_000_000 + value.tv_nsec as u128);
        }
    }
    None
}
fn delta(start: Option<u128>, stop: Option<u128>) -> String {
    start
        .zip(stop)
        .and_then(|(a, b)| b.checked_sub(a))
        .map(|d| d.to_string())
        .unwrap_or_default()
}

struct Detail {
    parent: usize,
    name: &'static str,
    start: u128,
    cpu: Option<u128>,
    query: usize,
}

struct Timeline {
    details: Vec<Detail>,
    origin: Instant,
    stages: Vec<(&'static str, u128, Option<u128>)>,
    // Completion offset, client elapsed. Never retain SQL or parameters.
    queries: Vec<(usize, u128, u128)>,
    overflow: bool,
}

impl Timeline {
    fn record(&mut self, nanos: u128) {
        if self.queries.len() >= 16384 {
            self.overflow = true;
            return;
        }
        self.queries.push((
            self.stages.len() - 1,
            self.origin.elapsed().as_nanos(),
            nanos,
        ));
    }

    fn write(
        &self,
        mut out: impl Write,
        end: u128,
        cpu_end: Option<u128>,
        calibration: u128,
    ) -> io::Result<()> {
        writeln!(
            out,
            "kind,stage,end_ns,elapsed_ns,queries,sqlx_sum_ns,thread_cpu_ns"
        )?;
        let mut total = 0;
        let mut queries = self.queries.iter().peekable();
        for (i, (name, start, cpu)) in self.stages.iter().enumerate() {
            let stop = self.stages.get(i + 1).map_or(end, |s| s.1);
            let used = delta(*cpu, self.stages.get(i + 1).map_or(cpu_end, |s| s.2));
            let mut count = 0;
            let mut sum = 0;
            while let Some((_, at, ns)) = queries.next_if(|q| q.0 == i) {
                writeln!(out, "sqlx,{name},{at},{ns},,,")?;
                count += 1;
                sum += ns;
            }
            let elapsed = stop - start;
            total += elapsed;
            writeln!(out, "phase,{name},{stop},{elapsed},{count},{sum},{used}")?;
        }
        for (i, d) in self.details.iter().enumerate() {
            let next = self.details.get(i + 1).filter(|n| n.parent == d.parent);
            let boundary = self.stages.get(d.parent + 1);
            let (stop, stop_cpu, last) = if let Some(n) = next {
                (n.start, n.cpu, n.query)
            } else {
                (
                    boundary.map_or(end, |b| b.1),
                    boundary.map_or(cpu_end, |b| b.2),
                    self.queries.partition_point(|q| q.0 <= d.parent),
                )
            };
            let slice = &self.queries[d.query..last];
            writeln!(
                out,
                "detail,{}.{},{},{},{},{},{}",
                self.stages[d.parent].0,
                d.name,
                stop,
                stop - d.start,
                slice.len(),
                slice.iter().map(|q| q.2).sum::<u128>(),
                delta(d.cpu, stop_cpu)
            )?;
        }
        assert_eq!(total, end);
        assert!(queries.next().is_none());
        writeln!(
            out,
            "total,fixture,{end},{total},{},{},{}",
            self.queries.len(),
            self.queries.iter().map(|q| q.2).sum::<u128>(),
            delta(self.stages[0].2, cpu_end)
        )?;
        writeln!(out, "control,clock_pair_median,,{calibration},,,")?;
        out.flush()
    }
}

pub(super) fn mark(name: &'static str) {
    ACTIVE.with_borrow_mut(|state| {
        if let Some(t) = state {
            t.stages
                .push((name, t.origin.elapsed().as_nanos(), thread_cpu()));
        }
    });
}

struct Queries;

#[derive(Default)]
pub(super) struct Elapsed(pub(super) Option<u128>);
impl Visit for Elapsed {
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
    fn record_f64(&mut self, field: &Field, value: f64) {
        if field.name() == "elapsed_secs" {
            self.0 = Some(std::time::Duration::from_secs_f64(value).as_nanos());
        }
    }
}
impl<S: Subscriber> tracing_subscriber::Layer<S> for Queries {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if event.metadata().target() == "astral::governance_phase" {
            ACTIVE.with_borrow_mut(|t| {
                if let Some(t) = t {
                    if t.details.len() >= 4096 {
                        t.overflow = true;
                        return;
                    }
                    t.details.push(Detail {
                        parent: t.stages.len() - 1,
                        name: event.metadata().name(),
                        start: t.origin.elapsed().as_nanos(),
                        cpu: thread_cpu(),
                        query: t.queries.len(),
                    });
                }
            });
            return;
        }
        if event.metadata().target() != "sqlx::query" {
            return;
        }
        let mut elapsed = Elapsed::default();
        event.record(&mut elapsed);
        if let Some(ns) = elapsed.0 {
            ACTIVE.with_borrow_mut(|t| {
                if let Some(t) = t {
                    t.record(ns)
                }
            });
        }
    }
}

pub(super) struct Probe {
    _guard: tracing::subscriber::DefaultGuard,
    file: File,
    calibration: u128,
}
pub(super) fn start(label: &str) -> Option<Probe> {
    let dir = std::path::PathBuf::from(std::env::var_os("ASTRAL_PHASE_DIR")?);
    let file = File::create_new(dir.join(format!("{label}.csv"))).expect("fresh probe output");
    let mut samples = [0; 1001];
    for sample in &mut samples {
        *sample = Instant::now().elapsed().as_nanos();
    }
    samples.sort_unstable();
    let guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(
        Queries.with_filter(tracing_subscriber::filter::filter_fn(|m| {
            matches!(m.target(), "sqlx::query" | "astral::governance_phase")
        })),
    ));
    let queries = Vec::with_capacity(2048);
    let mut stages = Vec::with_capacity(128);
    stages.push(("pool", 0, thread_cpu()));
    ACTIVE.with_borrow_mut(|t| {
        assert!(t.is_none());
        *t = Some(Timeline {
            details: Vec::with_capacity(256),
            origin: Instant::now(),
            stages,
            queries,
            overflow: false,
        });
    });
    Some(Probe {
        _guard: guard,
        file,
        calibration: samples[500],
    })
}
impl Drop for Probe {
    fn drop(&mut self) {
        let t = ACTIVE.take().unwrap();
        let end = t.origin.elapsed().as_nanos();
        let cpu_end = thread_cpu();
        if std::thread::panicking() {
            let _ = writeln!(&self.file, "incomplete,panic,,,,,");
            let _ = t.write(BufWriter::new(&self.file), end, cpu_end, self.calibration);
        } else {
            assert!(
                !t.overflow && !t.queries.is_empty(),
                "incomplete SQLx trace"
            );
            t.write(BufWriter::new(&self.file), end, cpu_end, self.calibration)
                .unwrap();
        }
    }
}

#[test]
fn nested_queries_do_not_extend_wall_time() {
    let t = Timeline {
        details: vec![Detail {
            parent: 0,
            name: "part",
            start: 1,
            cpu: Some(21),
            query: 0,
        }],
        origin: Instant::now(),
        stages: vec![("first", 0, Some(21)), ("second", 11, Some(24))],
        queries: vec![(0, 9, 7), (0, 10, 9)],
        overflow: false,
    };
    let mut csv = Vec::new();
    t.write(&mut csv, 17, Some(26), 1).unwrap();
    let csv = String::from_utf8(csv).unwrap();
    assert!(csv.contains("detail,first.part,11,10,2,16,3"));
    assert!(csv
        .contains("phase,first,11,11,2,16,3\nphase,second,17,6,0,0,2\ndetail,first.part,11,10,2,16,3\ntotal,fixture,17,17,2,16,5"));
}
