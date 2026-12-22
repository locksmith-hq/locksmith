//! The local log sinks (observability design, "On-premise: the organization controls its own
//! logs"): JSON lines on stdout, rotating NDJSON files and the in-memory ring of recent events.
//! Each is a `tracing` layer with its own filter; each builds its [`LogRecord`] through the same
//! [`Redactor`] as the console and OTLP, so secret values never reach any of them.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::Map;
use time::OffsetDateTime;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use super::record::{self, LogRecord, Severity};
use super::redact::Redactor;
use super::settings::FileSettings;
use super::{EXPORT_FAILURE_MESSAGE, is_internal_event};

/// Stores span fields for the record of every event inside them.
macro_rules! span_fields {
    () => {
        fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
            record::on_new_span(&self.redactor, attrs, id, &ctx);
        }

        fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
            record::on_record(&self.redactor, id, values, &ctx);
        }
    };
}

/// `LOCKSMITH_LOG_FORMAT=json`: one JSON object per line on stdout.
pub(crate) struct JsonLayer<W> {
    writer: W,
    redactor: Arc<Redactor>,
    service: &'static str,
}

impl<W> JsonLayer<W> {
    pub(crate) fn new(writer: W, redactor: Arc<Redactor>, service: &'static str) -> Self {
        Self {
            writer,
            redactor,
            service,
        }
    }
}

impl<S, W> Layer<S> for JsonLayer<W>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    W: for<'a> MakeWriter<'a> + 'static,
{
    span_fields!();

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let record = if is_internal_event(event) {
            // As on the text console: the exporter's own text may hold the endpoint URL.
            LogRecord {
                time: OffsetDateTime::now_utc(),
                severity: Severity::Warn,
                body: EXPORT_FAILURE_MESSAGE.to_owned(),
                attributes: Map::new(),
                trace_id: None,
                span_id: None,
                service: self.service,
            }
        } else {
            record::build(event, &ctx, &self.redactor, self.service)
        };
        let mut line = record.to_json_line();
        line.push('\n');
        let _ = self
            .writer
            .make_writer_for(event.metadata())
            .write_all(line.as_bytes());
    }
}

/// The in-memory ring: the last `capacity` events, redacted, newest last. Per process: the
/// API's ring holds what the API logged.
#[derive(Debug)]
pub struct LogRing {
    capacity: usize,
    inner: Mutex<RingInner>,
}

#[derive(Debug, Default)]
struct RingInner {
    next_seq: u64,
    items: VecDeque<RingEntry>,
}

/// One event in the ring, with its position (increasing, never reused) for paging.
#[derive(Debug, Clone)]
pub struct RingEntry {
    pub seq: u64,
    pub record: Arc<LogRecord>,
}

impl LogRing {
    /// A ring of `capacity` events (0: it keeps nothing).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            inner: Mutex::new(RingInner {
                next_seq: 1,
                items: VecDeque::with_capacity(capacity.min(1024)),
            }),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Add `record`, dropping the oldest when full.
    pub fn push(&self, record: LogRecord) {
        if self.capacity == 0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.items.len() >= self.capacity {
            inner.items.pop_front();
        }
        let seq = inner.next_seq;
        inner.next_seq += 1;
        inner.items.push_back(RingEntry {
            seq,
            record: Arc::new(record),
        });
    }

    /// Every event held, oldest first (cheap: the records are shared).
    pub fn snapshot(&self) -> Vec<RingEntry> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.items.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .items
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub(crate) struct RingLayer {
    ring: Arc<LogRing>,
    redactor: Arc<Redactor>,
    service: &'static str,
}

impl RingLayer {
    pub(crate) fn new(ring: Arc<LogRing>, redactor: Arc<Redactor>, service: &'static str) -> Self {
        Self {
            ring,
            redactor,
            service,
        }
    }
}

impl<S> Layer<S> for RingLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    span_fields!();

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        self.ring
            .push(record::build(event, &ctx, &self.redactor, self.service));
    }
}

/// How many lines may wait for the file writer before new ones are dropped: a slow disk never
/// slows a request.
const FILE_QUEUE: usize = 8192;

enum FileMsg {
    Line(String),
    Flush(SyncSender<()>),
}

/// Rotating NDJSON files in one folder: `<service>.ndjson` is written, and when it would pass
/// `max_bytes` it is renamed `<service>.<UTC time>.ndjson` (to the nanosecond, so the names sort
/// by time) and a new one started. Closed files
/// beyond `max_files`, or older than `max_age`, are deleted.
#[derive(Debug)]
pub struct RotatingFile {
    dir: PathBuf,
    service: String,
    max_bytes: u64,
    max_files: usize,
    max_age: Option<Duration>,
    file: Option<File>,
    size: u64,
}

/// The suffix of every log file.
pub const LOG_FILE_SUFFIX: &str = ".ndjson";

impl RotatingFile {
    pub fn open(settings: &FileSettings, service: &str) -> io::Result<Self> {
        fs::create_dir_all(&settings.dir)?;
        let mut f = Self {
            dir: settings.dir.clone(),
            service: service.to_owned(),
            max_bytes: settings.max_bytes,
            max_files: settings.max_files,
            max_age: settings.max_age,
            file: None,
            size: 0,
        };
        f.reopen()?;
        f.prune();
        Ok(f)
    }

    /// The file being written.
    pub fn current_path(&self) -> PathBuf {
        self.dir.join(format!("{}{LOG_FILE_SUFFIX}", self.service))
    }

    fn reopen(&mut self) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(self.current_path())?;
        self.size = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.file = Some(file);
        Ok(())
    }

    /// Append one line (with its newline), rotating first when it would not fit.
    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        let len = line.len() as u64;
        if self.size > 0 && self.size + len > self.max_bytes {
            self.rotate()?;
        }
        let file = match self.file.as_mut() {
            Some(f) => f,
            None => {
                self.reopen()?;
                self.file
                    .as_mut()
                    .ok_or_else(|| io::Error::other("no log file"))?
            }
        };
        file.write_all(line.as_bytes())?;
        self.size += len;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }

    fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        let stamp = OffsetDateTime::now_utc();
        let base = format!(
            "{}.{:04}{:02}{:02}T{:02}{:02}{:02}.{:09}Z",
            self.service,
            stamp.year(),
            u8::from(stamp.month()),
            stamp.day(),
            stamp.hour(),
            stamp.minute(),
            stamp.second(),
            stamp.nanosecond()
        );
        let mut target = self.dir.join(format!("{base}{LOG_FILE_SUFFIX}"));
        let mut n = 1;
        while target.exists() {
            target = self.dir.join(format!("{base}-{n}{LOG_FILE_SUFFIX}"));
            n += 1;
        }
        fs::rename(self.current_path(), &target)?;
        self.reopen()?;
        self.prune();
        Ok(())
    }

    /// The closed files of this service, oldest first.
    pub fn closed_files(dir: &Path, service: &str) -> Vec<PathBuf> {
        let prefix = format!("{service}.");
        let current = format!("{service}{LOG_FILE_SUFFIX}");
        let mut files: Vec<PathBuf> = fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                (name.starts_with(&prefix) && name.ends_with(LOG_FILE_SUFFIX) && name != current)
                    .then(|| e.path())
            })
            .collect();
        // The UTC stamp in the name sorts by time.
        files.sort();
        files
    }

    fn prune(&self) {
        let files = Self::closed_files(&self.dir, &self.service);
        let excess = files.len().saturating_sub(self.max_files);
        let now = SystemTime::now();
        for (i, path) in files.iter().enumerate() {
            let too_old = self.max_age.is_some_and(|age| {
                fs::metadata(path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| now.duration_since(t).ok())
                    .is_some_and(|d| d > age)
            });
            if i < excess || too_old {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// Writes the records to [`RotatingFile`]s from its own thread.
pub(crate) struct FileLayer {
    tx: SyncSender<FileMsg>,
    dropped: Arc<AtomicU64>,
    redactor: Arc<Redactor>,
    service: &'static str,
}

/// Lets [`super::Telemetry`] flush the file writer on shutdown.
#[derive(Clone)]
pub(crate) struct FileHandle {
    tx: SyncSender<FileMsg>,
}

impl FileHandle {
    /// Wait (at most `timeout`) until every queued line is on disk.
    pub(crate) fn flush(&self, timeout: Duration) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(FileMsg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(timeout);
        }
    }
}

impl FileLayer {
    /// Open the files and start the writer thread.
    pub(crate) fn start(
        settings: &FileSettings,
        redactor: Arc<Redactor>,
        service: &'static str,
    ) -> io::Result<(Self, FileHandle)> {
        let file = RotatingFile::open(settings, service)?;
        let (tx, rx) = mpsc::sync_channel(FILE_QUEUE);
        std::thread::Builder::new()
            .name("ls-log-files".into())
            .spawn(move || write_files(file, rx))?;
        let handle = FileHandle { tx: tx.clone() };
        Ok((
            Self {
                tx,
                dropped: Arc::new(AtomicU64::new(0)),
                redactor,
                service,
            },
            handle,
        ))
    }
}

fn write_files(mut file: RotatingFile, rx: Receiver<FileMsg>) {
    while let Ok(msg) = rx.recv() {
        match msg {
            // A full disk loses lines; it never stops the service.
            FileMsg::Line(line) => {
                let _ = file.write_line(&line);
            }
            FileMsg::Flush(ack) => {
                let _ = file.flush();
                let _ = ack.send(());
            }
        }
    }
}

impl<S> Layer<S> for FileLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    span_fields!();

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut line = record::build(event, &ctx, &self.redactor, self.service).to_json_line();
        line.push('\n');
        if let Err(TrySendError::Full(_)) = self.tx.try_send(FileMsg::Line(line)) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(body: &str) -> LogRecord {
        LogRecord {
            time: OffsetDateTime::now_utc(),
            severity: Severity::Info,
            body: body.into(),
            attributes: Map::new(),
            trace_id: None,
            span_id: None,
            service: "locksmith-api",
        }
    }

    #[test]
    fn the_ring_keeps_the_newest_events() {
        let ring = LogRing::new(3);
        for i in 0..5 {
            ring.push(record(&format!("e{i}")));
        }
        let s = ring.snapshot();
        assert_eq!(
            s.iter().map(|e| e.record.body.as_str()).collect::<Vec<_>>(),
            ["e2", "e3", "e4"]
        );
        assert_eq!(s.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 4, 5]);
        let off = LogRing::new(0);
        off.push(record("x"));
        assert!(off.is_empty());
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ls-service-{name}-{}-{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn files_rotate_by_size_and_keep_at_most_max_files() {
        let dir = temp_dir("rotate");
        let settings = FileSettings {
            dir: dir.clone(),
            filter: None,
            max_bytes: 100,
            max_files: 2,
            max_age: None,
        };
        let mut f = RotatingFile::open(&settings, "locksmith-api").unwrap();
        let line = format!("{}\n", "x".repeat(59));
        for _ in 0..8 {
            f.write_line(&line).unwrap();
        }
        f.flush().unwrap();
        let closed = RotatingFile::closed_files(&dir, "locksmith-api");
        assert_eq!(closed.len(), 2, "{closed:?}");
        let current = fs::read_to_string(f.current_path()).unwrap();
        assert_eq!(current, line);
        for c in &closed {
            assert_eq!(fs::read_to_string(c).unwrap(), line);
        }
        // Another service's files in the same folder are left alone.
        fs::write(dir.join("locksmith-gateway.20260101T000000Z.ndjson"), "g\n").unwrap();
        f.write_line(&line).unwrap();
        assert!(
            dir.join("locksmith-gateway.20260101T000000Z.ndjson")
                .exists()
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn log_files_are_private_to_the_service_user() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_dir("mode");
        let settings = FileSettings {
            dir: dir.clone(),
            filter: None,
            max_bytes: 1024,
            max_files: 1,
            max_age: None,
        };
        let f = RotatingFile::open(&settings, "locksmith-api").unwrap();
        let mode = fs::metadata(f.current_path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        fs::remove_dir_all(&dir).unwrap();
    }
}
