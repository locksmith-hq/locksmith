//! The per-install log settings (observability design, "What the organization sets, per
//! install"): the format of stdout, a filter per sink, the rotating files, the in-memory ring
//! and the personal-data switch. Everything is free and on the install's own machine; nothing
//! here sends a log anywhere (OTLP export is `OTEL_EXPORTER_OTLP_ENDPOINT`, unset by default).

use std::path::PathBuf;
use std::time::Duration;

use tracing_subscriber::filter::EnvFilter;

/// `json` prints one JSON object per line on stdout (OTel field names); `text`, the default, the
/// human-readable line.
pub const LOG_FORMAT_ENV: &str = "LOCKSMITH_LOG_FORMAT";
/// The stdout filter, in `tracing`'s `EnvFilter` syntax (`info`, `info,ls_control_plane=debug`).
/// Falls back to `RUST_LOG`, then `info`. Also the default of every other sink's filter.
pub const LOG_ENV: &str = "LOCKSMITH_LOG";
/// The fallback of [`LOG_ENV`].
pub const RUST_LOG_ENV: &str = "RUST_LOG";
/// The filter of what goes to OTLP (when `OTEL_EXPORTER_OTLP_ENDPOINT` is set); default: the
/// stdout filter.
pub const LOG_OTLP_ENV: &str = "LOCKSMITH_LOG_OTLP";
/// A folder for rotating NDJSON log files; unset: no files.
pub const LOG_DIR_ENV: &str = "LOCKSMITH_LOG_DIR";
/// The filter of the log files; default: the stdout filter.
pub const LOG_FILE_ENV: &str = "LOCKSMITH_LOG_FILE";
/// The size at which a log file is closed and a new one started, in MB (default 100).
pub const LOG_FILE_MAX_MB_ENV: &str = "LOCKSMITH_LOG_FILE_MAX_MB";
/// How many closed log files to keep per service (default 10).
pub const LOG_FILE_MAX_FILES_ENV: &str = "LOCKSMITH_LOG_FILE_MAX_FILES";
/// Closed log files older than this many days are deleted (default 14; `0` keeps them).
pub const LOG_FILE_MAX_AGE_DAYS_ENV: &str = "LOCKSMITH_LOG_FILE_MAX_AGE_DAYS";
/// How many recent events the in-memory ring keeps for the Diagnostics page, the export API and
/// the support bundle (default 10,000; `0` turns it off).
pub const LOG_RING_SIZE_ENV: &str = "LOCKSMITH_LOG_RING_SIZE";
/// The filter of the in-memory ring; default: the stdout filter.
pub const LOG_RING_ENV: &str = "LOCKSMITH_LOG_RING";
/// Headers sent with every OTLP export (`key=value,key=value`, for example a collector's API
/// key). The OTLP exporter reads it itself; it is named here for the settings reference. A
/// secret: never logged.
pub const OTLP_HEADERS_ENV: &str = "OTEL_EXPORTER_OTLP_HEADERS";

pub const DEFAULT_FILE_MAX_MB: u64 = 100;
pub const DEFAULT_FILE_MAX_FILES: usize = 10;
pub const DEFAULT_FILE_MAX_AGE_DAYS: u64 = 14;
pub const DEFAULT_RING_SIZE: usize = 10_000;
/// The largest ring an install may ask for (about a few hundred MB of events at most).
pub const MAX_RING_SIZE: usize = 1_000_000;

/// The stdout line format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// The rotating files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSettings {
    pub dir: PathBuf,
    /// The filter, or `None` for the stdout filter.
    pub filter: Option<String>,
    pub max_bytes: u64,
    pub max_files: usize,
    /// `None` keeps closed files whatever their age.
    pub max_age: Option<Duration>,
}

/// Every log setting but the stdout filter (which the service passes to `init`, see
/// [`stdout_filter`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSettings {
    pub format: LogFormat,
    /// The OTLP filter, or `None` for the stdout filter.
    pub otlp_filter: Option<String>,
    pub file: Option<FileSettings>,
    /// 0: no ring.
    pub ring_size: usize,
    /// The ring's filter, or `None` for the stdout filter.
    pub ring_filter: Option<String>,
}

impl Default for LogSettings {
    fn default() -> Self {
        Self {
            format: LogFormat::Text,
            otlp_filter: None,
            file: None,
            ring_size: DEFAULT_RING_SIZE,
            ring_filter: None,
        }
    }
}

impl LogSettings {
    /// The settings from the process environment. Values that do not parse fall back to their
    /// default and are named in the second part (names only), for a warning once logging is up.
    pub fn from_env() -> (Self, Vec<&'static str>) {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// The settings from `get`.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> (Self, Vec<&'static str>) {
        let mut invalid = Vec::new();
        let set = |k: &str| {
            get(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let mut number = |k: &'static str, default: u64| match set(k) {
            None => default,
            Some(v) => v.parse::<u64>().unwrap_or_else(|_| {
                invalid.push(k);
                default
            }),
        };
        let max_mb = number(LOG_FILE_MAX_MB_ENV, DEFAULT_FILE_MAX_MB).max(1);
        let max_files = number(LOG_FILE_MAX_FILES_ENV, DEFAULT_FILE_MAX_FILES as u64).max(1);
        let max_age_days = number(LOG_FILE_MAX_AGE_DAYS_ENV, DEFAULT_FILE_MAX_AGE_DAYS);
        let ring_size = number(LOG_RING_SIZE_ENV, DEFAULT_RING_SIZE as u64);
        let format = match set(LOG_FORMAT_ENV)
            .map(|v| v.to_ascii_lowercase())
            .as_deref()
        {
            None | Some("text") => LogFormat::Text,
            Some("json") => LogFormat::Json,
            Some(_) => {
                invalid.push(LOG_FORMAT_ENV);
                LogFormat::Text
            }
        };
        let file = set(LOG_DIR_ENV).map(|dir| FileSettings {
            dir: PathBuf::from(dir),
            filter: set(LOG_FILE_ENV),
            max_bytes: max_mb.saturating_mul(1024 * 1024),
            max_files: usize::try_from(max_files).unwrap_or(usize::MAX),
            max_age: (max_age_days > 0).then(|| Duration::from_secs(max_age_days * 86_400)),
        });
        let settings = Self {
            format,
            otlp_filter: set(LOG_OTLP_ENV),
            file,
            ring_size: usize::try_from(ring_size)
                .unwrap_or(usize::MAX)
                .min(MAX_RING_SIZE),
            ring_filter: set(LOG_RING_ENV),
        };
        (settings, invalid)
    }
}

/// The stdout filter text: [`LOG_ENV`], else [`RUST_LOG_ENV`], else `info`.
pub fn stdout_filter_text(get: impl Fn(&str) -> Option<String>) -> String {
    [LOG_ENV, RUST_LOG_ENV]
        .iter()
        .find_map(|k| {
            get(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_else(|| "info".to_owned())
}

/// The stdout filter from the process environment ([`stdout_filter_text`]); `info` when it does
/// not parse.
pub fn stdout_filter() -> EnvFilter {
    EnvFilter::try_new(stdout_filter_text(|k| std::env::var(k).ok()))
        .unwrap_or_else(|_| EnvFilter::new("info"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }

    #[test]
    fn defaults_keep_everything_local_and_off() {
        let (s, invalid) = LogSettings::from_lookup(|_| None);
        assert!(invalid.is_empty());
        assert_eq!(s, LogSettings::default());
        assert_eq!(s.format, LogFormat::Text);
        assert_eq!(s.file, None);
        assert_eq!(s.ring_size, 10_000);
    }

    #[test]
    fn every_setting_is_read() {
        let (s, invalid) = LogSettings::from_lookup(lookup(&[
            (LOG_FORMAT_ENV, "JSON"),
            (LOG_OTLP_ENV, "debug"),
            (LOG_DIR_ENV, "/var/log/locksmith"),
            (LOG_FILE_ENV, "debug,hyper=info"),
            (LOG_FILE_MAX_MB_ENV, "5"),
            (LOG_FILE_MAX_FILES_ENV, "3"),
            (LOG_FILE_MAX_AGE_DAYS_ENV, "0"),
            (LOG_RING_SIZE_ENV, "50"),
            (LOG_RING_ENV, "warn"),
        ]));
        assert!(invalid.is_empty());
        assert_eq!(s.format, LogFormat::Json);
        assert_eq!(s.otlp_filter.as_deref(), Some("debug"));
        let f = s.file.unwrap();
        assert_eq!(f.dir, PathBuf::from("/var/log/locksmith"));
        assert_eq!(f.filter.as_deref(), Some("debug,hyper=info"));
        assert_eq!(f.max_bytes, 5 * 1024 * 1024);
        assert_eq!(f.max_files, 3);
        assert_eq!(f.max_age, None);
        assert_eq!(s.ring_size, 50);
        assert_eq!(s.ring_filter.as_deref(), Some("warn"));
    }

    #[test]
    fn bad_values_fall_back_and_are_named() {
        let (s, invalid) = LogSettings::from_lookup(lookup(&[
            (LOG_FORMAT_ENV, "xml"),
            (LOG_RING_SIZE_ENV, "lots"),
            (LOG_DIR_ENV, "/logs"),
            (LOG_FILE_MAX_MB_ENV, "-1"),
        ]));
        assert_eq!(s.format, LogFormat::Text);
        assert_eq!(s.ring_size, DEFAULT_RING_SIZE);
        assert_eq!(s.file.unwrap().max_bytes, DEFAULT_FILE_MAX_MB * 1024 * 1024);
        assert_eq!(
            invalid,
            [LOG_FILE_MAX_MB_ENV, LOG_RING_SIZE_ENV, LOG_FORMAT_ENV]
        );
    }

    #[test]
    fn stdout_filter_prefers_locksmith_log_then_rust_log() {
        assert_eq!(stdout_filter_text(|_| None), "info");
        assert_eq!(
            stdout_filter_text(lookup(&[(RUST_LOG_ENV, "debug")])),
            "debug"
        );
        assert_eq!(
            stdout_filter_text(lookup(&[(RUST_LOG_ENV, "debug"), (LOG_ENV, "warn")])),
            "warn"
        );
        assert_eq!(
            stdout_filter_text(lookup(&[(LOG_ENV, " "), (RUST_LOG_ENV, "trace")])),
            "trace"
        );
    }
}
