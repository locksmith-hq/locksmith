//! One statement of an agent, run in a transaction of its own.
//!
//! The extended protocol takes exactly one statement, so nothing can follow the agent's: `COMMIT; DROP TABLE t` is a
//! syntax error at the server, not something this code has to spot. The transaction is `READ ONLY` unless the agent
//! asked to write. That guards against accidents; what an agent may do is what the database user may do.
//!
//! A statement that writes is saved by a `COMMIT` sent after it ended well. Until then a lost connection, a timeout or a
//! revoked grant undoes it, and only a connection lost during that `COMMIT` leaves the outcome unknown
//! ([`QueryError::Unknown`]).
//!
//! The server's own error text reaches the agent, which needs it to fix its statement. It is never logged.

use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use super::SessionStats;
use super::client::{PgClient, SqlState};
use super::upstream::frame;

/// The most rows one statement answers with.
pub(super) const MAX_ROWS: u32 = 1000;
/// The most the answer's names and texts add up to, as they are written in JSON.
const MAX_SIZE: usize = 1024 * 1024;
/// How long the server works on an agent's statement.
pub(super) const STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the gateway waits for the server to end a statement it should have stopped, or to commit one.
const GRACE: Duration = Duration::from_secs(5);
/// Largest message read whole that is no row: column names, an error.
const MAX_MESSAGE: usize = 256 * 1024;
/// The most of one error text that is passed on, in characters.
const MAX_ERROR_TEXT: usize = 2000;

/// What the agent asked for.
pub(super) struct Statement<'a> {
    pub sql: &'a str,
    pub max_rows: u32,
    /// How long the server may work on it.
    pub timeout: Duration,
    /// Save what it changes.
    pub write: bool,
}

/// Which limit cut the rows short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Truncated {
    Rows,
    Size,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Answer {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub truncated: Option<Truncated>,
    /// What the server says it did (`INSERT 0 3`); none when the rows of a read were cut short.
    pub command: Option<String>,
}

/// The server's error, as it says it. No `Debug`: the text can repeat the statement.
#[derive(Default)]
pub(super) struct ServerError {
    pub code: String,
    pub message: String,
    pub detail: Option<String>,
    pub hint: Option<String>,
    /// Where in the statement, in characters from 1.
    pub position: Option<u32>,
}

pub(super) enum QueryError {
    /// The server refused the statement; nothing was saved.
    Server(ServerError),
    /// `COPY` between the server and its client.
    Copy,
    /// The database user is a superuser.
    Superuser,
    /// It ran for too long; nothing was saved.
    Timeout,
    /// The connection broke before the end; nothing was saved.
    Broken,
    /// The connection broke while the changes were being saved.
    Unknown,
}

/// A backend message: a row that does not fit is skipped unread.
enum Read {
    Whole(u8, Vec<u8>),
    Skipped,
}

impl PgClient {
    /// Runs one statement and answers its rows as text. The session is over afterwards.
    pub(super) async fn query(
        mut self,
        statement: &Statement<'_>,
        stats: &SessionStats,
    ) -> Result<Answer, QueryError> {
        let answer = self.transaction(statement, stats).await;
        match &answer {
            Err(QueryError::Timeout | QueryError::Broken | QueryError::Unknown) => {}
            _ => stats.ended_by_client(),
        }
        if !self.broken {
            let _ = tokio::time::timeout(Duration::from_secs(1), self.close()).await;
        }
        answer
    }

    async fn transaction(
        &mut self,
        statement: &Statement<'_>,
        stats: &SessionStats,
    ) -> Result<Answer, QueryError> {
        // The SELECT also takes the transaction's snapshot: after it, READ ONLY can't be taken back.
        let begin = format!(
            "BEGIN{}; SELECT set_config('statement_timeout', '{}', true), current_setting('is_superuser')",
            if statement.write { "" } else { " READ ONLY" },
            statement.timeout.as_millis(),
        );
        let settings = tokio::time::timeout(GRACE, self.run(&begin))
            .await
            .map_err(|_| QueryError::Timeout)?
            .map_err(|_| QueryError::Broken)?;
        // Its files and programs are the server's own, whatever the transaction allows.
        if settings.first().and_then(|r| r.get(1)).cloned().flatten() != Some("off".to_owned()) {
            return Err(QueryError::Superuser);
        }

        self.broken = true;
        let answer = tokio::time::timeout(statement.timeout + GRACE, self.one(statement, stats))
            .await
            .map_err(|_| QueryError::Timeout)??;
        if !statement.write || self.broken {
            return Ok(answer);
        }
        match tokio::time::timeout(GRACE, self.commit()).await {
            Ok(saved) => saved.map(|()| answer),
            Err(_) => Err(QueryError::Unknown),
        }
    }

    /// The statement itself, to the server's `ReadyForQuery`. A read whose rows are cut short for their size stops
    /// there, and leaves the session unusable.
    async fn one(
        &mut self,
        statement: &Statement<'_>,
        stats: &SessionStats,
    ) -> Result<Answer, QueryError> {
        let sent = request(statement);
        self.up
            .io
            .write_all(&sent)
            .await
            .map_err(|_| QueryError::Broken)?;
        self.up.io.flush().await.map_err(|_| QueryError::Broken)?;
        stats.add_in(sent.len());

        let limit = statement.max_rows as usize;
        let mut answer = Answer::default();
        let (mut size, mut refused) = (0usize, None);
        loop {
            let full = answer.truncated.is_some();
            let (tag, body) = match self
                .next(full, stats)
                .await
                .map_err(|_| QueryError::Broken)?
            {
                Read::Whole(tag, body) => (tag, body),
                Read::Skipped if full => continue,
                Read::Skipped => {
                    answer.truncated = Some(Truncated::Size);
                    if statement.write {
                        continue;
                    }
                    return Ok(answer);
                }
            };
            match tag {
                b'Z' => break,
                b'E' => refused = Some(ServerError::of(&body)),
                b'T' => {
                    answer.columns = columns(&body).ok_or(QueryError::Broken)?;
                    size += answer.columns.iter().map(|c| written(c)).sum::<usize>();
                }
                b'D' if answer.rows.len() == limit => answer.truncated = Some(Truncated::Rows),
                b'D' => {
                    let row = row(&body).ok_or(QueryError::Broken)?;
                    size += row
                        .iter()
                        .map(|v| v.as_deref().map_or(5, written))
                        .sum::<usize>();
                    if size <= MAX_SIZE {
                        answer.rows.push(row);
                        continue;
                    }
                    answer.truncated = Some(Truncated::Size);
                    if !statement.write {
                        return Ok(answer);
                    }
                }
                b'C' => {
                    let end = body.iter().position(|b| *b == 0).unwrap_or(body.len());
                    answer.command = Some(String::from_utf8_lossy(&body[..end]).into_owned());
                }
                // Parsed, bound, no columns, empty statement, portal suspended, notices and parameter changes.
                b'1' | b'2' | b'n' | b'I' | b's' | b'N' | b'S' | b'A' => {}
                b'G' | b'H' | b'W' => return Err(QueryError::Copy),
                _ => return Err(QueryError::Broken),
            }
        }
        self.broken = false;
        match refused {
            Some(e) => Err(QueryError::Server(e)),
            None => Ok(answer),
        }
    }

    /// The next message. A row that could not fit in an answer, and every row once it is `full`, is skipped.
    async fn next(&mut self, full: bool, stats: &SessionStats) -> std::io::Result<Read> {
        let tag = self.up.io.read_u8().await?;
        let len = self.up.io.read_u32().await? as usize;
        let len = len.checked_sub(4).ok_or(std::io::ErrorKind::InvalidData)?;
        stats.bytes_out.fetch_add(len as u64 + 5, Ordering::Relaxed);
        if tag == b'D' && (full || len > MAX_SIZE) {
            let mut rest = (&mut self.up.io).take(len as u64);
            let read = tokio::io::copy(&mut rest, &mut tokio::io::sink()).await?;
            return if read == len as u64 {
                Ok(Read::Skipped)
            } else {
                Err(std::io::ErrorKind::UnexpectedEof.into())
            };
        }
        if tag != b'D' && len > MAX_MESSAGE {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let mut body = vec![0u8; len];
        self.up.io.read_exact(&mut body).await?;
        Ok(Read::Whole(tag, body))
    }

    /// Saves what the statement changed. The server can still refuse here (a deferred constraint).
    async fn commit(&mut self) -> Result<(), QueryError> {
        self.broken = true;
        self.up
            .io
            .write_all(&frame(b'Q', b"COMMIT\0"))
            .await
            .map_err(|_| QueryError::Unknown)?;
        self.up.io.flush().await.map_err(|_| QueryError::Unknown)?;
        let stats = SessionStats::default();
        let mut refused = None;
        loop {
            match self.next(true, &stats).await {
                Ok(Read::Whole(b'Z', _)) => break,
                Ok(Read::Whole(b'E', body)) => refused = Some(ServerError::of(&body)),
                Ok(_) => {}
                Err(_) => return Err(QueryError::Unknown),
            }
        }
        self.broken = false;
        refused.map_or(Ok(()), |e| Err(QueryError::Server(e)))
    }
}

/// Parse, bind with every column as text, describe, execute and sync, in one go.
fn request(statement: &Statement<'_>) -> Zeroizing<Vec<u8>> {
    let mut parse = Zeroizing::new(Vec::with_capacity(statement.sql.len() + 4));
    parse.push(0);
    parse.extend_from_slice(statement.sql.as_bytes());
    parse.extend_from_slice(&[0, 0, 0]);
    // One row more than asked for says whether there are more. A write has no limit: a SELECT that calls a function would
    // stop at it, and what is saved would be half done.
    let limit = if statement.write {
        0
    } else {
        statement.max_rows + 1
    };
    let mut execute = vec![0];
    execute.extend_from_slice(&limit.to_be_bytes());
    let mut out = Zeroizing::new(Vec::with_capacity(statement.sql.len() + 64));
    out.extend_from_slice(&Zeroizing::new(frame(b'P', &parse)));
    out.extend_from_slice(&frame(b'B', &[0; 8]));
    out.extend_from_slice(&frame(b'D', b"P\0"));
    out.extend_from_slice(&frame(b'E', &execute));
    out.extend_from_slice(&frame(b'S', &[]));
    out
}

/// How long `text` is in JSON, with its quotes and comma.
fn written(text: &str) -> usize {
    let escaped = |b: u8| match b {
        b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 2,
        0..0x20 => 6,
        _ => 1,
    };
    3 + text.bytes().map(escaped).sum::<usize>()
}

/// The names in a `RowDescription` body.
fn columns(body: &[u8]) -> Option<Vec<String>> {
    let (count, mut rest) = body.split_first_chunk::<2>()?;
    let mut names = Vec::new();
    for _ in 0..u16::from_be_bytes(*count) {
        let end = rest.iter().position(|b| *b == 0)?;
        names.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        // Table, column number, type, its size and modifier, format.
        rest = rest.get(end + 1 + 18..)?;
    }
    rest.is_empty().then_some(names)
}

/// A `DataRow` body. A database whose encoding is `SQL_ASCII` can send bytes that are no text.
fn row(body: &[u8]) -> Option<Vec<Option<String>>> {
    let (count, mut rest) = body.split_first_chunk::<2>()?;
    let mut row = Vec::new();
    for _ in 0..u16::from_be_bytes(*count) {
        let (len, after) = rest.split_first_chunk::<4>()?;
        rest = after;
        match i32::from_be_bytes(*len) {
            -1 => row.push(None),
            len => {
                let (text, after) = rest.split_at_checked(usize::try_from(len).ok()?)?;
                row.push(Some(String::from_utf8_lossy(text).into_owned()));
                rest = after;
            }
        }
    }
    rest.is_empty().then_some(row)
}

impl ServerError {
    fn of(body: &[u8]) -> Self {
        let field = |tag: u8| {
            let text = body
                .split(|b| *b == 0)
                .find_map(|f| f.strip_prefix(&[tag]))?;
            let text = String::from_utf8_lossy(text);
            Some(text.chars().take(MAX_ERROR_TEXT).collect::<String>())
        };
        Self {
            code: SqlState::of(body).map_or_else(String::new, |c| c.as_str().to_owned()),
            message: field(b'M').unwrap_or_default(),
            detail: field(b'D'),
            hint: field(b'H'),
            position: field(b'P').and_then(|p| p.parse().ok()),
        }
    }
}

#[cfg(test)]
#[path = "query_tests.rs"]
mod tests;
