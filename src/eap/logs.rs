//! An application's output, relayed live by the gateway over a WebSocket (feature `ws`).
//!
//! There is no HTTP action for it: what is asked for is a stream, and an instance on a worker node
//! is reached through the connection that node keeps open to the gateway.

use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use tokio::time::{Instant, Interval, MissedTickBehavior};
use tokio_tungstenite::tungstenite::Message;

use super::Eap;
use crate::serde_util::{lenient_string, lenient_u64};
use crate::ws::{self, io_error, PING_INTERVAL};
use crate::{Error, Result};

/// What the handshake is signed as.
const TARGET: &str = "gateway";
const ACTION: &str = "websocket";
/// How long [`Eap::tail_logs`] waits for the next frame.
const TAIL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// The levels from least to most severe.
const LEVELS: [&str; 6] = ["trace", "debug", "info", "warning", "error", "fatal"];

/// Reads a list that may be missing or `null`, which is empty.
fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> std::result::Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

/// Which output to read: one application's, from one instance or all of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogsRequest {
    /// The application, in the session's namespace.
    pub application_id: String,
    /// Only this instance; `None` for every one. One that is not the application's is a 404.
    pub instance_id: Option<String>,
    /// Lines of backlog each instance sends before its live output; 0 for live output only. The
    /// server sends at most [`MAX_LINES`](Self::MAX_LINES), however many are asked for.
    pub lines: u64,
}

impl LogsRequest {
    /// The backlog asked for unless `lines` says otherwise.
    pub const DEFAULT_LINES: u64 = 200;
    /// The most backlog lines the server sends per instance.
    pub const MAX_LINES: u64 = 2000;

    /// Every instance of `application_id`, with [`DEFAULT_LINES`](Self::DEFAULT_LINES) of backlog.
    pub fn new(application_id: impl Into<String>) -> Self {
        Self {
            application_id: application_id.into(),
            instance_id: None,
            lines: Self::DEFAULT_LINES,
        }
    }
}

/// An instance a log subscription covers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LogTarget {
    pub instance_id: Option<String>,
    /// The worker node it runs on; empty when the manager runs it itself.
    pub node: Option<String>,
    pub host: Option<String>,
    /// Whether its output can be read; `false` when its node is not connected to the gateway, and
    /// then nothing arrives from it.
    pub available: bool,
}

impl Default for LogTarget {
    fn default() -> Self {
        // Available unless it says otherwise: a gateway that predates the field only ever listed
        // instances it could stream.
        Self {
            instance_id: None,
            node: None,
            host: None,
            available: true,
        }
    }
}

/// The gateway accepted a subscription.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LogsAck {
    pub subscription: Option<String>,
    pub application_id: Option<String>,
    /// The instances covered, including those that are not available.
    #[serde(deserialize_with = "list")]
    pub targets: Vec<LogTarget>,
}

/// One line of an instance's output.
///
/// Every level arrives, whatever level the application's log channel is set to; use
/// [`at_least`](Self::at_least) to see less.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LogEntry {
    /// The line's own timestamp when it was JSON carrying one, otherwise when euclid read it.
    #[serde(deserialize_with = "lenient_string")]
    pub timestamp: Option<String>,
    /// `"trace"`, `"debug"`, `"info"`, `"warning"`, `"error"` or `"fatal"`.
    pub level: Option<String>,
    /// `"stdout"` or `"stderr"`.
    pub stream: Option<String>,
    pub message: Option<String>,
}

impl LogEntry {
    /// Whether the line is at least as severe as `minimum`, in any case. A line whose level is not
    /// known is kept rather than hidden, and an unknown `minimum` keeps everything.
    pub fn at_least(&self, minimum: &str) -> bool {
        let rank = |level: &str| LEVELS.iter().position(|l| l.eq_ignore_ascii_case(level));
        match (rank(minimum), self.level.as_deref().and_then(rank)) {
            (Some(wanted), Some(actual)) => actual >= wanted,
            _ => true,
        }
    }
}

/// Lines from one instance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LogBatch {
    pub subscription: Option<String>,
    pub application_id: Option<String>,
    pub instance_id: Option<String>,
    pub node: Option<String>,
    pub host: Option<String>,
    /// Whether these lines were written before the subscription, rather than live.
    pub backlog: bool,
    /// Whether this is the instance's last backlog batch; what follows from it is live.
    pub backlog_end: bool,
    #[serde(deserialize_with = "list")]
    pub entries: Vec<LogEntry>,
}

/// What an [`ApplicationLogStream`] receives.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogFrame {
    /// The subscription was accepted; always the first frame.
    Ack(LogsAck),
    /// Output of one instance: its backlog, then what it writes from now on.
    Log(LogBatch),
    /// The gateway dropped this many frames because they were not read fast enough. They are gone
    /// from this stream, but still in the application's log files.
    Lag { dropped: u64 },
}

/// The last lines an application's instances wrote, from [`Eap::tail_logs`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplicationLogs {
    pub application_id: Option<String>,
    /// Every instance covered, including those that could not be read - see
    /// [`skipped`](Self::skipped).
    pub targets: Vec<LogTarget>,
    /// The backlog as it arrived, each batch naming its instance. Not merged by time: instances on
    /// different machines do not share a clock to merge by.
    pub batches: Vec<LogBatch>,
    /// Frames the gateway dropped; 0 when the backlog arrived whole.
    pub dropped: u64,
}

impl ApplicationLogs {
    /// The instances that sent nothing because their node is not connected to the gateway.
    pub fn skipped(&self) -> impl Iterator<Item = &LogTarget> {
        self.targets.iter().filter(|t| !t.available)
    }

    /// The lines of one instance, oldest first.
    pub fn entries<'a>(&'a self, instance_id: &'a str) -> impl Iterator<Item = &'a LogEntry> {
        self.batches
            .iter()
            .filter(move |b| b.instance_id.as_deref() == Some(instance_id))
            .flat_map(|b| &b.entries)
    }
}

/// One application's output as it is written, from [`Eap::stream_logs`].
///
/// A stream is one subscription, and dropping it (or [`close`](Self::close)) ends the subscription.
/// It does not reconnect: a new subscription sends every instance's backlog again, so whether to
/// open one is left to the caller.
///
/// Keep calling [`next`](Self::next): reading and the keepalive that stops the gateway closing a
/// quiet connection both happen there.
pub struct ApplicationLogStream {
    socket: ws::Socket,
    keepalive: Interval,
    ended: bool,
}

impl std::fmt::Debug for ApplicationLogStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplicationLogStream")
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl ApplicationLogStream {
    /// The next frame, or `None` once the connection was closed.
    ///
    /// The first is [`LogFrame::Ack`]; a subscription the gateway refuses is an
    /// [`Error::Service`] instead: 403 for a caller who is not an administrator, 404 for an unknown
    /// application or instance. A connection that fails is an [`Error::Io`], and `None` after it.
    ///
    /// Cancel-safe: no frame is lost when the future is dropped, e.g. by a `select!` or a timeout.
    pub async fn next(&mut self) -> Option<Result<LogFrame>> {
        while !self.ended {
            tokio::select! {
                message = self.socket.next() => match message {
                    Some(Ok(Message::Text(text))) => {
                        if let Some(frame) = parse_frame(text.as_str()) {
                            return Some(frame);
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => self.ended = true,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        self.ended = true;
                        return Some(Err(io_error(format!("application log stream failed: {e}"))));
                    }
                },
                _ = self.keepalive.tick() => {
                    // A ping that cannot be sent is not reported: reading says how it ended.
                    let _ = self.socket.send(Message::Ping(Vec::new().into())).await;
                }
            }
        }
        None
    }

    /// Ends the subscription by closing the connection.
    pub async fn close(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(3), self.socket.close(None)).await;
    }
}

/// Reads one frame; `None` for one that is not JSON or of a type this client does not know, so a
/// gateway that sends more than it used to does not break an older client.
fn parse_frame(text: &str) -> Option<Result<LogFrame>> {
    let root: Value = serde_json::from_str(text).ok()?;
    match root.get("type")?.as_str()? {
        "logs-ack" => Some(serde_json::from_value(root).map(LogFrame::Ack).map_err(Error::from)),
        "log" => Some(serde_json::from_value(root).map(LogFrame::Log).map_err(Error::from)),
        "lag" => {
            let dropped = root.get("dropped").map_or(Ok(0), lenient_u64).unwrap_or(0);
            Some(Ok(LogFrame::Lag { dropped }))
        }
        "error" => {
            let status = root.get("status").and_then(Value::as_u64).unwrap_or(0);
            // The text arrives under both names, and either may be all a gateway sends.
            let message = ["message", "error"]
                .iter()
                .find_map(|name| root.get(name)?.as_str())
                .unwrap_or_default();
            let status = u16::try_from(status).unwrap_or(0);
            Some(Err(Error::service("eap", "logs-subscribe", status, message)))
        }
        _ => None,
    }
}

impl Eap {
    /// Streams an application's output: each instance's last lines, then what it writes from now
    /// on, until the stream is dropped - `euclid-cli eap logs --follow`.
    ///
    /// ```no_run
    /// # async fn run(eap: euclid_rdk::Eap) -> euclid_rdk::Result<()> {
    /// use euclid_rdk::eap::{LogFrame, LogsRequest};
    ///
    /// let mut logs = eap.stream_logs(&LogsRequest::new("billing")).await?;
    /// while let Some(frame) = logs.next().await {
    ///     if let LogFrame::Log(batch) = frame? {
    ///         for entry in batch.entries.iter().filter(|e| e.at_least("warning")) {
    ///             println!("{:?} {:?}", batch.instance_id, entry.message);
    ///         }
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the connection cannot be made - WebSocket support may be disabled on the
    /// gateway. A refused subscription is reported by [`ApplicationLogStream::next`].
    pub async fn stream_logs(&self, request: &LogsRequest) -> Result<ApplicationLogStream> {
        if request.application_id.is_empty() {
            return Err(Error::invalid("application_id is required"));
        }
        let mut socket = ws::connect(&ws::Handshake {
            base_url: self.client.base_url(),
            identity: self.client.identity(),
            target: TARGET,
            action: ACTION,
            ca_cert_path: self.client.ca_cert_path(),
            what: "application log stream",
        })
        .await?;

        // Echoed on the ack and on an error; one stream sends one subscription, so it only has to
        // be there.
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let frame = json!({
            "type": "logs-subscribe",
            "id": format!("logs-{nanos:x}"),
            "applicationId": request.application_id,
            "instanceId": request.instance_id.as_deref().unwrap_or_default(),
            "lines": request.lines,
        });
        socket
            .send(Message::Text(frame.to_string().into()))
            .await
            .map_err(|e| io_error(format!("failed to send the log subscription: {e}")))?;

        let mut keepalive = tokio::time::interval_at(Instant::now() + PING_INTERVAL, PING_INTERVAL);
        keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Ok(ApplicationLogStream {
            socket,
            keepalive,
            ended: false,
        })
    }

    /// The last lines an application's instances wrote - `euclid-cli eap logs` without `--follow`.
    /// Gives up when nothing arrives for 30 seconds.
    pub async fn tail_logs(&self, request: &LogsRequest) -> Result<ApplicationLogs> {
        self.tail_logs_with_timeout(request, TAIL_IDLE_TIMEOUT).await
    }

    /// [`tail_logs`](Self::tail_logs), giving up when nothing arrives for `idle_timeout`.
    ///
    /// Returns once every available instance has sent its backlog; those on a node that is not
    /// connected are in [`ApplicationLogs::skipped`]. A connection that ends early returns what had
    /// arrived.
    ///
    /// # Errors
    ///
    /// [`Error::Service`] if the gateway refuses the subscription; [`Error::Io`] on the timeout, or
    /// if the connection ends before the subscription was acknowledged.
    pub async fn tail_logs_with_timeout(
        &self,
        request: &LogsRequest,
        idle_timeout: Duration,
    ) -> Result<ApplicationLogs> {
        let mut stream = self.stream_logs(request).await?;
        let mut logs = ApplicationLogs::default();
        let mut acknowledged = false;
        let mut awaiting: HashSet<Option<String>> = HashSet::new();
        loop {
            let frame = tokio::time::timeout(idle_timeout, stream.next()).await.map_err(|_| {
                io_error(format!(
                    "timed out waiting for the backlog of {}",
                    request.application_id
                ))
            })?;
            match frame {
                Some(Ok(LogFrame::Ack(ack))) => {
                    acknowledged = true;
                    let available = ack.targets.iter().filter(|t| t.available);
                    awaiting = available.map(|t| t.instance_id.clone()).collect();
                    logs.application_id = ack.application_id;
                    logs.targets = ack.targets;
                }
                Some(Ok(LogFrame::Log(batch))) => {
                    if batch.backlog_end {
                        awaiting.remove(&batch.instance_id);
                    }
                    logs.batches.push(batch);
                }
                Some(Ok(LogFrame::Lag { dropped })) => logs.dropped += dropped,
                Some(Err(Error::Io(_))) | None if acknowledged => return Ok(logs),
                Some(Err(e)) => return Err(e),
                None => {
                    return Err(io_error(
                        "the log stream closed before the subscription was acknowledged",
                    ))
                }
            }
            if acknowledged && awaiting.is_empty() {
                stream.close().await;
                return Ok(logs);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_rank_and_unknown_ones_are_kept() {
        let entry = |level: &str| LogEntry {
            level: Some(level.into()),
            ..Default::default()
        };
        assert!(entry("error").at_least("warning"));
        assert!(entry("WARNING").at_least("Warning"));
        assert!(!entry("info").at_least("warning"));
        assert!(entry("notice").at_least("fatal"));
        assert!(LogEntry::default().at_least("fatal"));
        assert!(entry("trace").at_least("bogus"));
    }

    #[test]
    fn unknown_frames_are_ignored_and_errors_read_either_name() {
        assert!(parse_frame("nonsense").is_none());
        assert!(parse_frame(r#"{"type":"novelty"}"#).is_none());
        let error = parse_frame(r#"{"type":"error","status":404,"error":"no such app"}"#);
        match error {
            Some(Err(Error::Service { status, body, .. })) => assert_eq!((status, body.as_str()), (404, "no such app")),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse_frame(r#"{"type":"lag","dropped":3}"#),
            Some(Ok(LogFrame::Lag { dropped: 3 }))
        ));
    }
}
