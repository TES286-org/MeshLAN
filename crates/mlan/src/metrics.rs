//! The metrics endpoint: a localhost HTTP server that answers scrapes
//! with the reassembly counters of every network, in the Prometheus
//! text format. See `docs/CONFIGURATION.md` for the `[metrics]`
//! section that enables it.

use std::sync::Arc;
use std::time::Duration;

use std::fmt::Write as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use mlan_core::{PeerId, ReassemblyCounters};

/// How long one scrape may take to send its request before the server
/// drops it: a scraper speaks at once, and a silent one holds a
/// connection for nothing.
const SCRAPE_LIMIT: Duration = Duration::from_secs(5);

/// The most request bytes one scrape may send. A request head is a few
/// hundred bytes; anything longer is not a scraper.
const REQUEST_CAP: usize = 8 * 1024;

/// The metrics of one network: the interface that names it and the
/// counters of every configured peer. The daemon's engine loop
/// publishes one on every tick that moved it, and the endpoint serves
/// the latest to every scraper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkMetrics {
    /// The interface name of the network, as the configuration spells
    /// it.
    pub interface: Arc<str>,
    /// The counters of every configured peer, in configuration order.
    pub peers: Vec<(PeerId, ReassemblyCounters)>,
}

impl NetworkMetrics {
    /// The empty snapshot a network starts under, before its first
    /// tick.
    pub fn empty(interface: &str) -> NetworkMetrics {
        NetworkMetrics {
            interface: Arc::from(interface),
            peers: Vec::new(),
        }
    }
}

/// Serve scrapes on `listener` until the daemon stops: every
/// connection answers with the latest snapshot of every network. The
/// receivers each follow one network's engine loop.
pub async fn serve(
    listener: TcpListener,
    mut networks: Vec<watch::Receiver<NetworkMetrics>>,
) -> anyhow::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let snapshots = networks
            .iter_mut()
            .map(|receiver| receiver.borrow_and_update().clone())
            .collect::<Vec<_>>();
        tokio::spawn(handle(stream, snapshots));
    }
}

/// Answer one scrape: read the request head, and answer `GET
/// /metrics` with the rendered counters. Anything else answers its
/// error and closes.
async fn handle(mut stream: TcpStream, snapshots: Vec<NetworkMetrics>) {
    let Ok(request) = read_request(&mut stream).await else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return;
    };
    let response = match request_head_path(&request) {
        Some("/metrics" | "/") => {
            let body = render(&snapshots);
            answer(
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                body.as_bytes(),
            )
        }
        _ => answer("404 Not Found", "text/plain; charset=utf-8", b"not found\n"),
    };
    let _ = stream.write_all(&response).await;
}

/// Read the request head — the bytes through the blank line — within
/// the scrape limits. Returns `Err` on a silent, oversized, or
/// truncated request.
async fn read_request(stream: &mut TcpStream) -> anyhow::Result<Vec<u8>> {
    let mut request = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    tokio::time::timeout(SCRAPE_LIMIT, async {
        loop {
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                return Ok(());
            }
            anyhow::ensure!(
                request.len() <= REQUEST_CAP,
                "the request head exceeds its cap"
            );
            let read = stream.read(&mut chunk).await?;
            anyhow::ensure!(read != 0, "the request ended before its head did");
            request.extend_from_slice(&chunk[..read]);
        }
    })
    .await??;
    Ok(request)
}

/// The request path of a request head, when the head holds a
/// well-formed request line.
fn request_head_path(request: &[u8]) -> Option<&str> {
    let head = std::str::from_utf8(request).ok()?;
    let line = head.lines().next()?;
    let mut parts = line.split(' ');
    if parts.next()? != "GET" {
        return None;
    }
    let path = parts.next()?;
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    Some(path)
}

/// One HTTP response head with its body.
fn answer(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

/// One metric the render states: its name, its help line, its type,
/// and the counter of a peer snapshot it carries.
struct Metric {
    name: &'static str,
    help: &'static str,
    kind: &'static str,
    value: fn(&(PeerId, ReassemblyCounters)) -> u64,
}

/// The metrics the render states, in order.
const METRICS: &[Metric] = &[
    Metric {
        name: "mlan_burst_reassembled_total",
        help: "Bursts a decode window completed and the sealed packet opened.",
        kind: "counter",
        value: |(_, counters)| counters.reassembled,
    },
    Metric {
        name: "mlan_burst_recovered_total",
        help: "Completed bursts that needed parity to rebuild a chunk.",
        kind: "counter",
        value: |(_, counters)| counters.recovered,
    },
    Metric {
        name: "mlan_burst_reopened_total",
        help: "Windows an id within the stale reopen distance opened behind the newest.",
        kind: "counter",
        value: |(_, counters)| counters.reopened,
    },
    Metric {
        name: "mlan_burst_grace_expired_total",
        help: "Windows the reassembly grace released.",
        kind: "counter",
        value: |(_, counters)| counters.grace_expired,
    },
    Metric {
        name: "mlan_burst_span_expired_total",
        help: "Windows the reassembly span released.",
        kind: "counter",
        value: |(_, counters)| counters.span_expired,
    },
    Metric {
        name: "mlan_burst_evicted_total",
        help: "Windows the count or byte bound evicted.",
        kind: "counter",
        value: |(_, counters)| counters.evicted,
    },
    Metric {
        name: "mlan_burst_stale_segments_total",
        help: "Segments of a burst too far behind the newest to open.",
        kind: "counter",
        value: |(_, counters)| counters.stale,
    },
    Metric {
        name: "mlan_burst_duplicate_segments_total",
        help: "Segments of a reassembled burst that arrived again.",
        kind: "counter",
        value: |(_, counters)| counters.duplicates,
    },
    Metric {
        name: "mlan_burst_open_windows",
        help: "Windows the peer's lanes hold open.",
        kind: "gauge",
        value: |(_, counters)| u64::try_from(counters.open).unwrap_or(u64::MAX),
    },
];

/// Render the counters of every network in the Prometheus text
/// format. The counters are monotonic and render as `counter` types;
/// the open windows render as a gauge. Every peer of the
/// configuration renders, the quiet ones at zero.
pub fn render(networks: &[NetworkMetrics]) -> String {
    let mut out = String::new();
    for metric in METRICS {
        let _ = writeln!(
            out,
            "# HELP {} {}\n# TYPE {} {}",
            metric.name, metric.help, metric.name, metric.kind
        );
        for network in networks {
            for peer in &network.peers {
                let _ = writeln!(
                    out,
                    "{}{{network=\"{}\",peer=\"{}\"}} {}",
                    metric.name,
                    escape_label(&network.interface),
                    hex::encode(peer.0),
                    (metric.value)(peer)
                );
            }
        }
    }
    out
}

/// Escape a label value the format quotes: the backslash, the quote,
/// and the line break.
fn escape_label(label: &str) -> String {
    label
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::{escape_label, render, request_head_path, NetworkMetrics};
    use mlan_core::ReassemblyCounters;

    /// One peer's snapshot with every counter set apart.
    fn snapshot() -> NetworkMetrics {
        NetworkMetrics {
            interface: "mlan0".into(),
            peers: vec![(
                [0xabu8; 32],
                ReassemblyCounters {
                    reassembled: 7,
                    recovered: 2,
                    reopened: 1,
                    grace_expired: 3,
                    span_expired: 4,
                    evicted: 5,
                    stale: 6,
                    duplicates: 8,
                    open: 2,
                },
            )],
        }
    }

    #[test]
    fn the_render_names_every_counter_and_its_labels() {
        let text = render(&[snapshot()]);
        for metric in super::METRICS {
            assert!(
                text.contains(&format!("# TYPE {} ", metric.name)),
                "the render states the type of {}",
                metric.name
            );
        }
        let peer = hex::encode([0xabu8; 32]);
        assert!(text.contains(&format!(
            "mlan_burst_reassembled_total{{network=\"mlan0\",peer=\"{peer}\"}} 7"
        )));
        assert!(text.contains(&format!(
            "mlan_burst_open_windows{{network=\"mlan0\",peer=\"{peer}\"}} 2"
        )));
    }

    #[test]
    fn the_render_serves_the_quiet_peers_at_zero() {
        let text = render(&[NetworkMetrics::empty("mlan0")]);
        assert!(text.contains("# TYPE mlan_burst_reassembled_total counter"));
        assert!(
            !text.contains("mlan_burst_reassembled_total{"),
            "a network with no peers carries no samples"
        );
    }

    #[test]
    fn the_request_head_path_parses_the_request_line() {
        let request = b"GET /metrics HTTP/1.1\r\nHost: scraper\r\n\r\n";
        assert_eq!(request_head_path(request), Some("/metrics"));
        assert_eq!(
            request_head_path(b"POST /metrics HTTP/1.1\r\n\r\n"),
            None,
            "only GET answers"
        );
        assert_eq!(
            request_head_path(b"GET /metrics HTTP/2.0\r\n\r\n"),
            None,
            "the version names HTTP/1"
        );
        assert_eq!(request_head_path(b"not a request"), None);
    }

    #[test]
    fn the_label_escape_quotes_the_format_specials() {
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        assert_eq!(escape_label("mlan0"), "mlan0");
    }
}
