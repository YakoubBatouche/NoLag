//! Rolling latency, jitter and packet-loss measurements for one path.
//!
//! The caller sends probes on its chosen socket/interface and reports each send and
//! authenticated reply here. This module itself performs no network I/O.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const DEFAULT_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_MAX_SAMPLES: usize = 4096;
const EWMA_ALPHA: f64 = 0.20;

#[derive(Debug, Clone)]
struct ProbeRecord {
    sequence: u32,
    sent_at: Instant,
    rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeStats {
    /// Number of probes whose reply arrived or whose timeout expired in this window.
    pub sent: u32,
    pub received: u32,
    pub lost: u32,
    pub loss_percent: f64,
    pub median_rtt_ms: f64,
    pub rtt_ewma_ms: f64,
    /// Standard deviation of absolute inter-reply RTT deltas.
    pub jitter_stddev_ms: f64,
    /// Nearest-rank p95 of absolute inter-reply RTT deltas.
    pub jitter_p95_ms: f64,
}

#[derive(Debug)]
pub struct ProbeWindow {
    window: Duration,
    max_samples: usize,
    records: VecDeque<ProbeRecord>,
    pending: HashMap<u32, Instant>,
}

impl Default for ProbeWindow {
    fn default() -> Self {
        Self::new(DEFAULT_WINDOW, DEFAULT_MAX_SAMPLES)
    }
}

impl ProbeWindow {
    pub fn new(window: Duration, max_samples: usize) -> Self {
        Self {
            window,
            max_samples: max_samples.max(1),
            records: VecDeque::new(),
            pending: HashMap::new(),
        }
    }

    /// Record a probe send. A duplicate sequence that is still pending is rejected.
    pub fn record_sent(&mut self, sequence: u32, now: Instant) -> bool {
        self.prune(now);
        if self.pending.contains_key(&sequence) {
            return false;
        }
        self.pending.insert(sequence, now);
        self.records.push_back(ProbeRecord {
            sequence,
            sent_at: now,
            rtt_ms: None,
        });
        self.enforce_capacity();
        true
    }

    /// Record a reply only for a probe still pending. Late, unknown and duplicate
    /// replies are rejected and cannot distort the path measurements.
    pub fn record_reply(&mut self, sequence: u32, now: Instant) -> bool {
        let Some(sent_at) = self.pending.remove(&sequence) else {
            return false;
        };
        let Some(elapsed) = now.checked_duration_since(sent_at) else {
            return false;
        };
        let rtt_ms = elapsed.as_secs_f64() * 1000.0;
        if let Some(record) = self.records.iter_mut().rev()
            .find(|record| record.sequence == sequence && record.sent_at == sent_at)
        {
            record.rtt_ms = Some(rtt_ms);
            true
        } else {
            false
        }
    }

    /// Mark probes older than timeout as lost. A timed-out sequence cannot be
    /// resurrected by a late reply.
    pub fn expire(&mut self, now: Instant, timeout: Duration) -> u32 {
        let expired: Vec<u32> = self.pending.iter()
            .filter_map(|(sequence, sent_at)| {
                (now.saturating_duration_since(*sent_at) >= timeout).then_some(*sequence)
            })
            .collect();
        for sequence in &expired {
            self.pending.remove(sequence);
        }
        expired.len() as u32
    }

    /// Calculate the current statistics after expiring old probes and pruning the
    /// time window. EWMA is recomputed over this bounded window, not carried forever.
    pub fn snapshot(&mut self, now: Instant, timeout: Duration) -> ProbeStats {
        self.expire(now, timeout);
        self.prune(now);

        let completed: Vec<&ProbeRecord> = self.records.iter()
            .filter(|record| !self.pending.contains_key(&record.sequence))
            .collect();
        let rtts: Vec<f64> = completed.iter()
            .filter_map(|record| record.rtt_ms)
            .collect();
        let sent = completed.len() as u32;
        let received = rtts.len() as u32;
        let lost = sent.saturating_sub(received);
        let loss_percent = if sent == 0 { 0.0 } else { lost as f64 * 100.0 / sent as f64 };

        let mut ewma = 0.0;
        for (index, value) in rtts.iter().enumerate() {
            ewma = if index == 0 { *value } else {
                EWMA_ALPHA * *value + (1.0 - EWMA_ALPHA) * ewma
            };
        }

        let mut deltas = Vec::with_capacity(rtts.len().saturating_sub(1));
        for pair in rtts.windows(2) {
            deltas.push((pair[1] - pair[0]).abs());
        }
        let jitter_mean = if deltas.is_empty() {
            0.0
        } else {
            deltas.iter().sum::<f64>() / deltas.len() as f64
        };
        let jitter_variance = if deltas.is_empty() {
            0.0
        } else {
            deltas.iter().map(|delta| (delta - jitter_mean).powi(2)).sum::<f64>()
                / deltas.len() as f64
        };

        ProbeStats {
            sent,
            received,
            lost,
            loss_percent,
            median_rtt_ms: median(&rtts),
            rtt_ewma_ms: ewma,
            jitter_stddev_ms: jitter_variance.sqrt(),
            jitter_p95_ms: percentile_nearest_rank(&deltas, 0.95),
        }
    }

    fn prune(&mut self, now: Instant) {
        while self.records.front().is_some_and(|record| {
            now.saturating_duration_since(record.sent_at) > self.window
        }) {
            self.records.pop_front();
        }
        let retained: HashMap<u32, Instant> = self.records.iter()
            .filter(|record| self.pending.contains_key(&record.sequence))
            .map(|record| (record.sequence, record.sent_at))
            .collect();
        self.pending.retain(|sequence, sent_at| retained.get(sequence) == Some(&*sent_at));
    }

    fn enforce_capacity(&mut self) {
        while self.records.len() > self.max_samples {
            self.records.pop_front();
        }
        let retained: HashMap<u32, Instant> = self.records.iter()
            .filter(|record| self.pending.contains_key(&record.sequence))
            .map(|record| (record.sequence, record.sent_at))
            .collect();
        self.pending.retain(|sequence, sent_at| retained.get(sequence) == Some(&*sent_at));
    }
}

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    } else {
        sorted[middle]
    }
}

fn percentile_nearest_rank(values: &[f64], percentile: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let index = ((percentile.clamp(0.0, 1.0) * sorted.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[index]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_rtt_ewma_median_jitter_and_loss() {
        let start = Instant::now();
        let mut window = ProbeWindow::default();

        for (sequence, sent_ms, rtt_ms) in [(1, 0, Some(20)), (2, 100, Some(30)), (3, 200, None), (4, 300, Some(25))] {
            let sent_at = start + Duration::from_millis(sent_ms);
            assert!(window.record_sent(sequence, sent_at));
            if let Some(rtt) = rtt_ms {
                assert!(window.record_reply(sequence, sent_at + Duration::from_millis(rtt)));
            }
        }

        let stats = window.snapshot(start + Duration::from_secs(2), Duration::from_millis(500));
        assert_eq!(stats.sent, 4);
        assert_eq!(stats.received, 3);
        assert_eq!(stats.lost, 1);
        assert_eq!(stats.loss_percent, 25.0);
        assert_eq!(stats.median_rtt_ms, 25.0);
        assert!((stats.rtt_ewma_ms - 22.6).abs() < 0.001);
        assert_eq!(stats.jitter_p95_ms, 10.0);
        assert!((stats.jitter_stddev_ms - 2.5).abs() < 0.001);
    }

    #[test]
    fn ignores_duplicate_sends_unknown_replies_and_duplicate_replies() {
        let start = Instant::now();
        let mut window = ProbeWindow::default();
        assert!(window.record_sent(7, start));
        assert!(!window.record_sent(7, start + Duration::from_millis(1)));
        assert!(!window.record_reply(8, start + Duration::from_millis(5)));
        assert!(window.record_reply(7, start + Duration::from_millis(10)));
        assert!(!window.record_reply(7, start + Duration::from_millis(12)));
        let stats = window.snapshot(start + Duration::from_secs(1), Duration::from_millis(500));
        assert_eq!(stats.sent, 1);
        assert_eq!(stats.received, 1);
        assert_eq!(stats.lost, 0);
    }

    #[test]
    fn timed_out_probe_is_loss_and_late_reply_is_rejected() {
        let start = Instant::now();
        let mut window = ProbeWindow::default();
        assert!(window.record_sent(9, start));
        assert_eq!(window.expire(start + Duration::from_millis(200), Duration::from_millis(100)), 1);
        assert!(!window.record_reply(9, start + Duration::from_millis(250)));
        let stats = window.snapshot(start + Duration::from_millis(300), Duration::from_millis(100));
        assert_eq!(stats.sent, 1);
        assert_eq!(stats.lost, 1);
        assert_eq!(stats.loss_percent, 100.0);
    }

    #[test]
    fn prunes_old_samples_and_bounds_memory() {
        let start = Instant::now();
        let mut window = ProbeWindow::new(Duration::from_secs(1), 2);
        for sequence in 0_u32..3 {
            let sent_at = start + Duration::from_millis(u64::from(sequence) * 100);
            assert!(window.record_sent(sequence, sent_at));
            assert!(window.record_reply(sequence, sent_at + Duration::from_millis(10)));
        }
        let stats = window.snapshot(start + Duration::from_secs(2), Duration::from_millis(50));
        assert_eq!(stats.sent, 0);
        assert_eq!(stats.received, 0);
    }
}
