//! Deterministic route selection and multipath policy.
//!
//! This crate decides which already-measured path IDs should be active. It does not
//! open sockets, bind interfaces, capture packets, or redirect OS traffic.

use nolag_proto::{PathKind, RouteMode, RouteSample};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathSnapshot {
    pub id: String,
    pub kind: PathKind,
    pub metrics: RouteSample,
    pub available: bool,
}

impl PathSnapshot {
    pub fn score(&self) -> f64 {
        self.metrics.score()
    }

    fn valid_for_selection(&self) -> bool {
        !self.id.trim().is_empty()
            && self.available
            && self.score().is_finite()
            && self.score() >= 0.0
            && self.metrics.rtt_ewma_ms.is_finite()
            && self.metrics.rtt_ewma_ms >= 0.0
            && self.metrics.jitter_p95_ms.is_finite()
            && self.metrics.jitter_p95_ms >= 0.0
            && self.metrics.loss_percent.is_finite()
            && (0.0..=100.0).contains(&self.metrics.loss_percent)
            && self.metrics.stability_penalty.is_finite()
            && self.metrics.stability_penalty >= 0.0
    }
}

#[derive(Debug, Clone)]
pub struct SelectorConfig {
    /// A new path must score at least this fraction better to become a candidate.
    /// For example 0.10 means 10 percent lower score.
    pub better_margin_ratio: f64,
    /// Candidate route must remain better for this long to prevent route flapping.
    pub hysteresis_duration: Duration,
    /// Loss on the active path above this limit triggers immediate failover.
    /// The caller must calculate this measurement over the required rolling window.
    pub degraded_loss_percent: f64,
    /// Smart mode adds a second path when active-path loss reaches this threshold.
    pub multipath_loss_threshold_percent: f64,
    /// Smart mode adds a second path when active-path p95 jitter reaches this threshold.
    pub multipath_jitter_threshold_ms: f64,
    /// Once a Smart-mode trigger clears, keep duplication enabled for this quiet period.
    pub multipath_quiet_period: Duration,
    /// Max paths used by AlwaysMultipath mode.
    pub always_multipath_count: usize,
}

impl Default for SelectorConfig {
    fn default() -> Self {
        Self {
            better_margin_ratio: 0.10,
            hysteresis_duration: Duration::from_secs(10),
            degraded_loss_percent: 10.0,
            multipath_loss_threshold_percent: 2.0,
            multipath_jitter_threshold_ms: 20.0,
            multipath_quiet_period: Duration::from_secs(20),
            always_multipath_count: 2,
        }
    }
}

impl SelectorConfig {
    fn validate(&self) -> Result<(), SelectorError> {
        if !(0.0..1.0).contains(&self.better_margin_ratio)
            || !self.degraded_loss_percent.is_finite()
            || !(0.0..=100.0).contains(&self.degraded_loss_percent)
            || !self.multipath_loss_threshold_percent.is_finite()
            || !(0.0..=100.0).contains(&self.multipath_loss_threshold_percent)
            || !self.multipath_jitter_threshold_ms.is_finite()
            || self.multipath_jitter_threshold_ms < 0.0
            || !(1..=3).contains(&self.always_multipath_count)
        {
            return Err(SelectorError::InvalidConfig);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionReason {
    InitialSelection,
    BetterRouteStable,
    ActiveRouteDegraded,
    ActiveRouteUnavailable,
    ManualSelection,
    ManualRouteUnavailableDirectFallback,
    KeepingCurrentRoute,
    SmartMultipathTriggered,
    SmartMultipathCoolingDown,
    SmartMultipathStopped,
    AlwaysMultipath,
    DirectFallback,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteSelection {
    pub primary: String,
    pub active_paths: Vec<String>,
    pub score: f64,
    pub duplicated: bool,
    pub switched: bool,
    pub reason: SelectionReason,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SelectorError {
    #[error("no available route was supplied; include the direct path when it is usable")]
    NoAvailablePath,
    #[error("selector configuration is invalid")]
    InvalidConfig,
    #[error("manual mode requires a selected route ID")]
    ManualRouteRequired,
}

#[derive(Debug, Default)]
pub struct RouteSelector {
    current_primary: Option<String>,
    pending_candidate: Option<String>,
    pending_since: Option<Instant>,
    multipath_active: bool,
    multipath_quiet_since: Option<Instant>,
}

impl RouteSelector {
    pub fn current_primary(&self) -> Option<&str> {
        self.current_primary.as_deref()
    }

    pub fn reset(&mut self) {
        self.current_primary = None;
        self.pending_candidate = None;
        self.pending_since = None;
        self.multipath_active = false;
        self.multipath_quiet_since = None;
    }

    pub fn evaluate(
        &mut self,
        now: Instant,
        mode: RouteMode,
        manual_path_id: Option<&str>,
        paths: &[PathSnapshot],
        config: &SelectorConfig,
    ) -> Result<RouteSelection, SelectorError> {
        config.validate()?;
        let mut available: Vec<&PathSnapshot> =
            paths.iter().filter(|path| path.valid_for_selection()).collect();
        available.sort_by(|a, b| a.score().total_cmp(&b.score()));

        if available.is_empty() {
            self.reset();
            return Err(SelectorError::NoAvailablePath);
        }

        let mut reason;
        let mut switched = false;
        let selected = match mode {
            RouteMode::Manual => {
                let manual_id = manual_path_id.ok_or(SelectorError::ManualRouteRequired)?;
                if let Some(path) = available.iter().find(|path| path.id == manual_id) {
                    reason = SelectionReason::ManualSelection;
                    *path
                } else if let Some(direct) = available.iter().find(|path| path.kind == PathKind::Direct) {
                    reason = SelectionReason::ManualRouteUnavailableDirectFallback;
                    *direct
                } else {
                    return Err(SelectorError::NoAvailablePath);
                }
            }
            _ => {
                let current = self.current_primary.as_deref()
                    .and_then(|id| available.iter().find(|path| path.id == id).copied());

                if self.current_primary.is_none() {
                    reason = SelectionReason::InitialSelection;
                    available[0]
                } else if current.is_none() {
                    reason = SelectionReason::ActiveRouteUnavailable;
                    switched = true;
                    available[0]
                } else {
                    let current = current.expect("checked above");
                    if current.metrics.loss_percent > config.degraded_loss_percent {
                        reason = SelectionReason::ActiveRouteDegraded;
                        if available[0].id != current.id {
                            switched = true;
                            available[0]
                        } else {
                            current
                        }
                    } else {
                        let best = available[0];
                        let is_better = best.id != current.id
                            && best.score() < current.score() * (1.0 - config.better_margin_ratio);
                        if !is_better {
                            self.pending_candidate = None;
                            self.pending_since = None;
                            reason = SelectionReason::KeepingCurrentRoute;
                            current
                        } else {
                            if self.pending_candidate.as_deref() != Some(best.id.as_str()) {
                                self.pending_candidate = Some(best.id.clone());
                                self.pending_since = Some(now);
                            }
                            let pending_since = self.pending_since.unwrap_or(now);
                            if now.saturating_duration_since(pending_since) >= config.hysteresis_duration {
                                self.pending_candidate = None;
                                self.pending_since = None;
                                switched = true;
                                reason = SelectionReason::BetterRouteStable;
                                best
                            } else {
                                reason = SelectionReason::KeepingCurrentRoute;
                                current
                            }
                        }
                    }
                }
            }
        };

        if self.current_primary.as_deref() != Some(selected.id.as_str()) {
            switched = self.current_primary.is_some();
            self.current_primary = Some(selected.id.clone());
        }

        let mut active_paths = vec![selected.id.clone()];
        let mut duplicated = false;

        match mode {
            RouteMode::SingleBest | RouteMode::Manual => {
                self.multipath_active = false;
                self.multipath_quiet_since = None;
            }
            RouteMode::AlwaysMultipath => {
                for path in available.iter().copied() {
                    if path.id != selected.id && active_paths.len() < config.always_multipath_count {
                        active_paths.push(path.id.clone());
                    }
                }
                duplicated = active_paths.len() > 1;
                self.multipath_active = duplicated;
                self.multipath_quiet_since = None;
                reason = SelectionReason::AlwaysMultipath;
            }
            RouteMode::Smart => {
                let trigger = selected.metrics.loss_percent >= config.multipath_loss_threshold_percent
                    || selected.metrics.jitter_p95_ms >= config.multipath_jitter_threshold_ms;
                if trigger {
                    self.multipath_active = true;
                    self.multipath_quiet_since = None;
                    if let Some(backup) = available.iter().copied().find(|path| path.id != selected.id) {
                        active_paths.push(backup.id.clone());
                    }
                    duplicated = active_paths.len() > 1;
                    reason = SelectionReason::SmartMultipathTriggered;
                } else if self.multipath_active {
                    let quiet_since = *self.multipath_quiet_since.get_or_insert(now);
                    if now.saturating_duration_since(quiet_since) >= config.multipath_quiet_period {
                        self.multipath_active = false;
                        self.multipath_quiet_since = None;
                        reason = SelectionReason::SmartMultipathStopped;
                    } else {
                        if let Some(backup) = available.iter().copied().find(|path| path.id != selected.id) {
                            active_paths.push(backup.id.clone());
                        }
                        duplicated = active_paths.len() > 1;
                        reason = SelectionReason::SmartMultipathCoolingDown;
                    }
                } else {
                    self.multipath_quiet_since = None;
                }
            }
        }

        // A direct path remains the explicit safety route. If a selected relay cannot be
        // retained by the caller, it can always use this ID as a normal-network fallback.
        if active_paths.is_empty() {
            if let Some(direct) = available.iter().find(|path| path.kind == PathKind::Direct) {
                active_paths.push(direct.id.clone());
                self.current_primary = Some(direct.id.clone());
                reason = SelectionReason::DirectFallback;
            }
        }

        Ok(RouteSelection {
            primary: selected.id.clone(),
            active_paths,
            score: selected.score(),
            duplicated,
            switched,
            reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(id: &str, kind: PathKind, rtt: f64, jitter: f64, loss: f64) -> PathSnapshot {
        PathSnapshot {
            id: id.to_owned(),
            kind,
            metrics: RouteSample::new(rtt, jitter, loss, 0.0),
            available: true,
        }
    }

    fn paths() -> Vec<PathSnapshot> {
        vec![
            path("direct", PathKind::Direct, 80.0, 3.0, 0.1),
            path("frankfurt", PathKind::Relay, 55.0, 3.0, 0.1),
            path("marseille", PathKind::Relay, 60.0, 4.0, 0.2),
        ]
    }

    #[test]
    fn first_evaluation_selects_lowest_scored_available_path() {
        let now = Instant::now();
        let mut selector = RouteSelector::default();
        let result = selector.evaluate(now, RouteMode::SingleBest, None, &paths(), &SelectorConfig::default()).unwrap();
        assert_eq!(result.primary, "frankfurt");
        assert!(!result.switched);
        assert_eq!(result.active_paths, vec!["frankfurt"]);
    }

    #[test]
    fn better_route_must_remain_better_for_full_hysteresis_interval() {
        let now = Instant::now();
        let mut selector = RouteSelector::default();
        let baseline = vec![
            path("direct", PathKind::Direct, 80.0, 3.0, 0.0),
            path("route-a", PathKind::Relay, 60.0, 2.0, 0.0),
        ];
        assert_eq!(
            selector.evaluate(now, RouteMode::SingleBest, None, &baseline, &SelectorConfig::default()).unwrap().primary,
            "route-a"
        );

        let changed = vec![
            path("route-a", PathKind::Relay, 80.0, 3.0, 0.0),
            path("route-b", PathKind::Relay, 50.0, 2.0, 0.0),
            path("direct", PathKind::Direct, 90.0, 4.0, 0.0),
        ];
        let config = SelectorConfig::default();
        let early = selector.evaluate(now + Duration::from_secs(2), RouteMode::SingleBest, None, &changed, &config).unwrap();
        assert_eq!(early.primary, "route-a");
        let final_result = selector.evaluate(now + Duration::from_secs(12), RouteMode::SingleBest, None, &changed, &config).unwrap();
        assert_eq!(final_result.primary, "route-b");
        assert!(final_result.switched);
        assert_eq!(final_result.reason, SelectionReason::BetterRouteStable);
    }

    #[test]
    fn degraded_active_route_fails_over_immediately() {
        let now = Instant::now();
        let mut selector = RouteSelector::default();
        let initial = paths();
        assert_eq!(
            selector.evaluate(now, RouteMode::SingleBest, None, &initial, &SelectorConfig::default()).unwrap().primary,
            "frankfurt"
        );
        let degraded = vec![
            path("frankfurt", PathKind::Relay, 55.0, 10.0, 12.0),
            path("marseille", PathKind::Relay, 65.0, 4.0, 0.1),
            path("direct", PathKind::Direct, 90.0, 5.0, 0.2),
        ];
        let result = selector.evaluate(now + Duration::from_millis(50), RouteMode::SingleBest, None, &degraded, &SelectorConfig::default()).unwrap();
        assert_eq!(result.primary, "marseille");
        assert_eq!(result.reason, SelectionReason::ActiveRouteDegraded);
    }

    #[test]
    fn smart_mode_duplicates_when_loss_crosses_threshold_and_stops_after_quiet_period() {
        let now = Instant::now();
        let mut selector = RouteSelector::default();
        let degraded = vec![
            path("direct", PathKind::Direct, 250.0, 3.0, 0.1),
            path("relay-a", PathKind::Relay, 55.0, 3.0, 3.0),
            path("relay-b", PathKind::Relay, 240.0, 4.0, 0.1),
        ];
        let triggered = selector.evaluate(now, RouteMode::Smart, None, &degraded, &SelectorConfig::default()).unwrap();
        assert!(triggered.duplicated);
        assert!(triggered.active_paths.contains(&"relay-b".to_string()));

        let healthy = vec![
            path("direct", PathKind::Direct, 250.0, 3.0, 0.1),
            path("relay-a", PathKind::Relay, 55.0, 3.0, 0.1),
            path("relay-b", PathKind::Relay, 240.0, 4.0, 0.1),
        ];
        let cooling = selector.evaluate(now + Duration::from_secs(2), RouteMode::Smart, None, &healthy, &SelectorConfig::default()).unwrap();
        assert!(cooling.duplicated);
        assert_eq!(cooling.reason, SelectionReason::SmartMultipathCoolingDown);
        let stopped = selector.evaluate(now + Duration::from_secs(22), RouteMode::Smart, None, &healthy, &SelectorConfig::default()).unwrap();
        assert!(!stopped.duplicated);
        assert_eq!(stopped.reason, SelectionReason::SmartMultipathStopped);
    }

    #[test]
    fn always_multipath_activates_configured_number_of_paths() {
        let now = Instant::now();
        let mut selector = RouteSelector::default();
        let mut config = SelectorConfig::default();
        config.always_multipath_count = 3;
        let result = selector.evaluate(now, RouteMode::AlwaysMultipath, None, &paths(), &config).unwrap();
        assert_eq!(result.active_paths.len(), 3);
        assert!(result.duplicated);
        assert_eq!(result.reason, SelectionReason::AlwaysMultipath);
    }

    #[test]
    fn manual_missing_route_falls_back_to_direct() {
        let now = Instant::now();
        let mut selector = RouteSelector::default();
        let result = selector.evaluate(now, RouteMode::Manual, Some("offline"), &paths(), &SelectorConfig::default()).unwrap();
        assert_eq!(result.primary, "direct");
        assert_eq!(result.reason, SelectionReason::ManualRouteUnavailableDirectFallback);
    }

    #[test]
    fn unavailable_paths_are_never_selected() {
        let now = Instant::now();
        let mut selector = RouteSelector::default();
        let mut candidates = paths();
        for candidate in &mut candidates { candidate.available = false; }
        assert_eq!(
            selector.evaluate(now, RouteMode::Smart, None, &candidates, &SelectorConfig::default()).unwrap_err(),
            SelectorError::NoAvailablePath
        );
    }
}
