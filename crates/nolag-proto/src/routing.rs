use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    Smart,
    SingleBest,
    AlwaysMultipath,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    Direct,
    Relay,
    DualConnection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteQuality {
    Excellent,
    Good,
    Fair,
    Poor,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RouteSample {
    pub rtt_ewma_ms: f64,
    pub jitter_p95_ms: f64,
    pub loss_percent: f64,
    pub stability_penalty: f64,
}

impl RouteSample {
    pub fn new(rtt_ewma_ms: f64, jitter_p95_ms: f64, loss_percent: f64, stability_penalty: f64) -> Self {
        Self { rtt_ewma_ms, jitter_p95_ms, loss_percent, stability_penalty }
    }

    pub fn score(&self) -> f64 {
        self.rtt_ewma_ms + 2.0 * self.jitter_p95_ms
            + 50.0 * self.loss_percent + self.stability_penalty
    }

    pub fn quality(&self) -> RouteQuality {
        let score = self.score();
        if score < 50.0 { RouteQuality::Excellent }
        else if score < 80.0 { RouteQuality::Good }
        else if score < 120.0 { RouteQuality::Fair }
        else { RouteQuality::Poor }
    }
}
