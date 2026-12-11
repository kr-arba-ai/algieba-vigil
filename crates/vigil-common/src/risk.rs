//! Rule-based risk score (0 to 100). No AI is involved: the score is a
//! weighted sum the analyst can read factor by factor on the event screen.
//! The severity label is derived from the score, so there is one scale only.

use serde::{Deserialize, Serialize};

/// Maximum points per factor. Weights are tunable in `vigil.toml`, but the
/// caps keep the total at 100.
pub mod caps {
    pub const RULE_SEVERITY: u8 = 40;
    pub const ATTACK_STAGE: u8 = 20;
    pub const THREAT_INTEL: u8 = 15;
    pub const ASSET_CRITICALITY: u8 = 15;
    pub const VULNERABILITY: u8 = 10;
}

/// Points per factor, each clamped to its cap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskBreakdown {
    /// Highest Sigma `level` among the grouped alerts.
    pub rule_severity: u8,
    /// How far the attack got: scan < attempt < success < persistence.
    pub attack_stage: u8,
    /// Known-bad IP, domain or hash from threat intel.
    pub threat_intel: u8,
    /// Asset tag: internet-facing, domain controller, finance, ...
    pub asset_criticality: u8,
    /// Host has a CVE listed in CISA KEV (from vigil-vuln).
    pub vulnerability: u8,
}

impl RiskBreakdown {
    pub fn score(&self) -> RiskScore {
        let total = self.rule_severity.min(caps::RULE_SEVERITY) as u16
            + self.attack_stage.min(caps::ATTACK_STAGE) as u16
            + self.threat_intel.min(caps::THREAT_INTEL) as u16
            + self.asset_criticality.min(caps::ASSET_CRITICALITY) as u16
            + self.vulnerability.min(caps::VULNERABILITY) as u16;
        RiskScore::new(total.min(100) as u8)
    }
}

/// 0 to 100. Construct with [`RiskScore::new`], which clamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RiskScore(u8);

impl RiskScore {
    pub fn new(value: u8) -> Self {
        Self(value.min(100))
    }

    pub fn value(self) -> u8 {
        self.0
    }

    pub fn severity(self) -> Severity {
        Severity::from_score(self)
    }
}

/// Label shown next to the score ("92 치명").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// 0-29 low, 30-59 medium, 60-79 high, 80-100 critical.
    pub fn from_score(score: RiskScore) -> Self {
        match score.value() {
            80.. => Self::Critical,
            60..=79 => Self::High,
            30..=59 => Self::Medium,
            _ => Self::Low,
        }
    }

    pub fn label_ko(self) -> &'static str {
        match self {
            Self::Low => "낮음",
            Self::Medium => "중간",
            Self::High => "높음",
            Self::Critical => "치명",
        }
    }
}
