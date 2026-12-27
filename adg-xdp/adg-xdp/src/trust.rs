use std::collections::HashMap;
use std::net::Ipv4Addr;
use crate::profiler::{ActivityLevel, FragBehavior, HostProfile, SynBehavior};

// ===== Penalty Constants (Legacy Discrete Reference) =====
#[cfg_attr(not(test), allow(dead_code))]
const MODERATE_SYN_PENALTY: i32 = 20;
#[cfg_attr(not(test), allow(dead_code))]
const AGGRESSIVE_SYN_PENALTY: i32 = 50;
#[cfg_attr(not(test), allow(dead_code))]
const MODERATE_FRAG_PENALTY: i32 = 45;
#[cfg_attr(not(test), allow(dead_code))]
const SEVERE_FRAG_PENALTY: i32 = 85;

// Asymmetric EWMA recovery rates per 2-second poll cycle.
pub(crate) const RECOVERY_ALPHA_HIGH_ACTIVE: f64 = 0.35;
pub(crate) const RECOVERY_ALPHA_LOW_ACTIVE: f64 = 0.20;
pub(crate) const RECOVERY_ALPHA_IDLE: f64 = 0.12;

// ===== TrustScore =====
pub struct TrustScore {
    pub score: u8,
    pub syn_contribution: i32,
    pub frag_contribution: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TrustLevel {
    Trusted,    // 90..=100 -> ALLOW (Priority 1)
    Normal,     // 70..=89  -> ALLOW (LOG) (Priority 1)
    Suspicious, // 40..=69  -> MIRROR (Priority 120)
    Untrusted,  // 0..=39   -> DROP (Priority 200)
}

impl std::fmt::Display for TrustLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrustLevel::Trusted => write!(f, "TRUSTED"),
            TrustLevel::Normal => write!(f, "NORMAL"),
            TrustLevel::Suspicious => write!(f, "SUSPICIOUS"),
            TrustLevel::Untrusted => write!(f, "UNTRUSTED"),
        }
    }
}

impl TrustScore {
    pub fn level(&self) -> TrustLevel {
        match self.score {
            90..=100 => TrustLevel::Trusted,
            70..=89 => TrustLevel::Normal,
            40..=69 => TrustLevel::Suspicious,
            _ => TrustLevel::Untrusted,
        }
    }
}

// ===== TrustEngine =====
pub struct TrustEngine;

impl TrustEngine {
    /// Computes trust score using SYN behavior and fragmentation analysis.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn compute(profile: &HostProfile) -> TrustScore {
        let mut trust: i32 = 100;
        let mut syn_contribution: i32 = 0;
        let mut frag_contribution: i32 = 0;

        // Security Signals - SYN Behavior
        match profile.syn_behavior {
            SynBehavior::Normal => {}
            SynBehavior::Moderate => {
                syn_contribution = -MODERATE_SYN_PENALTY;
                trust += syn_contribution;
            }
            SynBehavior::Aggressive => {
                syn_contribution = -AGGRESSIVE_SYN_PENALTY;
                trust += syn_contribution;
            }
            SynBehavior::Unknown => {}
        }

        // Security Signals - Fragmentation
        match profile.frag_behavior {
            FragBehavior::Normal => {}
            FragBehavior::Moderate => {
                frag_contribution = -MODERATE_FRAG_PENALTY;
                trust += frag_contribution;
            }
            FragBehavior::Severe => {
                frag_contribution = -SEVERE_FRAG_PENALTY;
                trust += frag_contribution;
            }
        }

        trust = trust.clamp(0, 100);

        TrustScore {
            score: trust as u8,
            syn_contribution,
            frag_contribution,
        }
    }

    /// Computes a continuous 0..=100 trust score directly from sample-guarded SYN and
    /// fragmentation ratios without a hard jump at the 0.05 threshold, and enforces a
    /// graduated response ladder for fragmentation (<=0.05 Normal, (0.05..0.20] Inspect,
    /// >0.20 Drop).
    pub fn compute_continuous(profile: &HostProfile) -> TrustScore {
        let mut trust: i32 = 100;
        let syn_contribution: i32 = match profile.syn_behavior {
            SynBehavior::Normal | SynBehavior::Unknown => 0,
            SynBehavior::Moderate => {
                let r = profile.syn_ratio().clamp(0.05, 0.20);
                let frac = (r - 0.05) / 0.15;
                -(30.0 * frac).round() as i32 // 0..-30 -> Trust 70..100 (smooth at 0.05)
            }
            SynBehavior::Aggressive => {
                let r = profile.syn_ratio().clamp(0.20, 0.80);
                let frac = (r - 0.20) / 0.60;
                -(31.0 + 29.0 * frac).round() as i32 // -31..-60 -> Trust 40..69 (Suspicious band)
            }
        };

        let frag_contribution: i32 = match profile.frag_behavior {
            FragBehavior::Normal => 0,
            FragBehavior::Moderate => {
                let r = profile.frag_ratio().clamp(0.05, 0.20);
                let frac = ((r - 0.05) / 0.15).clamp(0.0, 1.0);
                -(60.0 * frac).round() as i32 // 0..-60 -> Trust 40..100 (no DROP cliff at 0.051)
            }
            FragBehavior::Severe => {
                let r = profile.frag_ratio().clamp(0.20, 0.50);
                let frac = ((r - 0.20) / 0.30).clamp(0.0, 1.0);
                -(61.0 + 34.0 * frac).round() as i32 // -61..-95 -> Trust 5..39 (Untrusted DROP)
            }
        };

        trust = (trust + syn_contribution + frag_contribution).clamp(0, 100);
        TrustScore {
            score: trust as u8,
            syn_contribution,
            frag_contribution,
        }
    }
}

/// Stateful per-host trust tracker applying asymmetric EWMA smoothing:
/// fast drops during attack bursts (alpha_down = 1.0) and activity-modulated
/// gradual recovery across clean cycles to resist sub-window pulsing evasion.
#[derive(Debug, Default)]
pub struct TrustTracker {
    state: HashMap<Ipv4Addr, f64>,
}

impl TrustTracker {
    pub fn new() -> Self {
        Self { state: HashMap::new() }
    }

    pub fn update(&mut self, ip: Ipv4Addr, profile: &HostProfile) -> TrustScore {
        let inst = TrustEngine::compute_continuous(profile);
        let inst_score = inst.score as f64;
        let smoothed = match self.state.get(&ip).copied() {
            Some(prev) if inst_score > prev => {
                let alpha = match profile.activity {
                    ActivityLevel::High | ActivityLevel::Medium => crate::tuning::tuning().gamma_high,
                    ActivityLevel::Low => crate::tuning::tuning().gamma_low,
                    ActivityLevel::Idle => crate::tuning::tuning().gamma_idle,
                };
                ((1.0 - alpha) * prev + alpha * inst_score).clamp(0.0, 100.0)
            }
            _ => inst_score,
        };
        self.state.insert(ip, smoothed);
        TrustScore {
            score: smoothed.round().clamp(0.0, 100.0) as u8,
            syn_contribution: inst.syn_contribution,
            frag_contribution: inst.frag_contribution,
        }
    }

    pub fn remove(&mut self, ip: &Ipv4Addr) {
        self.state.remove(ip);
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.state.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiler::{ActivityLevel, HostProfile, ProtocolProfile, RecentActivity};

    fn create_profile(syn: SynBehavior) -> HostProfile {
        HostProfile {
            ip: 0x0A000001,
            packets: 1000,
            bytes: 100000,
            tcp: 100,
            frag: 0,
            udp: 0,
            icmp: 0,
            syn: 5,
            last_seen: 1,
            activity: ActivityLevel::High,
            protocol: ProtocolProfile::TcpDominant,
            syn_behavior: syn,
            frag_behavior: FragBehavior::Normal,
            recent_activity: RecentActivity::Active,
        }
    }

    #[test]
    fn test_normal_syn_full_trust() {
        let profile = create_profile(SynBehavior::Normal);
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 100);
        assert_eq!(score.syn_contribution, 0);
        assert_eq!(score.level(), TrustLevel::Trusted);
    }

    #[test]
    fn test_moderate_syn_deduction() {
        let profile = create_profile(SynBehavior::Moderate);
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 80);
        assert_eq!(score.syn_contribution, -20);
        assert_eq!(score.level(), TrustLevel::Normal);
    }

    #[test]
    fn test_aggressive_syn_deduction() {
        let profile = create_profile(SynBehavior::Aggressive);
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 50);
        assert_eq!(score.syn_contribution, -50);
        assert_eq!(score.level(), TrustLevel::Suspicious);
    }

    #[test]
    fn test_severe_fragmentation_deduction() {
        let mut profile = create_profile(SynBehavior::Normal);
        profile.frag_behavior = FragBehavior::Severe;
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 15);
        assert_eq!(score.frag_contribution, -85);
        assert_eq!(score.level(), TrustLevel::Untrusted);
    }

    #[test]
    fn test_combined_aggressive_syn_and_frag_clamped_to_zero() {
        let mut profile = create_profile(SynBehavior::Aggressive);
        profile.frag_behavior = FragBehavior::Severe;
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 0);
        assert_eq!(score.syn_contribution, -50);
        assert_eq!(score.frag_contribution, -85);
        assert_eq!(score.level(), TrustLevel::Untrusted);
    }

    #[test]
    fn test_graduated_fragmentation_has_no_cliff_at_005() {
        // 5.1% fragmentation -> smooth gentle drop (NOT an instant -65 DROP blackhole!)
        let mut mild = create_profile(SynBehavior::Normal);
        mild.packets = 1000;
        mild.frag = 51;
        mild.frag_behavior = FragBehavior::Moderate;
        let s_mild = TrustEngine::compute_continuous(&mild);
        assert!(s_mild.score >= 95, "5.1% frag must not blackhole host (got {})", s_mild.score);

        // 15% fragmentation -> Suspicious / inspect band (40..69) before DROP
        let mut mid = create_profile(SynBehavior::Normal);
        mid.packets = 100;
        mid.frag = 15;
        mid.frag_behavior = FragBehavior::Moderate;
        let s_mid = TrustEngine::compute_continuous(&mid);
        assert!(s_mid.score >= 40 && s_mid.score <= 69, "15% frag score={}", s_mid.score);

        // 45% fragmentation -> Severe DROP (<40)
        let mut heavy = create_profile(SynBehavior::Normal);
        heavy.packets = 100;
        heavy.frag = 45;
        heavy.frag_behavior = FragBehavior::Severe;
        let s_heavy = TrustEngine::compute_continuous(&heavy);
        assert!(s_heavy.score < 40, "45% frag score={}", s_heavy.score);
    }

    #[test]
    fn test_unknown_syn_no_penalty() {
        let profile = create_profile(SynBehavior::Unknown);
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 100);
        assert_eq!(score.syn_contribution, 0);
        assert_eq!(score.level(), TrustLevel::Trusted);
    }

    #[test]
    fn test_high_activity_no_penalty() {
        let mut profile = create_profile(SynBehavior::Normal);
        profile.activity = ActivityLevel::High;
        profile.packets = 1_000_000;
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 100, "High activity should not reduce trust");
    }

    #[test]
    fn test_idle_no_penalty() {
        let mut profile = create_profile(SynBehavior::Normal);
        profile.activity = ActivityLevel::Idle;
        profile.packets = 5;
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 100, "Idle hosts should not be penalized");
    }

    #[test]
    fn test_udp_dominant_no_penalty() {
        let mut profile = create_profile(SynBehavior::Normal);
        profile.protocol = ProtocolProfile::UdpDominant;
        profile.udp = 1000;
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 100, "UDP is legitimate (DNS, QUIC, VoIP)");
    }

    #[test]
    fn test_icmp_dominant_no_penalty() {
        let mut profile = create_profile(SynBehavior::Normal);
        profile.protocol = ProtocolProfile::IcmpDominant;
        profile.icmp = 500;
        let score = TrustEngine::compute(&profile);
        assert_eq!(score.score, 100, "ICMP is diagnostic, not malicious");
    }

    #[test]
    fn test_continuous_scoring_populates_suspicious_band() {
        let mut p_low = create_profile(SynBehavior::Aggressive);
        p_low.tcp = 100;
        p_low.syn = 25; // R_SYN = 0.25 -> ~67
        let s_low = TrustEngine::compute_continuous(&p_low);

        let mut p_high = create_profile(SynBehavior::Aggressive);
        p_high.tcp = 100;
        p_high.syn = 75; // R_SYN = 0.75 -> ~42
        let s_high = TrustEngine::compute_continuous(&p_high);

        assert!(s_low.score >= 60 && s_low.score <= 69, "score={}", s_low.score);
        assert!(s_high.score >= 40 && s_high.score <= 48, "score={}", s_high.score);
        assert!(s_low.score > s_high.score);
    }

    #[test]
    fn test_tracker_resists_pulsing_attack_with_gradual_recovery() {
        let mut tracker = TrustTracker::new();
        let ip = Ipv4Addr::new(10, 0, 0, 1);

        let mut attack = create_profile(SynBehavior::Aggressive);
        attack.tcp = 100;
        attack.syn = 50; // R_SYN = 0.50 -> ~55
        let t0 = tracker.update(ip, &attack);
        assert!(t0.score < 70, "Attack must immediately drop into REDIRECT/MIRROR range");

        // Next 2s cycle: attacker goes silent (Idle pulsing gap) -> must remain suspicious!
        let mut silent = create_profile(SynBehavior::Normal);
        silent.packets = 0;
        silent.tcp = 0;
        silent.syn = 0;
        silent.activity = ActivityLevel::Idle;
        let t1 = tracker.update(ip, &silent);
        assert!(t1.score < 70, "Idle pulsing window must stay below ALLOW (got {})", t1.score);
        assert!(t1.score > t0.score && t1.score < 100);
    }
}