use adg_xdp_common::HostStats;

/// Minimum TCP packets in a window before applying ratio-based SYN classification.
/// Prevents false positives from short-lived connections (e.g., 1 SYN + 2 ACKs -> R_SYN=0.33).
pub const MIN_TCP_SAMPLES_FOR_SYN_RATIO: u64 = 20;
/// Override sample floor when pure SYNs alone indicate a burst scan/flood.
pub const MIN_SYN_BURST_OVERRIDE: u64 = 12;
/// Minimum total packets in a window before applying ratio-based fragmentation penalties.
pub const MIN_PKTS_FOR_FRAG_RATIO: u64 = 10;
/// Override sample floor when raw fragmented packets meet/exceed this count.
pub const MIN_FRAG_BURST_OVERRIDE: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityLevel {
    Idle,
    Low,
    Medium,
    High,
}

impl std::fmt::Display for ActivityLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ActivityLevel::Idle => "IDLE",
            ActivityLevel::Low => "LOW",
            ActivityLevel::Medium => "MEDIUM",
            ActivityLevel::High => "HIGH",
        };
        write!(f, "{}", s)
    }
}

fn activity_level(stats: &HostStats) -> ActivityLevel {
    if stats.packets == 0 {
        ActivityLevel::Idle
    } else if stats.packets < 50 {
        ActivityLevel::Low
    } else if stats.packets < 500 {
        ActivityLevel::Medium
    } else {
        ActivityLevel::High
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolProfile {
    TcpDominant,
    UdpDominant,
    IcmpDominant,
    Mixed,
    Unknown,
}

impl std::fmt::Display for ProtocolProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ProtocolProfile::TcpDominant => "TCP",
            ProtocolProfile::UdpDominant => "UDP",
            ProtocolProfile::IcmpDominant => "ICMP",
            ProtocolProfile::Mixed => "MIXED",
            ProtocolProfile::Unknown => "UNKNOWN",
        };
        write!(f, "{}", s)
    }
}

fn protocol_profile(stats: &HostStats) -> ProtocolProfile {
    let tcp = stats.tcp_packets;
    let udp = stats.udp_packets;
    let icmp = stats.icmp_packets;

    if tcp == 0 && udp == 0 && icmp == 0 {
        return ProtocolProfile::Unknown;
    }

    if tcp > udp && tcp > icmp {
        ProtocolProfile::TcpDominant
    } else if udp > tcp && udp > icmp {
        ProtocolProfile::UdpDominant
    } else if icmp > tcp && icmp > udp {
        ProtocolProfile::IcmpDominant
    } else {
        ProtocolProfile::Mixed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynBehavior {
    Normal,
    Moderate,
    Aggressive,
    Unknown,
}

impl std::fmt::Display for SynBehavior {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            SynBehavior::Normal => "NORMAL",
            SynBehavior::Moderate => "MODERATE",
            SynBehavior::Aggressive => "AGGRESSIVE",
            SynBehavior::Unknown => "UNKNOWN",
        };
        write!(f, "{}", s)
    }
}

fn syn_rate(stats: &HostStats) -> f64 {
    if stats.tcp_packets == 0 {
        return 0.0;
    }
    stats.syn_packets as f64 / stats.tcp_packets as f64
}

fn syn_behavior(stats: &HostStats) -> SynBehavior {
    if stats.tcp_packets == 0 {
        return SynBehavior::Unknown;
    }
    if stats.tcp_packets < MIN_TCP_SAMPLES_FOR_SYN_RATIO && stats.syn_packets < MIN_SYN_BURST_OVERRIDE {
        return SynBehavior::Normal;
    }

    let rate = syn_rate(stats);

    if rate < 0.05 {
        SynBehavior::Normal
    } else if rate < 0.20 {
        SynBehavior::Moderate
    } else {
        SynBehavior::Aggressive
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragBehavior {
    Normal,
    Anomalous,
}

impl std::fmt::Display for FragBehavior {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            FragBehavior::Normal => "NORMAL",
            FragBehavior::Anomalous => "ANOMALOUS",
        };
        write!(f, "{}", s)
    }
}

fn frag_behavior(stats: &HostStats) -> FragBehavior {
    if stats.packets == 0 {
        return FragBehavior::Normal;
    }
    if stats.packets < MIN_PKTS_FOR_FRAG_RATIO && stats.frag_packets < MIN_FRAG_BURST_OVERRIDE {
        return FragBehavior::Normal;
    }
    let rate = stats.frag_packets as f64 / stats.packets as f64;
    // Over 5% fragmented packets is highly suspicious on modern networks
    if rate > 0.05 {
        FragBehavior::Anomalous
    } else {
        FragBehavior::Normal
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecentActivity {
    Active,
    Recent,
    Idle,
}

impl std::fmt::Display for RecentActivity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            RecentActivity::Active => "ACTIVE",
            RecentActivity::Recent => "RECENT",
            RecentActivity::Idle => "IDLE",
        };
        write!(f, "{}", s)
    }
}

fn activity_state(idle_ns: u64) -> RecentActivity {
    const SECOND: u64 = 1_000_000_000;

    if idle_ns < 5 * SECOND {
        RecentActivity::Active
    } else if idle_ns < 30 * SECOND {
        RecentActivity::Recent
    } else {
        RecentActivity::Idle
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct HostProfile {
    pub ip: u32,
    pub packets: u64,
    pub bytes: u64,
    pub tcp: u64,
    pub udp: u64,
    pub icmp: u64,
    pub syn: u64,
    pub frag: u64,
    pub last_seen: u64,
    pub activity: ActivityLevel,
    pub protocol: ProtocolProfile,
    pub syn_behavior: SynBehavior,
    pub frag_behavior: FragBehavior,
    pub recent_activity: RecentActivity,
}

impl HostProfile {
    pub fn syn_ratio(&self) -> f64 {
        if self.tcp == 0 {
            0.0
        } else {
            self.syn as f64 / self.tcp as f64
        }
    }

    pub fn frag_ratio(&self) -> f64 {
        if self.packets == 0 {
            0.0
        } else {
            self.frag as f64 / self.packets as f64
        }
    }
}

pub struct HostProfiler;

impl HostProfiler {
    pub fn build(ip: u32, stats: &HostStats, current_time: u64) -> HostProfile {
        let idle_ns = current_time.saturating_sub(stats.last_seen);
        HostProfile {
            ip,
            packets: stats.packets,
            bytes: stats.bytes,
            tcp: stats.tcp_packets,
            udp: stats.udp_packets,
            icmp: stats.icmp_packets,
            syn: stats.syn_packets,
            frag: stats.frag_packets,
            last_seen: stats.last_seen,
            activity: activity_level(stats),
            protocol: protocol_profile(stats),
            syn_behavior: syn_behavior(stats),
            frag_behavior: frag_behavior(stats),
            recent_activity: activity_state(idle_ns),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_stats(packets: u64, tcp: u64, syn: u64, frag: u64) -> HostStats {
        HostStats {
            packets,
            bytes: packets * 64,
            tcp_packets: tcp,
            udp_packets: 0,
            icmp_packets: packets.saturating_sub(tcp),
            syn_packets: syn,
            frag_packets: frag,
            last_seen: 1_000_000,
        }
    }

    #[test]
    fn test_min_sample_guard_prevents_small_tcp_false_positive() {
        // 3 TCP packets with 1 SYN (R_SYN = 0.33) would look Aggressive without a sample guard.
        let s = mk_stats(3, 3, 1, 0);
        let p = HostProfiler::build(0x0A000001, &s, 1_500_000);
        assert_eq!(p.syn_behavior, SynBehavior::Normal);

        // Bulk HTTP download startup (1 SYN + 9 ACKs) in first window stays Normal.
        let bulk_start = mk_stats(10, 10, 1, 0);
        let p_bulk = HostProfiler::build(0x0A000001, &bulk_start, 1_500_000);
        assert_eq!(p_bulk.syn_behavior, SynBehavior::Normal);
    }

    #[test]
    fn test_syn_burst_override_catches_pure_syn_flood() {
        let burst = mk_stats(12, 12, 12, 0);
        let p = HostProfiler::build(0x0A000001, &burst, 1_500_000);
        assert_eq!(p.syn_behavior, SynBehavior::Aggressive);
    }

    #[test]
    fn test_min_sample_guard_for_fragmentation() {
        // 1 fragment out of 5 packets is below burst/sample guard -> Normal
        let s_small = mk_stats(5, 0, 0, 1);
        assert_eq!(HostProfiler::build(1, &s_small, 1_500_000).frag_behavior, FragBehavior::Normal);
        // 5+ fragments -> Anomalous
        let s_flood = mk_stats(6, 0, 0, 5);
        assert_eq!(HostProfiler::build(1, &s_flood, 1_500_000).frag_behavior, FragBehavior::Anomalous);
    }
}
