use adg_xdp_common::HostStats;

/// Minimum TCP packets in a window before applying ratio-based SYN classification.
/// Prevents false positives from short-lived connections (e.g., 1 SYN + 2 ACKs -> R_SYN=0.33).
/// Since XDP only counts SYNs that are TCP packets (`syn <= tcp`), `tcp < 20` implies `syn < 20`,
/// defining the exact single-window SYN evasion boundary at < 20 TCP/SYN packets per 2s cycle.
pub const MIN_TCP_SAMPLES_FOR_SYN_RATIO: u64 = 20;
/// Minimum total packets in a window before applying ratio-based fragmentation penalties.
pub const MIN_PKTS_FOR_FRAG_RATIO: u64 = 10;
/// Override sample floor when raw fragmented packets meet/exceed this count (5 < 10, so small bursts of >=5 frags still trigger).
pub const MIN_FRAG_BURST_OVERRIDE: u64 = 5;

/// Optional IPv4 CIDR allow-list exempting configured tunnel/constrained-MTU gateways
/// from IPv4 fragmentation penalties (loaded from ADG_FRAG_ALLOWLIST).
#[derive(Debug, Clone, Default)]
pub struct FragAllowlist {
    prefixes: Vec<(u32, u32)>,
}

impl FragAllowlist {
    pub fn from_env() -> Self {
        match std::env::var("ADG_FRAG_ALLOWLIST") {
            Ok(v) => Self::parse(&v),
            Err(_) => Self::default(),
        }
    }

    pub fn parse(spec: &str) -> Self {
        let mut prefixes = Vec::new();
        for tok in spec.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let (ip_str, prefix_len) = match tok.split_once('/') {
                Some((a, b)) => (a.trim(), b.trim().parse::<u32>().unwrap_or(32).min(32)),
                None => (tok, 32),
            };
            if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                let mask = if prefix_len == 0 { 0u32 } else { !0u32 << (32 - prefix_len) };
                prefixes.push((u32::from(ip) & mask, mask));
            }
        }
        Self { prefixes }
    }

    pub fn contains(&self, ip_u32: u32) -> bool {
        self.prefixes.iter().any(|&(net, mask)| (ip_u32 & mask) == net)
    }
}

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
    if stats.tcp_packets < crate::tuning::tuning().min_tcp_samples {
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
    Moderate,
    Severe,
}

impl std::fmt::Display for FragBehavior {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            FragBehavior::Normal => "NORMAL",
            FragBehavior::Moderate => "MODERATE",
            FragBehavior::Severe => "SEVERE",
        };
        write!(f, "{}", s)
    }
}

fn frag_behavior(stats: &HostStats, allowlisted: bool) -> FragBehavior {
    if allowlisted || stats.packets == 0 {
        return FragBehavior::Normal;
    }
    if stats.packets < crate::tuning::tuning().min_pkts_for_frag && stats.frag_packets < crate::tuning::tuning().min_frag_burst {
        return FragBehavior::Normal;
    }
    let rate = stats.frag_packets as f64 / stats.packets as f64;
    if rate <= 0.05 {
        FragBehavior::Normal
    } else if rate <= 0.20 {
        FragBehavior::Moderate
    } else {
        FragBehavior::Severe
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
    #[allow(dead_code)]
    pub fn build(ip: u32, stats: &HostStats, current_time: u64) -> HostProfile {
        Self::build_with_allowlist(ip, stats, current_time, None)
    }

    pub fn build_with_allowlist(
        ip: u32,
        stats: &HostStats,
        current_time: u64,
        allowlist: Option<&FragAllowlist>,
    ) -> HostProfile {
        let idle_ns = current_time.saturating_sub(stats.last_seen);
        let frag_exempt = allowlist.map_or(false, |al| al.contains(ip));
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
            frag_behavior: frag_behavior(stats, frag_exempt),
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

        // Pure SYN burst below MIN_TCP_SAMPLES=20 (e.g., 15 or 19 SYNs) stays Normal.
        let pool_burst = mk_stats(19, 19, 19, 0);
        assert_eq!(HostProfiler::build(0x0A000001, &pool_burst, 1_500_000).syn_behavior, SynBehavior::Normal);
    }

    #[test]
    fn test_syn_threshold_catches_20_pure_syns() {
        let burst = mk_stats(20, 20, 20, 0);
        let p = HostProfiler::build(0x0A000001, &burst, 1_500_000);
        assert_eq!(p.syn_behavior, SynBehavior::Aggressive);
    }

    #[test]
    fn test_min_sample_guard_and_ladder_for_fragmentation() {
        // 1 fragment out of 5 packets is below burst/sample guard -> Normal
        let s_small = mk_stats(5, 0, 0, 1);
        assert_eq!(HostProfiler::build(1, &s_small, 1_500_000).frag_behavior, FragBehavior::Normal);
        // 12% fragmentation -> Moderate (inspect before drop)
        let s_mod = mk_stats(100, 0, 0, 12);
        assert_eq!(HostProfiler::build(1, &s_mod, 1_500_000).frag_behavior, FragBehavior::Moderate);
        // 83% fragmentation -> Severe
        let s_flood = mk_stats(6, 0, 0, 5);
        assert_eq!(HostProfiler::build(1, &s_flood, 1_500_000).frag_behavior, FragBehavior::Severe);
    }

    #[test]
    fn test_frag_allowlist_exempts_configured_cidr() {
        let al = FragAllowlist::parse("10.0.50.0/24, 192.168.10.5");
        let s_flood = mk_stats(100, 0, 0, 40);
        let p_exempt = HostProfiler::build_with_allowlist(0x0A00320A, &s_flood, 1_500_000, Some(&al));
        let p_other = HostProfiler::build_with_allowlist(0x0A000001, &s_flood, 1_500_000, Some(&al));
        assert_eq!(p_exempt.frag_behavior, FragBehavior::Normal);
        assert_eq!(p_other.frag_behavior, FragBehavior::Severe);
    }
}
