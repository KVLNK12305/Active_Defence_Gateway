use super::host_context::HostNetworkContext;
use crate::telemetry_extensions::{destination_diversity, port_scan_score, rst_ratio};

// Named weight constants for linear baseline & documentation
#[allow(dead_code)]
pub const W_DESTINATION_RISK: f64 = 0.25;
#[allow(dead_code)]
pub const W_PORT_SCAN_RISK: f64 = 0.35;
#[allow(dead_code)]
pub const W_CONNECTION_FAILURE_RISK: f64 = 0.25;
#[allow(dead_code)]
pub const W_GRAPH_CENTRALITY_RISK: f64 = 0.15;

// Asymmetric noisy-OR sensitivity parameters per anomaly vector (decoupled from the 0.80 action threshold)
pub(crate) const ALPHA_DEST: f64 = 0.85;
pub(crate) const ALPHA_PORT: f64 = 0.88;
pub(crate) const ALPHA_FAIL: f64 = 0.82;
pub(crate) const ALPHA_CENT: f64 = 0.40;
/// Outgoing weighted-degree normalization reference (bytes over FLOW_WINDOW_SECS).
pub(crate) const CENT_NORM_BYTES: f64 = 12_000.0;
pub(crate) const MIN_DEST_FANOUT: u32 = 2;
pub(crate) const MIN_PORT_SCAN_PORTS: u32 = 5;
pub(crate) const MIN_RST_SAMPLES: u64 = 5;

/// Length (seconds) of the FlowTable window over which `HostNetworkContext` rates are expressed.
/// Must equal the FlowTable timeout used by the daemon (30 s).
pub const FLOW_WINDOW_SECS: f64 = 30.0;

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkRiskScore {
    pub total: f64,
    pub destination_risk: f64,
    pub port_scan_risk: f64,
    pub connection_failure_risk: f64,
    pub graph_centrality_risk: f64,
}

pub struct NetworkRiskEngine;

impl NetworkRiskEngine {
    /// Computes the calibrated Network Risk Score (0.0 to 1.0) using sample-guarded
    /// anomaly vectors combined via probabilistic noisy-OR fusion:
    ///   R = 1 - prod_i (1 - alpha_i * r_i)
    pub fn compute(
        _host_trust_score: u8,
        context: &HostNetworkContext,
        weighted_out_degree: f64,
    ) -> NetworkRiskScore {
        let t = crate::tuning::tuning();
        let (min_dest_fanout, min_port_scan_ports, min_rst_samples) =
            (t.min_dest_fanout, t.min_port_scan_ports, t.min_rst_samples);
        // Guard destination diversity against normal 1-2 destination client traffic (Workload A/F).
        let dest_risk = if context.unique_dst_ips <= min_dest_fanout {
            0.0
        } else {
            let ratio = destination_diversity(context.unique_dst_ips, context.flow_count).clamp(0.0, 1.0);
            let fanout_scale = ((context.unique_dst_ips - min_dest_fanout) as f64 / 12.0).clamp(0.0, 1.0);
            (ratio * fanout_scale).clamp(0.0, 1.0)
        };

        // Guard port-scan detection against small legitimate port sets (e.g. HTTP 80 + 8080).
        let total_events = (context.packets_per_second * FLOW_WINDOW_SECS).round() as u64;
        let port_risk = if context.unique_dst_ports < min_port_scan_ports || total_events == 0 {
            0.0
        } else {
            let ratio = port_scan_score(context.unique_dst_ports, total_events).clamp(0.0, 1.0);
            let breadth = ((context.unique_dst_ports - (min_port_scan_ports - 1)) as f64 / 20.0).clamp(0.0, 1.0);
            (ratio * breadth).clamp(0.0, 1.0)
        };

        let conn_fail_risk = if context.rst_count < min_rst_samples {
            0.0
        } else {
            rst_ratio(context.rst_count, context.flow_count as u64).clamp(0.0, 1.0)
        };

        let centrality_risk = (weighted_out_degree / t.cent_norm_bytes).clamp(0.0, 1.0);

        let total = 1.0
            - (1.0 - t.omega_dest * dest_risk)
                * (1.0 - t.omega_port * port_risk)
                * (1.0 - t.omega_fail * conn_fail_risk)
                * (1.0 - t.omega_cent * centrality_risk);

        NetworkRiskScore {
            total: total.clamp(0.0, 1.0),
            destination_risk: dest_risk,
            port_scan_risk: port_risk,
            connection_failure_risk: conn_fail_risk,
            graph_centrality_risk: centrality_risk,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_risk_calculation_low_risk() {
        let ctx = HostNetworkContext {
            host_ip: 1,
            unique_dst_ips: 1,
            unique_dst_ports: 1,
            flow_count: 50,
            rst_count: 0,
            bytes_per_second: 1000.0,
            packets_per_second: 10.0,
            min_packet_size: 64,
            max_packet_size: 1500,
        };

        let score = NetworkRiskEngine::compute(100, &ctx, 2000.0);
        assert!(score.total < 0.2, "Normal traffic should produce low network risk");
    }

    #[test]
    fn test_network_risk_calculation_reconnaissance() {
        let ctx = HostNetworkContext {
            host_ip: 1,
            unique_dst_ips: 40,
            unique_dst_ports: 40,
            flow_count: 45,
            rst_count: 35,
            bytes_per_second: 50000.0,
            packets_per_second: 50.0,
            min_packet_size: 40,
            max_packet_size: 60,
        };

        let score = NetworkRiskEngine::compute(50, &ctx, 60000.0);
        assert!(score.destination_risk > 0.8);
        assert!(score.connection_failure_risk > 0.7);
        assert!(score.graph_centrality_risk == 1.0);
        assert!(score.total > 0.6, "Reconnaissance behavior should yield high network risk");
    }

    // ===== BRUTAL EDGE CASES =====

    #[test]
    fn test_zero_everything_produces_zero_risk() {
        let ctx = HostNetworkContext {
            host_ip: 0x0A000001,
            unique_dst_ips: 0,
            unique_dst_ports: 0,
            flow_count: 0,
            rst_count: 0,
            bytes_per_second: 0.0,
            packets_per_second: 0.0,
            min_packet_size: 0,
            max_packet_size: 0,
        };
        let score = NetworkRiskEngine::compute(100, &ctx, 0.0);
        assert_eq!(score.total, 0.0);
        assert_eq!(score.destination_risk, 0.0);
        assert_eq!(score.port_scan_risk, 0.0);
        assert_eq!(score.connection_failure_risk, 0.0);
        assert_eq!(score.graph_centrality_risk, 0.0);
    }

    #[test]
    fn test_maximum_all_signals() {
        let ctx = HostNetworkContext {
            host_ip: 0x0A000001,
            unique_dst_ips: 100,
            unique_dst_ports: 100,
            flow_count: 100,
            rst_count: 100,
            bytes_per_second: 100000.0,
            packets_per_second: 100.0,
            min_packet_size: 40,
            max_packet_size: 40,
        };
        let score = NetworkRiskEngine::compute(0, &ctx, 100_000.0);
        assert!(score.total <= 1.0, "Risk score must be clamped to 1.0");
        assert_eq!(score.graph_centrality_risk, 1.0);
        assert_eq!(score.destination_risk, 1.0);
        assert_eq!(score.connection_failure_risk, 1.0);
    }

    #[test]
    fn test_only_destination_diversity_signal() {
        let ctx = HostNetworkContext {
            host_ip: 0x0A000001,
            unique_dst_ips: 50,
            unique_dst_ports: 1,
            flow_count: 50,
            rst_count: 0,
            bytes_per_second: 100.0,
            packets_per_second: 1.0,
            min_packet_size: 64,
            max_packet_size: 1500,
        };
        let score = NetworkRiskEngine::compute(100, &ctx, 0.0);
        assert!(score.destination_risk > 0.9, "High destination diversity");
        assert_eq!(score.connection_failure_risk, 0.0, "No RST");
        assert_eq!(score.graph_centrality_risk, 0.0, "Zero out-degree");
    }

    #[test]
    fn test_only_rst_signal() {
        let ctx = HostNetworkContext {
            host_ip: 0x0A000001,
            unique_dst_ips: 1,
            unique_dst_ports: 1,
            flow_count: 10,
            rst_count: 10,
            bytes_per_second: 100.0,
            packets_per_second: 1.0,
            min_packet_size: 64,
            max_packet_size: 64,
        };
        let score = NetworkRiskEngine::compute(80, &ctx, 0.0);
        assert_eq!(score.connection_failure_risk, 1.0, "All flows RST");
        assert!(score.destination_risk < 0.15, "Low diversity");
    }

    #[test]
    fn test_weights_sum_to_one() {
        let sum = W_DESTINATION_RISK + W_PORT_SCAN_RISK + W_CONNECTION_FAILURE_RISK + W_GRAPH_CENTRALITY_RISK;
        assert!((sum - 1.0).abs() < 1e-9, "Risk weights must sum to 1.0");
    }

    #[test]
    fn test_trust_score_not_used_in_computation() {
        // NetworkRiskEngine takes trust_score but currently ignores it (_host_trust_score)
        // Verify same context with different trust produces same risk
        let ctx = HostNetworkContext {
            host_ip: 0x0A000001,
            unique_dst_ips: 10,
            unique_dst_ports: 5,
            flow_count: 20,
            rst_count: 3,
            bytes_per_second: 5000.0,
            packets_per_second: 50.0,
            min_packet_size: 64,
            max_packet_size: 1500,
        };
        let score_trusted = NetworkRiskEngine::compute(100, &ctx, 10000.0);
        let score_untrusted = NetworkRiskEngine::compute(0, &ctx, 10000.0);
        assert_eq!(score_trusted.total, score_untrusted.total);
    }

    #[test]
    fn test_idle_host_with_many_ports_has_bounded_port_risk() {
        // Regression: zero packet rate used to make port score = unique_ports / 1 (unbounded).
        let ctx = HostNetworkContext {
            host_ip: 1, unique_dst_ips: 1, unique_dst_ports: 100, flow_count: 100, rst_count: 0,
            bytes_per_second: 0.0, packets_per_second: 0.0, min_packet_size: 0, max_packet_size: 0,
        };
        let score = NetworkRiskEngine::compute(100, &ctx, 0.0);
        assert_eq!(score.port_scan_risk, 0.0, "no events in window => no port-scan evidence");
        assert!(score.total < 0.1);
    }

    #[test]
    fn test_all_components_individually_clamped() {
        let ctx = HostNetworkContext {
            host_ip: 1, unique_dst_ips: 100, unique_dst_ports: 500, flow_count: 10, rst_count: 50,
            bytes_per_second: 1.0, packets_per_second: 0.1, min_packet_size: 40, max_packet_size: 40,
        };
        let s = NetworkRiskEngine::compute(100, &ctx, 0.0);
        assert!(s.destination_risk <= 1.0 && s.port_scan_risk <= 1.0 && s.connection_failure_risk <= 1.0);
    }

    #[test]
    fn test_benign_bulk_transfer_does_not_overlap_port_scan() {
        // Simulates Workload A/F: 1-2 destination servers, 2 ports (80/8080), 2 flows.
        let benign = HostNetworkContext {
            host_ip: 0x0A000001,
            unique_dst_ips: 2,
            unique_dst_ports: 2,
            flow_count: 2,
            rst_count: 0,
            bytes_per_second: 50.0,
            packets_per_second: 0.15,
            min_packet_size: 54,
            max_packet_size: 74,
        };
        let benign_score = NetworkRiskEngine::compute(100, &benign, 200.0);

        // Simulates Workload B: 100-port single-target SYN scan (~100 flows, 6000 control bytes).
        let syn_scan = HostNetworkContext {
            host_ip: 0x0A000001,
            unique_dst_ips: 1,
            unique_dst_ports: 100,
            flow_count: 100,
            rst_count: 0,
            bytes_per_second: 200.0,
            packets_per_second: 100.0 / FLOW_WINDOW_SECS,
            min_packet_size: 54,
            max_packet_size: 60,
        };
        let scan_score = NetworkRiskEngine::compute(50, &syn_scan, 6000.0);

        assert!(benign_score.total < 0.05, "Benign bulk risk should be near 0 (got {})", benign_score.total);
        assert!(scan_score.total >= 0.80, "100-port SYN scan must cross MIRROR threshold 0.80 (got {})", scan_score.total);
    }
}
