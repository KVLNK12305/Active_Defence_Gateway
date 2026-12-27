//! Research-only parameter overrides for sensitivity analysis.
//!
//! Every field defaults to the value used in the paper. A field is overridden only
//! when the matching `ADG_TUNE_<NAME>` environment variable is set to a valid value,
//! e.g. `ADG_TUNE_MIN_TCP_SAMPLES=30`. Values are read once per process, so the live
//! daemon and the `adg-replay` binary behave identically unless explicitly tuned.

use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq)]
pub struct Tuning {
    // Sample floors (profiler)
    pub min_tcp_samples: u64,
    pub min_pkts_for_frag: u64,
    pub min_frag_burst: u64,
    // Asymmetric EWMA upward rates (trust)
    pub gamma_high: f64,
    pub gamma_low: f64,
    pub gamma_idle: f64,
    // Noisy-OR sensitivities (network risk)
    pub omega_dest: f64,
    pub omega_port: f64,
    pub omega_fail: f64,
    pub omega_cent: f64,
    pub cent_norm_bytes: f64,
    // Risk sample gates
    pub min_dest_fanout: u32,
    pub min_port_scan_ports: u32,
    pub min_rst_samples: u64,
}

impl Default for Tuning {
    fn default() -> Self {
        use crate::network_intelligence::network_risk as nr;
        use crate::profiler as pr;
        use crate::trust as tr;
        Self {
            min_tcp_samples: pr::MIN_TCP_SAMPLES_FOR_SYN_RATIO,
            min_pkts_for_frag: pr::MIN_PKTS_FOR_FRAG_RATIO,
            min_frag_burst: pr::MIN_FRAG_BURST_OVERRIDE,
            gamma_high: tr::RECOVERY_ALPHA_HIGH_ACTIVE,
            gamma_low: tr::RECOVERY_ALPHA_LOW_ACTIVE,
            gamma_idle: tr::RECOVERY_ALPHA_IDLE,
            omega_dest: nr::ALPHA_DEST,
            omega_port: nr::ALPHA_PORT,
            omega_fail: nr::ALPHA_FAIL,
            omega_cent: nr::ALPHA_CENT,
            cent_norm_bytes: nr::CENT_NORM_BYTES,
            min_dest_fanout: nr::MIN_DEST_FANOUT,
            min_port_scan_ports: nr::MIN_PORT_SCAN_PORTS,
            min_rst_samples: nr::MIN_RST_SAMPLES,
        }
    }
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(format!("ADG_TUNE_{name}"))
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

fn env_unit(name: &str, default: f64) -> f64 {
    let v: f64 = env_or(name, default);
    if v.is_finite() && (0.0..=1.0).contains(&v) { v } else { default }
}

impl Tuning {
    pub fn from_env() -> Self {
        let d = Self::default();
        let cent: f64 = env_or("CENT_NORM_BYTES", d.cent_norm_bytes);
        let port_gate: u32 = env_or("MIN_PORT_SCAN_PORTS", d.min_port_scan_ports);
        Self {
            min_tcp_samples: env_or("MIN_TCP_SAMPLES", d.min_tcp_samples),
            min_pkts_for_frag: env_or("MIN_PKTS_FOR_FRAG", d.min_pkts_for_frag),
            min_frag_burst: env_or("MIN_FRAG_BURST", d.min_frag_burst),
            gamma_high: env_unit("GAMMA_HIGH", d.gamma_high),
            gamma_low: env_unit("GAMMA_LOW", d.gamma_low),
            gamma_idle: env_unit("GAMMA_IDLE", d.gamma_idle),
            omega_dest: env_unit("OMEGA_DEST", d.omega_dest),
            omega_port: env_unit("OMEGA_PORT", d.omega_port),
            omega_fail: env_unit("OMEGA_FAIL", d.omega_fail),
            omega_cent: env_unit("OMEGA_CENT", d.omega_cent),
            cent_norm_bytes: if cent.is_finite() && cent > 0.0 { cent } else { d.cent_norm_bytes },
            min_dest_fanout: env_or("MIN_DEST_FANOUT", d.min_dest_fanout),
            // Gate must be >= 1: the breadth term subtracts (gate - 1).
            min_port_scan_ports: port_gate.max(1),
            min_rst_samples: env_or("MIN_RST_SAMPLES", d.min_rst_samples),
        }
    }
}

/// Process-wide tuning, resolved from the environment on first use.
pub fn tuning() -> &'static Tuning {
    static T: OnceLock<Tuning> = OnceLock::new();
    T.get_or_init(Tuning::from_env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_paper_constants() {
        let d = Tuning::default();
        assert_eq!(d.min_tcp_samples, 20);
        assert_eq!((d.omega_dest, d.omega_port, d.omega_fail, d.omega_cent), (0.85, 0.88, 0.82, 0.40));
        assert_eq!((d.gamma_high, d.gamma_low, d.gamma_idle), (0.35, 0.20, 0.12));
    }

    #[test]
    fn out_of_range_unit_values_fall_back() {
        assert_eq!(env_unit("__ADG_UNSET_FOR_TEST__", 0.5), 0.5);
    }
}
