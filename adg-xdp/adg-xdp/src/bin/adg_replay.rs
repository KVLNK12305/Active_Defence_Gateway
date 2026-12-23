use adg_xdp_common::HostStats;
use adg_xdp::network_intelligence::{
    flow_table::{FlowKey, FlowTable},
    graph_algorithms::weighted_degree,
    host_context::HostContextBuilder,
    network_risk::{NetworkRiskEngine, FLOW_WINDOW_SECS},
    security_graph::{GraphEdge, GraphNode, SecurityGraph},
};
use adg_xdp::profiler::{FragAllowlist, HostProfiler};
use adg_xdp::trust::{TrustEngine, TrustTracker};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, BufRead};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq)]
enum AblationMode {
    NoEwma,  // Sample guards + continuous TrustEngine::compute_continuous (memoryless)
    NoRisk,  // Asymmetric EWMA trust only (network risk suppressed to 0)
    Full,    // Full ADG: sample guards + asymmetric EWMA + noisy-OR risk
}

fn parse_ip(s: &str) -> u32 {
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        ip.into()
    } else {
        s.parse::<u32>().unwrap_or(0)
    }
}

fn classify_action(trust: u8, risk: u32) -> &'static str {
    if trust < 40 {
        "DROP"
    } else if trust <= 69 {
        "REDIRECT"
    } else if risk >= 80 {
        "MIRROR"
    } else {
        "ALLOW"
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut mode = AblationMode::Full;
    let mut idx = 1usize;
    while idx < args.len() {
        if args[idx] == "--ablation" && idx + 1 < args.len() {
            mode = match args[idx + 1].as_str() {
                "no_ewma" => AblationMode::NoEwma,
                "no_risk" => AblationMode::NoRisk,
                _ => AblationMode::Full,
            };
            idx += 2;
        } else {
            idx += 1;
        }
    }

    let stdin = io::stdin();
    let allowlist = FragAllowlist::from_env();
    let mut flow_table = FlowTable::new(10_000, 30_000_000_000);
    let mut sec_graph = SecurityGraph::new();
    let mut tracker = TrustTracker::new();
    let mut host_deltas: HashMap<Ipv4Addr, HostStats> = HashMap::new();
    // (src, dst) pairs touched since the last TICK -> timestamp of the last event seen for that pair.
    // Edges are rebuilt once per TICK in a single FlowTable pass instead of once per EVENT
    // (identical results unless the FlowTable capacity forces mid-window evictions).
    let mut dirty_pairs: BTreeMap<(u32, u32), u64> = BTreeMap::new();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "RESET" => {
                flow_table = FlowTable::new(10_000, 30_000_000_000);
                sec_graph = SecurityGraph::new();
                tracker = TrustTracker::new();
                host_deltas.clear();
                dirty_pairs.clear();
            }
            "STATS" if parts.len() >= 10 => {
                let ip = Ipv4Addr::from(parse_ip(parts[1]));
                let st = HostStats {
                    packets: parts[2].parse().unwrap_or(0),
                    bytes: parts[3].parse().unwrap_or(0),
                    tcp_packets: parts[4].parse().unwrap_or(0),
                    udp_packets: parts[5].parse().unwrap_or(0),
                    icmp_packets: parts[6].parse().unwrap_or(0),
                    syn_packets: parts[7].parse().unwrap_or(0),
                    frag_packets: parts[8].parse().unwrap_or(0),
                    last_seen: parts[9].parse().unwrap_or(0),
                };
                host_deltas.insert(ip, st);
            }
            "EVENT" if parts.len() >= 10 => {
                let src_ip = parse_ip(parts[1]);
                let dst_ip = parse_ip(parts[2]);
                let src_port: u16 = parts[3].parse().unwrap_or(0);
                let dst_port: u16 = parts[4].parse().unwrap_or(0);
                let is_syn = parts[5] == "1";
                let is_rst = parts[6] == "1";
                let is_fin = parts[7] == "1";
                let bytes: u64 = parts[8].parse().unwrap_or(60);
                let ts_ns: u64 = parts[9].parse().unwrap_or(0);

                let key = FlowKey { src_ip, dst_ip, src_port, dst_port, protocol: 6 };
                flow_table.insert_or_update(key, bytes, ts_ns, is_syn, is_rst, is_fin);
                sec_graph.add_node(GraphNode { host_ip: src_ip, trust_score: 100, risk_level: 0 });
                sec_graph.add_node(GraphNode { host_ip: dst_ip, trust_score: 100, risk_level: 0 });

                dirty_pairs.insert((src_ip, dst_ip), ts_ns);
            }
            "TICK" if parts.len() >= 2 => {
                let ts_ns: u64 = parts[1].parse().unwrap_or(0);
                if !dirty_pairs.is_empty() {
                    // (flow_count, unique dst ports, packets, bytes) per dirty (src, dst) pair.
                    let mut agg: HashMap<(u32, u32), (u32, BTreeSet<u16>, u64, u64)> = HashMap::new();
                    for (fk, fs) in flow_table.iter() {
                        let pair = (fk.src_ip, fk.dst_ip);
                        if dirty_pairs.contains_key(&pair) {
                            let e = agg.entry(pair).or_insert_with(|| (0, BTreeSet::new(), 0, 0));
                            e.0 += 1;
                            e.1.insert(fk.dst_port);
                            e.2 += fs.packets;
                            e.3 += fs.bytes;
                        }
                    }
                    for (&(src_ip, dst_ip), &last_ts) in &dirty_pairs {
                        let (flow_count, uports, pkts, tot_bytes) =
                            agg.remove(&(src_ip, dst_ip)).unwrap_or((0, BTreeSet::new(), 0, 0));
                        sec_graph.update_edge(GraphEdge {
                            src_ip,
                            dst_ip,
                            packet_count: pkts,
                            byte_count: tot_bytes,
                            flow_count,
                            unique_ports: uports.len() as u32,
                            edge_risk: 0.0,
                            last_seen: last_ts,
                        });
                    }
                    dirty_pairs.clear();
                }
                let _ = flow_table.expire(ts_ns);
                let _ = sec_graph.remove_expired_edges(ts_ns, 30_000_000_000);

                let mut ips: Vec<Ipv4Addr> = host_deltas.keys().copied().collect();
                ips.sort();
                for ip in ips {
                    let delta = host_deltas[&ip];
                    let ip_u32: u32 = ip.into();
                    let profile = HostProfiler::build_with_allowlist(ip_u32, &delta, ts_ns, Some(&allowlist));
                    let trust = match mode {
                        AblationMode::NoEwma => TrustEngine::compute_continuous(&profile),
                        _ => tracker.update(ip, &profile),
                    };

                    let risk_val = if mode == AblationMode::NoRisk {
                        0
                    } else {
                        let mut ctx = HostContextBuilder::build_for_host(ip_u32, &flow_table, FLOW_WINDOW_SECS);
                        let out_n = sec_graph.outgoing_edges(ip_u32).len() as u32;
                        ctx.unique_dst_ips = ctx.unique_dst_ips.max(out_n);
                        let (_in_d, out_d) = weighted_degree(&sec_graph, ip_u32);
                        let risk = NetworkRiskEngine::compute(trust.score, &ctx, out_d);
                        (risk.total * 100.0) as u32
                    };
                    let act = classify_action(trust.score, risk_val);
                    println!("RESULT {} {} {} {} {}", ts_ns, ip, trust.score, risk_val, act);
                }
            }
            _ => {}
        }
    }
}
