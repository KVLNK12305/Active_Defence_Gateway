use adg_xdp_common::{HostStats, ExtendedHostStats, TrustEntry};
use anyhow::Context as _;
use aya::{
    maps::HashMap,
    programs::{Xdp, XdpFlags},
};
use clap::Parser;
#[rustfmt::skip]
use log::{debug, warn};
use std::{collections, net::Ipv4Addr, sync::Arc, sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering}, time::Duration};
use tokio::{signal, sync::RwLock};


#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "enp1s0")]
    iface: String,
    /// Heartbeat file the SDN controller uses to validate HOST_TRUST / HOST_RISK freshness.
    #[clap(long, default_value = heartbeat::DEFAULT_HEARTBEAT_PATH)]
    heartbeat_path: std::path::PathBuf,
    /// XDP attach mode: auto (kernel default, native when the driver supports it),
    /// drv (require native/driver mode), or skb (generic mode). Used by the overhead benchmark.
    #[clap(long, default_value = "auto", value_parser = ["auto", "drv", "skb"])]
    xdp_mode: String,
}

mod heartbeat;
mod shutdown;
mod profiler;
mod tuning;
mod telemetry_extensions;
mod trust;
mod network_intelligence;
mod permissions;

use profiler::{FragAllowlist, HostProfiler};
use trust::TrustTracker;

fn get_ktime_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
}

/// Counts a FLOW_EVENTS consumer as alive until its thread exits, including by panic (unwinding).
struct ConsumerAlive(Arc<AtomicUsize>);

impl ConsumerAlive {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        ConsumerAlive(counter)
    }
}

impl Drop for ConsumerAlive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn wall_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn publish_heartbeat(path: &std::path::Path, hb: &heartbeat::Heartbeat, gid: u32) -> anyhow::Result<()> {
    heartbeat::write_atomic_secured(path, &hb.to_json(), Some(gid))
        .with_context(|| format!("Failed to write heartbeat to {}", path.display()))
}

/// Compute the delta between the current and previous HostStats snapshots.
/// This gives us a windowed view of activity over the last polling interval,
/// rather than cumulative all-time counters.
fn compute_delta(current: &HostStats, previous: &HostStats) -> HostStats {
    HostStats {
        packets: current.packets.saturating_sub(previous.packets),
        bytes: current.bytes.saturating_sub(previous.bytes),
        tcp_packets: current.tcp_packets.saturating_sub(previous.tcp_packets),
        udp_packets: current.udp_packets.saturating_sub(previous.udp_packets),
        icmp_packets: current.icmp_packets.saturating_sub(previous.icmp_packets),
        syn_packets: current.syn_packets.saturating_sub(previous.syn_packets),
        frag_packets: current.frag_packets.saturating_sub(previous.frag_packets),
        // Preserve last_seen from the current reading so idle detection works correctly
        last_seen: current.last_seen,
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/adg-xdp"
    )))?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    let Opt { iface, heartbeat_path, xdp_mode } = opt;
    let xdp_flags = match xdp_mode.as_str() {
        "drv" => XdpFlags::DRV_MODE,
        "skb" => XdpFlags::SKB_MODE,
        _ => XdpFlags::default(),
    };
    let program: &mut Xdp = ebpf.program_mut("adg_xdp").unwrap().try_into()?;
    program.load()?;
    program.attach(&iface, xdp_flags)
        .with_context(|| format!("failed to attach the XDP program in '{xdp_mode}' mode - try --xdp-mode skb"))?;

    let mut host_stats: HashMap<_, u32, HostStats> =
        HashMap::try_from(ebpf.take_map("HOST_STATS").ok_or_else(|| anyhow::anyhow!("HOST_STATS map not found"))?)?;

    // Look up dedicated ADG group for secure non-root controller read access.
    // Group lookup and permission application are strictly mandatory for telemetry readiness.
    let adg_group_name = std::env::var("ADG_GROUP").unwrap_or_else(|_| permissions::DEFAULT_ADG_GROUP.to_string());
    let adg_gid = permissions::lookup_group_gid(&adg_group_name)
        .context("Failed group lookup for ADG permissions. Ensure group exists (e.g. groupadd -r adg)")?;

    // Restrict bpffs directory traversal to root and the adg group (mode 0750)
    permissions::enforce_bpffs_permissions(std::path::Path::new("/sys/fs/bpf"), adg_gid)
        .context("Failed to enforce 0750 root:adg permissions on bpffs directory /sys/fs/bpf")?;

    let host_trust_map = ebpf.take_map("HOST_TRUST").ok_or_else(|| anyhow::anyhow!("HOST_TRUST map not found"))?;
    let pin_path = "/sys/fs/bpf/HOST_TRUST";
    if std::path::Path::new(pin_path).exists() {
        let _ = std::fs::remove_file(pin_path);
    }
    host_trust_map.pin(pin_path).context("Failed to pin HOST_TRUST map")?;
    permissions::set_group_and_mode(std::path::Path::new(pin_path), adg_gid, permissions::MAP_FILE_MODE)
        .context("Failed to set 0640 root:adg permissions on HOST_TRUST map")?;
    let mut host_trust: HashMap<_, u32, TrustEntry> = HashMap::try_from(host_trust_map)?;

    let ext_stats_map = ebpf.take_map("EXTENDED_HOST_STATS").ok_or_else(|| anyhow::anyhow!("EXTENDED_HOST_STATS map not found"))?;
    let ext_pin_path = "/sys/fs/bpf/EXTENDED_HOST_STATS";
    if std::path::Path::new(ext_pin_path).exists() {
        let _ = std::fs::remove_file(ext_pin_path);
    }
    ext_stats_map.pin(ext_pin_path).context("Failed to pin EXTENDED_HOST_STATS map")?;
    // Note: EXTENDED_HOST_STATS remains root-only (mode 0600) as no non-root component consumes it.
    let mut ext_stats_bpf: HashMap<_, u32, ExtendedHostStats> = HashMap::try_from(ext_stats_map)?;

    let host_risk_map = ebpf.take_map("HOST_RISK").ok_or_else(|| anyhow::anyhow!("HOST_RISK map not found"))?;
    let risk_pin_path = "/sys/fs/bpf/HOST_RISK";
    if std::path::Path::new(risk_pin_path).exists() {
        let _ = std::fs::remove_file(risk_pin_path);
    }
    host_risk_map.pin(risk_pin_path).context("Failed to pin HOST_RISK map")?;
    permissions::set_group_and_mode(std::path::Path::new(risk_pin_path), adg_gid, permissions::MAP_FILE_MODE)
        .context("Failed to set 0640 root:adg permissions on HOST_RISK map")?;
    let mut host_risk_bpf: HashMap<_, u32, u32> = HashMap::try_from(host_risk_map)?;

    // Kernel IDs of the maps actually pinned by this incarnation (what the controller will open).
    let trust_map_id = aya::maps::MapInfo::from_pin(pin_path).context("HOST_TRUST map info")?.id();
    let risk_map_id = aya::maps::MapInfo::from_pin(risk_pin_path).context("HOST_RISK map info")?.id();
    let mut hb = heartbeat::Heartbeat::new(std::process::id(), get_ktime_ns(), trust_map_id, risk_map_id);
    publish_heartbeat(&heartbeat_path, &hb, adg_gid)
        .context("Failed initial heartbeat publication with secured permissions")?;

    // Global Intelligence State
    let flow_table = Arc::new(RwLock::new(network_intelligence::flow_table::FlowTable::new(10_000, 30_000_000_000)));
    let security_graph = Arc::new(RwLock::new(network_intelligence::security_graph::SecurityGraph::new()));
    let event_counter = Arc::new(AtomicU64::new(0));
    // FLOW_EVENTS input health, reported in the heartbeat as part of risk_ok
    let consumers_alive = Arc::new(AtomicUsize::new(0));
    let events_lost = Arc::new(AtomicU64::new(0));
    // Set on SIGINT/SIGTERM; every FLOW_EVENTS consumer checks it so the runtime can shut down.
    let stop_consumers = Arc::new(AtomicBool::new(false));
    let mut consumer_handles = Vec::new();

    // Event-driven telemetry path for TCP control events (SYN/FIN/RST)
    let mut perf_array = aya::maps::perf::PerfEventArray::try_from(ebpf.take_map("FLOW_EVENTS").ok_or_else(|| anyhow::anyhow!("FLOW_EVENTS map not found"))?)?;
    let cpus = aya::util::online_cpus().map_err(|e| anyhow::anyhow!("Failed to get online CPUs: {:?}", e))?;
    let consumers_expected = cpus.len();
    for cpu_id in cpus {
        let mut buf = perf_array.open(cpu_id, None)?;
        let ft = flow_table.clone();
        let sg = security_graph.clone();
        let ec = event_counter.clone();
        let lost = events_lost.clone();
        let alive = ConsumerAlive::new(consumers_alive.clone());
        let stop = stop_consumers.clone();
        
        consumer_handles.push(tokio::task::spawn_blocking(move || {
            let _alive = alive;
            shutdown::consumer_loop(&stop, || {
                if buf.readable() {
                    buf.for_each(|event| match event {
                        aya::maps::perf::PerfEvent::Sample { head, tail: _ } => {
                            if head.len() < std::mem::size_of::<adg_xdp_common::FlowEvent>() {
                                return;
                            }
                            let event = unsafe { std::ptr::read_unaligned(head.as_ptr() as *const adg_xdp_common::FlowEvent) };
                            ec.fetch_add(1, Ordering::Relaxed);
                            
                            let mut ft_guard = ft.blocking_write();
                            let mut sg_guard = sg.blocking_write();
                            
                            let key = network_intelligence::flow_table::FlowKey {
                                src_ip: event.src_ip,
                                dst_ip: event.dst_ip,
                                src_port: event.src_port,
                                dst_port: event.dst_port,
                                protocol: event.protocol,
                            };
                            
                            let is_syn = (event.flags & 0x02) != 0;
                            let is_fin = (event.flags & 0x01) != 0;
                            let is_rst = (event.flags & 0x04) != 0;

                            ft_guard.insert_or_update(key, event.pkt_size as u64, event.timestamp_ns, is_syn, is_rst, is_fin);
                    
                            // Ensure nodes exist
                            sg_guard.add_node(network_intelligence::security_graph::GraphNode {
                                host_ip: event.src_ip, trust_score: 100, risk_level: 0
                            });
                            sg_guard.add_node(network_intelligence::security_graph::GraphNode {
                                host_ip: event.dst_ip, trust_score: 100, risk_level: 0
                            });
                            
                            // Build edge with live metadata from FlowTable
                            let mut flow_count = 0u32;
                            let mut unique_ports = std::collections::BTreeSet::new();
                            let mut total_pkts = 0u64;
                            let mut total_bytes = 0u64;
                            for (fk, fs) in ft_guard.pair_iter(event.src_ip, event.dst_ip) {
                                flow_count += 1;
                                unique_ports.insert(fk.dst_port);
                                total_pkts += fs.packets;
                                total_bytes += fs.bytes;
                            }
                            
                            let edge = network_intelligence::security_graph::GraphEdge {
                                src_ip: event.src_ip,
                                dst_ip: event.dst_ip,
                                packet_count: total_pkts,
                                byte_count: total_bytes,
                                flow_count,
                                unique_ports: unique_ports.len() as u32,
                                edge_risk: 0.0,
                                last_seen: event.timestamp_ns,
                            };
                            sg_guard.update_edge(edge);
                        }
                        aya::maps::perf::PerfEvent::Lost { count } => {
                            lost.fetch_add(count, Ordering::Relaxed);
                        }
                    });
                }
            }, Duration::from_millis(10));
        }));
    }

    // Track previous snapshots, fragment allow-list CIDRs, and asymmetric EWMA trust memory per host
    let mut prev_snapshots: collections::HashMap<Ipv4Addr, HostStats> = collections::HashMap::new();
    let mut trust_tracker = TrustTracker::new();
    let frag_allowlist = FragAllowlist::from_env();
    let map_high_watermark: usize = ((adg_xdp_common::MAX_ENTRIES as usize) * 8) / 10;
    const IDLE_EVICT_NS: u64 = 60_000_000_000; // 60 s idle before pruning under map pressure

    println!("Attached XDP program to {iface}. Monitoring HOST_STATS and populating HOST_TRUST map...");
    
    // Option C: Offline Intelligence Demo (satisfies compiler dead code checks by properly constructing and using all modules)
    println!("\nGenerating Network Intelligence Boot Report...");
    println!("{}", network_intelligence::demo::run_intelligence_demo());

    let mut lost_reported = 0u64;
    let ctrl_c = signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())?;

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                println!("\nReceived Ctrl-C, exiting...");
                break;
            }
            _ = sigterm.recv() => {
                println!("\nReceived SIGTERM, exiting...");
                break;
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => {
                let mut outcome = heartbeat::CycleOutcome::default();
                let mut entries = Vec::new();
                for item in host_stats.iter() {
                    match item {
                        Ok((ip, stats)) => entries.push((Ipv4Addr::from(ip), stats)),
                        Err(_) => outcome.stats_read_errors += 1,
                    }
                }
                outcome.hosts = entries.len();
                let lost_total = events_lost.load(Ordering::Relaxed);
                outcome.flow_events_lost = lost_total - lost_reported;
                lost_reported = lost_total;
                outcome.flow_consumers_alive = consumers_alive.load(Ordering::SeqCst);
                outcome.flow_consumers_expected = consumers_expected;
                if !entries.is_empty() {
                    entries.sort_by_key(|(_, stats)| std::cmp::Reverse(stats.packets));
                    println!("\n===== ADG TELEMETRY CYCLE =====");
                    println!("{:<16} | {:<12} | {:<12} | {:<12} | {:<10} | {:<12} | {:<8} | {:<10} | {:<10} | {:<12}", "Host", "Activity", "Protocol", "SYN", "Frag", "Recent", "Trust", "SYN Pen.", "Frag Pen.", "Level");
                    println!("---------------------------------------------------------------------------------------------------------------------------------------------------------------");
                    let current_time = get_ktime_ns();
                    
                    // Write guard: stale flows must be expired every cycle (previously only on a full table).
                    let mut ft_guard = flow_table.write().await;
                    let _expired_flows = ft_guard.expire(get_ktime_ns());
                    let mut sg_guard = security_graph.write().await;
                    let expired_edges = sg_guard.remove_expired_edges(current_time, 30_000_000_000);

                    // Periodic graph analytics (once per poll cycle)
                    let components = network_intelligence::graph_algorithms::connected_components(&sg_guard);
                    let events_total = event_counter.load(Ordering::Relaxed);

                    for (ip, stats) in &entries {
                        // Compute windowed delta stats for behavioral classification.
                        // This ensures the profiler evaluates only recent activity,
                        // enabling natural trust recovery when malicious traffic stops.
                        let zero_stats = HostStats {
                            packets: 0, bytes: 0,
                            tcp_packets: 0, udp_packets: 0, icmp_packets: 0,
                            syn_packets: 0, frag_packets: 0, last_seen: 0,
                        };
                        let prev = prev_snapshots.get(ip).unwrap_or(&zero_stats);
                        let delta = compute_delta(stats, prev);

                        // Create HostProfile from windowed delta (applying tunnel/MTU frag allow-list if configured)
                        let profile = HostProfiler::build_with_allowlist(
                            (*ip).into(),
                            &delta,
                            current_time,
                            Some(&frag_allowlist),
                        );
                        // Compute sample-guarded continuous trust score with asymmetric EWMA memory
                        let trust = trust_tracker.update(*ip, &profile);
                        
                        // Populate HOST_TRUST eBPF map
                        let trust_entry = TrustEntry {
                            score: trust.score,
                            level: trust.level() as u8,
                            version: 1,
                            flags: 0,
                        };
                        let ip_u32: u32 = (*ip).into();
                        if let Err(e) = host_trust.insert(ip_u32, trust_entry, 0) {
                            outcome.trust_write_errors += 1;
                            warn!("Failed to update HOST_TRUST for IP {}: {}", ip, e);
                        }

                        // Live Network Intelligence Integration
                        let ip_u32: u32 = (*ip).into();
                        
                        let mut context = network_intelligence::host_context::HostContextBuilder::build_for_host(
                            ip_u32,
                            &ft_guard,
                            network_intelligence::network_risk::FLOW_WINDOW_SECS
                        );
                        
                        // Supplement context with live outgoing graph edges (never bidirectional neighbors)
                        let out_neighbors = sg_guard.outgoing_edges(ip_u32).len();
                        context.unique_dst_ips = std::cmp::max(context.unique_dst_ips, out_neighbors as u32);
                        let neighbors = sg_guard.neighbors(ip_u32);
                        
                        // Compute weighted degree from live SecurityGraph
                        let (_in_deg, out_deg) = network_intelligence::graph_algorithms::weighted_degree(&sg_guard, ip_u32);
                        
                        let risk_score = network_intelligence::network_risk::NetworkRiskEngine::compute(trust.score, &context, out_deg);
                        let risk_score_val = (risk_score.total * 100.0) as u32;

                        // Run graph traversals for high-risk hosts
                        let mut blast_radius_len = 0usize;
                        let mut dfs_depth = 0usize;
                        if risk_score.total > 0.3 {
                            let bfs_result = network_intelligence::graph_algorithms::bfs(&sg_guard, ip_u32);
                            blast_radius_len = bfs_result.len();
                            let dfs_result = network_intelligence::graph_algorithms::dfs(&sg_guard, ip_u32);
                            dfs_depth = dfs_result.len();
                            debug!("Elevated risk host {}: BFS={}, DFS={}", ip, blast_radius_len, dfs_depth);
                        }

                        // Find which connected component this host belongs to
                        let component_size = components.iter()
                            .find(|c| c.contains(&ip_u32))
                            .map(|c| c.len())
                            .unwrap_or(0);

                        if let Err(e) = host_risk_bpf.insert(ip_u32, risk_score_val, 0) {
                            outcome.risk_write_errors += 1;
                            warn!("Failed to update HOST_RISK for IP {}: {}", ip, e);
                        }
                        
                        // Trust Engine output
                        println!("{:<16} | {:<12} | {:<12} | {:<12} | {:<10} | {:<12} | {:<8} | {:<10} | {:<10} | {:<12}",
                            std::net::Ipv4Addr::from(profile.ip).to_string(),
                            profile.activity.to_string(),
                            profile.protocol.to_string(),
                            profile.syn_behavior.to_string(),
                            profile.frag_behavior.to_string(),
                            profile.recent_activity.to_string(),
                            trust.score,
                            trust.syn_contribution,
                            trust.frag_contribution,
                            trust.level().to_string(),
                        );
                        
                        // Structured Network Intelligence report per host
                        println!("  [NI] Host: {}", ip);
                        println!("    Observed:  flows={}, unique_dst_ips={}, unique_dst_ports={}, rst_count={}",
                            context.flow_count, context.unique_dst_ips, context.unique_dst_ports, context.rst_count);
                        println!("    Rates:     {:.1} Bps, {:.1} Pps",
                            context.bytes_per_second, context.packets_per_second);
                        println!("    Graph:     weighted_out_degree={:.0}, neighbors={}, component_size={}, bfs_reach={}, dfs_depth={}",
                            out_deg, neighbors.len(), component_size, blast_radius_len, dfs_depth);
                        println!("    Risk:      total={:.4}, dest={:.3}, port_scan={:.3}, conn_fail={:.3}, centrality={:.3}",
                            risk_score.total, risk_score.destination_risk, risk_score.port_scan_risk,
                            risk_score.connection_failure_risk, risk_score.graph_centrality_risk);
                        println!("    Decision:  HOST_TRUST={}, HOST_RISK={}, policy=EXISTING",
                            trust.score, risk_score_val);
                    }

                    // Per-cycle graph summary
                    println!("--- Graph Summary: nodes={}, edges={}, components={}, expired_edges={}, flow_table_size={}, total_events={} ---",
                        sg_guard.node_count(), sg_guard.edge_count(), components.len(),
                        expired_edges, ft_guard.len(), events_total);
                    println!("===== END CYCLE =====\n");

                    // Update previous snapshots for next window and guard BPF maps against spoof-flood exhaustion
                    let host_count = entries.len();
                    for (ip, stats) in &entries {
                        prev_snapshots.insert(*ip, *stats);
                    }
                    if host_count >= map_high_watermark {
                        let mut evict_candidates: Vec<(u64, Ipv4Addr)> = entries
                            .iter()
                            .filter_map(|(ip, stats)| {
                                let idle = current_time.saturating_sub(stats.last_seen);
                                let ip_u32: u32 = (*ip).into();
                                let trusted = host_trust
                                    .get(&ip_u32, 0)
                                    .map(|e| e.score >= 90)
                                    .unwrap_or(true);
                                if idle >= IDLE_EVICT_NS && trusted {
                                    Some((stats.last_seen, *ip))
                                } else {
                                    None
                                }
                            })
                            .collect();
                        evict_candidates.sort_by_key(|(ls, _)| *ls);
                        let target_prune = (host_count.saturating_sub(map_high_watermark) + 256)
                            .min(evict_candidates.len());
                        for (_, ip) in evict_candidates.into_iter().take(target_prune) {
                            let ip_u32: u32 = ip.into();
                            let _ = host_stats.remove(&ip_u32);
                            let _ = ext_stats_bpf.remove(&ip_u32);
                            let _ = host_trust.remove(&ip_u32);
                            let _ = host_risk_bpf.remove(&ip_u32);
                            prev_snapshots.remove(&ip);
                            trust_tracker.remove(&ip);
                        }
                        if target_prune > 0 {
                            warn!(
                                "HOST_STATS occupancy {}/{} >= watermark; evicted {} idle trusted entries",
                                host_count, adg_xdp_common::MAX_ENTRIES, target_prune
                            );
                        }
                    }
                } else {
                    debug!("HOST_STATS map currently empty.");
                }
                // Published only after the whole pipeline ran for every host this cycle.
                hb.complete_cycle(outcome, get_ktime_ns(), wall_unix_ms());
                if let Err(e) = publish_heartbeat(&heartbeat_path, &hb, adg_gid) {
                    warn!("Failed to publish heartbeat {}: {}", heartbeat_path.display(), e);
                }
            }
        }
    }

    hb.stop(get_ktime_ns(), wall_unix_ms());
    let _ = publish_heartbeat(&heartbeat_path, &hb, adg_gid);

    // Bounded, cooperative stop of the blocking consumers; otherwise dropping the runtime waits forever.
    stop_consumers.store(true, Ordering::SeqCst);
    let summary = shutdown::join_with_deadline(consumer_handles, Duration::from_secs(3)).await;
    if summary.unfinished > 0 {
        warn!("{} FLOW_EVENTS consumer(s) did not stop within 3 s; exiting without waiting", summary.unfinished);
        std::process::exit(1);
    }
    if summary.panicked > 0 {
        warn!("{} FLOW_EVENTS consumer(s) panicked during execution", summary.panicked);
    }
    println!("All FLOW_EVENTS consumers stopped; shutdown complete.");
    Ok(())
}
