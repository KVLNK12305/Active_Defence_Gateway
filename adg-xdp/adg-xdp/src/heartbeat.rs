//! Daemon heartbeat: lets the SDN controller tell fresh HOST_TRUST / HOST_RISK telemetry from
//! values frozen by a crashed or restarted daemon. Pinned maps outlive the daemon, so readability
//! alone says nothing about freshness.
//!
//! The heartbeat is a small JSON file replaced atomically (write temp file + rename) after every
//! processing cycle. The format is a cross-language contract with `controller/telemetry.py`;
//! `tests/fixtures/heartbeat_v1.json` is checked by both test suites.

use std::{fs, io::Write, path::Path};

pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_HEARTBEAT_PATH: &str = "/run/adg/heartbeat.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonState {
    /// Maps pinned, no processing cycle completed yet in this incarnation.
    Starting,
    Running,
    /// Clean shutdown; pinned maps keep their last values.
    Stopped,
}

impl DaemonState {
    fn as_str(self) -> &'static str {
        match self {
            DaemonState::Starting => "starting",
            DaemonState::Running => "running",
            DaemonState::Stopped => "stopped",
        }
    }
}

/// Error counts for one processing cycle.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CycleOutcome {
    pub hosts: usize,
    pub stats_read_errors: u64,
    pub trust_write_errors: u64,
    pub risk_write_errors: u64,
    /// FLOW_EVENTS samples the kernel dropped (ring buffer full) since the previous cycle.
    pub flow_events_lost: u64,
    /// FLOW_EVENTS consumer threads still running / started. Risk is computed from the
    /// FlowTable they feed, so a dead consumer silently freezes the risk inputs.
    pub flow_consumers_alive: usize,
    pub flow_consumers_expected: usize,
}

impl CycleOutcome {
    /// Trust telemetry is valid only if every host was read and every HOST_TRUST write succeeded.
    pub fn trust_ok(&self) -> bool {
        self.stats_read_errors == 0 && self.trust_write_errors == 0
    }

    /// Risk additionally requires complete flow-event input: every consumer alive, no lost samples.
    pub fn risk_ok(&self) -> bool {
        self.stats_read_errors == 0
            && self.risk_write_errors == 0
            && self.flow_events_lost == 0
            && self.flow_consumers_alive == self.flow_consumers_expected
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    /// Unique per daemon run: changes on every restart even if the PID is reused.
    pub incarnation: String,
    pub pid: u32,
    pub state: DaemonState,
    /// Number of completed processing cycles in this incarnation.
    pub generation: u64,
    /// CLOCK_MONOTONIC at the end of the last cycle (same clock as Python `time.monotonic_ns`).
    pub monotonic_ns: u64,
    pub wall_unix_ms: u64,
    /// Kernel IDs of the maps this incarnation writes; a controller holding a different ID is
    /// reading a replaced (orphaned) map.
    pub trust_map_id: u32,
    pub risk_map_id: u32,
    pub last_cycle: CycleOutcome,
}

impl Heartbeat {
    pub fn new(pid: u32, start_monotonic_ns: u64, trust_map_id: u32, risk_map_id: u32) -> Self {
        Heartbeat {
            incarnation: format!("{pid}-{start_monotonic_ns}"),
            pid,
            state: DaemonState::Starting,
            generation: 0,
            monotonic_ns: start_monotonic_ns,
            wall_unix_ms: 0,
            trust_map_id,
            risk_map_id,
            last_cycle: CycleOutcome::default(),
        }
    }

    /// Record a completed cycle. Called only after the whole pipeline (stats read, trust and risk
    /// computation, map writes) has run for every host.
    pub fn complete_cycle(&mut self, outcome: CycleOutcome, monotonic_ns: u64, wall_unix_ms: u64) {
        self.state = DaemonState::Running;
        self.generation += 1;
        self.monotonic_ns = monotonic_ns;
        self.wall_unix_ms = wall_unix_ms;
        self.last_cycle = outcome;
    }

    pub fn stop(&mut self, monotonic_ns: u64, wall_unix_ms: u64) {
        self.state = DaemonState::Stopped;
        self.monotonic_ns = monotonic_ns;
        self.wall_unix_ms = wall_unix_ms;
    }

    pub fn to_json(&self) -> String {
        let c = &self.last_cycle;
        let started = self.state != DaemonState::Starting;
        format!(
            concat!(
                "{{\"schema\":{},\"incarnation\":\"{}\",\"pid\":{},\"state\":\"{}\",",
                "\"generation\":{},\"monotonic_ns\":{},\"wall_unix_ms\":{},",
                "\"trust_map_id\":{},\"risk_map_id\":{},\"hosts\":{},",
                "\"stats_read_errors\":{},\"trust_write_errors\":{},\"risk_write_errors\":{},",
                "\"flow_events_lost\":{},\"flow_consumers_alive\":{},\"flow_consumers_expected\":{},",
                "\"trust_ok\":{},\"risk_ok\":{}}}\n"
            ),
            SCHEMA_VERSION, self.incarnation, self.pid, self.state.as_str(),
            self.generation, self.monotonic_ns, self.wall_unix_ms,
            self.trust_map_id, self.risk_map_id, c.hosts,
            c.stats_read_errors, c.trust_write_errors, c.risk_write_errors,
            c.flow_events_lost, c.flow_consumers_alive, c.flow_consumers_expected,
            started && c.trust_ok(), started && c.risk_ok(),
        )
    }
}

/// Abstract writer for temporary file operations.
pub trait HeartbeatWriter {
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()>;
    fn sync_all(&mut self) -> std::io::Result<()>;
}

/// Abstract filesystem operations for testable, deterministic permission and failure handling.
pub trait HeartbeatFs {
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()>;
    fn chown(&self, path: &Path, gid: u32) -> std::io::Result<()>;
    fn set_permissions(&self, path: &Path, mode: u32) -> std::io::Result<()>;
    fn create_file(&self, path: &Path) -> std::io::Result<Box<dyn HeartbeatWriter>>;
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()>;
    fn remove_file(&self, path: &Path) -> std::io::Result<()>;
}

impl HeartbeatWriter for fs::File {
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        Write::write_all(self, buf)
    }
    fn sync_all(&mut self) -> std::io::Result<()> {
        fs::File::sync_all(self)
    }
}

/// Production filesystem implementation using standard POSIX libc and std::fs.
pub struct StdHeartbeatFs;

impl HeartbeatFs for StdHeartbeatFs {
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
        fs::create_dir_all(path)
    }

    fn chown(&self, path: &Path, gid: u32) -> std::io::Result<()> {
        use std::ffi::CString;
        let path_str = path.to_str().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid UTF-8 in path: {}", path.display()),
            )
        })?;
        let c_path = CString::new(path_str).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid CString for path '{}': {}", path.display(), e),
            )
        })?;
        let ret = unsafe { libc::chown(c_path.as_ptr(), !0 as libc::uid_t, gid as libc::gid_t) };
        if ret != 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_permissions(&self, path: &Path, mode: u32) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    fn create_file(&self, path: &Path) -> std::io::Result<Box<dyn HeartbeatWriter>> {
        let f = fs::File::create(path)?;
        Ok(Box::new(f))
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        fs::rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        fs::remove_file(path)
    }
}

/// Replace `path` atomically so a reader never sees a partial heartbeat.
///
/// Wraps File::create, write_all, sync_all, chown, chmod, and rename inside a single
/// cleanup-protected operation. If any operation fails, the temporary file is removed
/// and the original error is returned.
pub fn write_atomic_secured_with_fs<F: HeartbeatFs>(
    path: &Path,
    contents: &str,
    gid: Option<u32>,
    fs_ops: &F,
) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs_ops.create_dir_all(dir)?;
        if let Some(g) = gid {
            fs_ops.chown(dir, g)?;
            fs_ops.set_permissions(dir, crate::permissions::HEARTBEAT_DIR_MODE)?;
        }
    }

    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut tmp_created = false;

    let mut op = || -> std::io::Result<()> {
        let mut writer = fs_ops.create_file(&tmp)?;
        tmp_created = true;
        writer.write_all(contents.as_bytes())?;
        writer.sync_all()?;
        drop(writer);

        if let Some(g) = gid {
            fs_ops.chown(&tmp, g)?;
        }
        fs_ops.set_permissions(&tmp, crate::permissions::HEARTBEAT_FILE_MODE)?;
        fs_ops.rename(&tmp, path)?;
        Ok(())
    };

    match op() {
        Ok(()) => Ok(()),
        Err(e) => {
            if tmp_created {
                if let Err(cleanup_err) = fs_ops.remove_file(&tmp) {
                    log::warn!(
                        "Failed to remove temporary heartbeat file '{}' after error ({}): {}",
                        tmp.display(),
                        e,
                        cleanup_err
                    );
                }
            }
            Err(e)
        }
    }
}

pub fn write_atomic_secured(path: &Path, contents: &str, gid: Option<u32>) -> std::io::Result<()> {
    write_atomic_secured_with_fs(path, contents, gid, &StdHeartbeatFs)
}

#[allow(dead_code)]
pub fn write_atomic(path: &Path, contents: &str) -> std::io::Result<()> {
    write_atomic_secured(path, contents, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_heartbeat() -> Heartbeat {
        let mut hb = Heartbeat::new(4242, 123456789, 101, 102);
        let outcome = CycleOutcome { hosts: 3, flow_consumers_alive: 4, flow_consumers_expected: 4,
                                     ..Default::default() };
        for _ in 0..7 {
            hb.complete_cycle(outcome, 987654321000, 1760000000000);
        }
        hb
    }

    #[test]
    fn test_json_matches_shared_fixture() {
        let fixture = include_str!("../../../tests/fixtures/heartbeat_v1.json");
        assert_eq!(fixture_heartbeat().to_json(), fixture);
    }

    #[test]
    fn test_incarnation_changes_across_restarts() {
        let a = Heartbeat::new(4242, 1_000, 1, 2);
        let b = Heartbeat::new(4242, 2_000, 3, 4);
        assert_ne!(a.incarnation, b.incarnation);
    }

    #[test]
    fn test_starting_state_is_never_ok() {
        let hb = Heartbeat::new(1, 5, 1, 2);
        let json = hb.to_json();
        assert!(json.contains("\"state\":\"starting\""));
        assert!(json.contains("\"generation\":0"));
        assert!(json.contains("\"trust_ok\":false") && json.contains("\"risk_ok\":false"));
    }

    #[test]
    fn test_write_errors_mark_only_affected_signal() {
        let mut hb = Heartbeat::new(1, 5, 1, 2);
        hb.complete_cycle(CycleOutcome { hosts: 2, risk_write_errors: 1, ..Default::default() }, 10, 20);
        let json = hb.to_json();
        assert!(json.contains("\"trust_ok\":true") && json.contains("\"risk_ok\":false"));

        hb.complete_cycle(CycleOutcome { hosts: 2, stats_read_errors: 1, ..Default::default() }, 11, 21);
        let json = hb.to_json();
        assert!(json.contains("\"trust_ok\":false") && json.contains("\"risk_ok\":false"));
    }

    #[test]
    fn test_flow_event_input_problems_mark_only_risk() {
        let ok = CycleOutcome { hosts: 1, flow_consumers_alive: 4, flow_consumers_expected: 4, ..Default::default() };
        assert!(ok.trust_ok() && ok.risk_ok());
        let dead_consumer = CycleOutcome { flow_consumers_alive: 3, ..ok };
        assert!(dead_consumer.trust_ok() && !dead_consumer.risk_ok());
        let lost = CycleOutcome { flow_events_lost: 12, ..ok };
        assert!(lost.trust_ok() && !lost.risk_ok());
    }

    #[test]
    fn test_stop_keeps_generation_and_marks_stopped() {
        let mut hb = fixture_heartbeat();
        hb.stop(999, 1);
        let json = hb.to_json();
        assert!(json.contains("\"state\":\"stopped\"") && json.contains("\"generation\":7"));
    }

    #[test]
    fn test_write_atomic_replaces_without_leftovers() {
        let dir = std::env::temp_dir().join(format!("adg-hb-test-{}", std::process::id()));
        let path = dir.join("sub").join("heartbeat.json");
        write_atomic(&path, "first\n").unwrap();
        write_atomic(&path, "second\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second\n");
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::metadata(&path).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o640);
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap()).unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_write_atomic_secured_with_valid_gid() {
        let my_gid = unsafe { libc::getgid() };
        let dir = std::env::temp_dir().join(format!("adg-hb-secured-{}", std::process::id()));
        let path = dir.join("run").join("heartbeat.json");
        let res = write_atomic_secured(&path, "payload\n", Some(my_gid));
        assert!(res.is_ok(), "Expected write_atomic_secured to succeed with my_gid: {:?}", res);
        assert_eq!(fs::read_to_string(&path).unwrap(), "payload\n");
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::metadata(&path).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o640);
        let dir_perms = fs::metadata(&dir.join("run")).unwrap().permissions();
        assert_eq!(dir_perms.mode() & 0o777, 0o750);
        let _ = fs::remove_dir_all(&dir);
    }

    // --- Deterministic Fault Injection & Abstraction Tests ---

    struct MockWriter {
        fail_write: bool,
        fail_sync: bool,
        real_file: fs::File,
    }

    impl HeartbeatWriter for MockWriter {
        fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
            if self.fail_write {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "simulated write_all failure"));
            }
            Write::write_all(&mut self.real_file, buf)
        }

        fn sync_all(&mut self) -> std::io::Result<()> {
            if self.fail_sync {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "simulated sync_all failure"));
            }
            fs::File::sync_all(&self.real_file)
        }
    }

    #[derive(Default)]
    struct FaultInjectingFs {
        fail_parent_chown: bool,
        fail_parent_chmod: bool,
        fail_write: bool,
        fail_sync: bool,
        fail_tmp_chown: bool,
        fail_tmp_chmod: bool,
        fail_rename: bool,
        fail_remove: bool,
    }

    impl HeartbeatFs for FaultInjectingFs {
        fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
            StdHeartbeatFs.create_dir_all(path)
        }

        fn chown(&self, path: &Path, gid: u32) -> std::io::Result<()> {
            let path_str = path.to_string_lossy();
            if self.fail_parent_chown && !path_str.contains(".tmp.") {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated parent chown failure"));
            }
            if self.fail_tmp_chown && path_str.contains(".tmp.") {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated tmp chown failure"));
            }
            StdHeartbeatFs.chown(path, gid)
        }

        fn set_permissions(&self, path: &Path, mode: u32) -> std::io::Result<()> {
            let path_str = path.to_string_lossy();
            if self.fail_parent_chmod && !path_str.contains(".tmp.") {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated parent chmod failure"));
            }
            if self.fail_tmp_chmod && path_str.contains(".tmp.") {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated tmp chmod failure"));
            }
            StdHeartbeatFs.set_permissions(path, mode)
        }

        fn create_file(&self, path: &Path) -> std::io::Result<Box<dyn HeartbeatWriter>> {
            let real = fs::File::create(path)?;
            Ok(Box::new(MockWriter {
                fail_write: self.fail_write,
                fail_sync: self.fail_sync,
                real_file: real,
            }))
        }

        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            if self.fail_rename {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated rename failure"));
            }
            StdHeartbeatFs.rename(from, to)
        }

        fn remove_file(&self, path: &Path) -> std::io::Result<()> {
            if self.fail_remove {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated remove_file failure"));
            }
            StdHeartbeatFs.remove_file(path)
        }
    }

    fn assert_deterministic_failure(fault_fs: FaultInjectingFs, expected_err_substring: &str) {
        let dir = std::env::temp_dir().join(format!("adg-fault-test-{}-{}", std::process::id(), fastrand()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("heartbeat.json");
        let initial_payload = "original_unmodified_content\n";
        fs::write(&path, initial_payload.as_bytes()).unwrap();

        let my_gid = unsafe { libc::getgid() };
        let res = write_atomic_secured_with_fs(&path, "new_corrupt_content\n", Some(my_gid), &fault_fs);

        assert!(res.is_err(), "Expected operation to fail with error");
        let err = res.unwrap_err();
        assert!(
            err.to_string().contains(expected_err_substring),
            "Expected error '{}', got '{}'",
            expected_err_substring,
            err
        );

        // Original target file must remain unmodified
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            initial_payload,
            "Target file should be untouched after failure"
        );

        // No temporary files must remain on disk
        let leftovers: Vec<_> = fs::read_dir(&dir).unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "Temporary file leaked: {:?}", leftovers);

        let _ = fs::remove_dir_all(&dir);
    }

    fn fastrand() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
    }

    #[test]
    fn test_parent_directory_chown_failure() {
        assert_deterministic_failure(
            FaultInjectingFs { fail_parent_chown: true, ..Default::default() },
            "simulated parent chown failure",
        );
    }

    #[test]
    fn test_parent_directory_chmod_failure() {
        assert_deterministic_failure(
            FaultInjectingFs { fail_parent_chmod: true, ..Default::default() },
            "simulated parent chmod failure",
        );
    }

    #[test]
    fn test_temporary_file_chown_failure() {
        assert_deterministic_failure(
            FaultInjectingFs { fail_tmp_chown: true, ..Default::default() },
            "simulated tmp chown failure",
        );
    }

    #[test]
    fn test_temporary_file_chmod_failure() {
        assert_deterministic_failure(
            FaultInjectingFs { fail_tmp_chmod: true, ..Default::default() },
            "simulated tmp chmod failure",
        );
    }

    #[test]
    fn test_temporary_file_write_failure() {
        assert_deterministic_failure(
            FaultInjectingFs { fail_write: true, ..Default::default() },
            "simulated write_all failure",
        );
    }

    #[test]
    fn test_temporary_file_sync_failure() {
        assert_deterministic_failure(
            FaultInjectingFs { fail_sync: true, ..Default::default() },
            "simulated sync_all failure",
        );
    }

    #[test]
    fn test_temporary_file_rename_failure() {
        assert_deterministic_failure(
            FaultInjectingFs { fail_rename: true, ..Default::default() },
            "simulated rename failure",
        );
    }

    #[test]
    fn test_cleanup_failure_preserves_original_operation_error() {
        let dir = std::env::temp_dir().join(format!("adg-cleanup-fail-test-{}-{}", std::process::id(), fastrand()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("heartbeat.json");
        let initial_payload = "original_unmodified_content\n";
        fs::write(&path, initial_payload.as_bytes()).unwrap();

        let fault_fs = FaultInjectingFs {
            fail_write: true,
            fail_remove: true,
            ..Default::default()
        };

        let my_gid = unsafe { libc::getgid() };
        let res = write_atomic_secured_with_fs(&path, "new_corrupt_content\n", Some(my_gid), &fault_fs);

        assert!(res.is_err(), "Expected write to fail");
        let err = res.unwrap_err();
        // Crucial invariant: original error from write_all is preserved despite remove_file failing
        assert!(
            err.to_string().contains("simulated write_all failure"),
            "Expected original operation error 'simulated write_all failure', got: {}",
            err
        );

        // Crucial invariant: destination file is unchanged
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            initial_payload,
            "Destination file must remain untouched"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
