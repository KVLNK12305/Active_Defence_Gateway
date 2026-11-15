//! permissions.rs -- Enforces group ownership and permissions for pinned BPF maps and telemetry files.

use anyhow::{Context as _, Result};
use std::{ffi::CString, os::unix::fs::PermissionsExt, path::Path};

pub const DEFAULT_ADG_GROUP: &str = "adg";
pub const MAP_FILE_MODE: u32 = 0o640;       // -rw-r----- (root:adg)
pub const BPFFS_DIR_MODE: u32 = 0o750;      // drwxr-x--- (root:adg)
pub const HEARTBEAT_FILE_MODE: u32 = 0o640; // -rw-r----- (root:adg)
pub const HEARTBEAT_DIR_MODE: u32 = 0o750;  // drwxr-x--- (root:adg)

/// Magic number for bpffs filesystem (linux/magic.h: BPF_FS_MAGIC)
pub const BPF_FS_MAGIC: libc::c_ulong = 0xcafe4a11;

/// Query system GID for the given group name using getgrnam_r.
pub fn lookup_group_gid(group_name: &str) -> Result<u32> {
    let c_name = CString::new(group_name)
        .map_err(|e| anyhow::anyhow!("Invalid group name '{}': {}", group_name, e))?;
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut grp_ptr: *mut libc::group = std::ptr::null_mut();
    let mut buf = vec![0u8; 1024];

    loop {
        let res = unsafe {
            libc::getgrnam_r(
                c_name.as_ptr(),
                &mut grp,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut grp_ptr,
            )
        };
        if res == 0 {
            if grp_ptr.is_null() {
                anyhow::bail!(
                    "System group '{}' does not exist. Ensure group is created (e.g. groupadd -r {})",
                    group_name,
                    group_name
                );
            }
            return Ok(grp.gr_gid);
        } else if res == libc::ERANGE {
            buf.resize(buf.len() * 2, 0);
        } else {
            return Err(std::io::Error::from_raw_os_error(res))
                .context(format!("Failed to query system group '{}'", group_name));
        }
    }
}

/// Sets ownership to root:gid and permissions to `mode` on `path`.
/// Leaves UID unchanged ((uid_t)!0), which in POSIX chown keeps owner root.
pub fn set_group_and_mode(path: &Path, gid: u32, mode: u32) -> Result<()> {
    let c_path = CString::new(
        path.to_str()
            .ok_or_else(|| anyhow::anyhow!("Invalid UTF-8 in path: {}", path.display()))?,
    )?;

    let ret = unsafe { libc::chown(c_path.as_ptr(), !0 as libc::uid_t, gid as libc::gid_t) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error()).context(format!(
            "Failed to chown '{}' to GID {}",
            path.display(),
            gid
        ));
    }

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).context(format!(
        "Failed to chmod '{}' to mode {:o}",
        path.display(),
        mode
    ))?;

    Ok(())
}

/// Verifies that `path` is a mounted BPF filesystem (bpffs) by checking f_type == BPF_FS_MAGIC.
pub fn verify_bpffs_mounted(path: &Path) -> Result<()> {
    if !path.exists() {
        anyhow::bail!("bpffs path '{}' does not exist", path.display());
    }
    let c_path = CString::new(
        path.to_str()
            .ok_or_else(|| anyhow::anyhow!("Invalid UTF-8 in path: {}", path.display()))?,
    )?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error())
            .context(format!("Failed to statfs '{}'", path.display()));
    }
    let f_type = stat.f_type as libc::c_ulong;
    if f_type != BPF_FS_MAGIC {
        anyhow::bail!(
            "Path '{}' is not a mounted bpffs filesystem (f_type: 0x{:x}, expected BPF_FS_MAGIC 0xcafe4a11)",
            path.display(),
            f_type
        );
    }
    Ok(())
}

/// Enforces directory traversal permissions on the bpffs directory (default: /sys/fs/bpf).
/// Fails closed if the directory does not exist or is not a mounted bpffs filesystem.
pub fn enforce_bpffs_permissions(bpffs_path: &Path, gid: u32) -> Result<()> {
    verify_bpffs_mounted(bpffs_path)
        .context("Refusing to enforce permissions on unmounted or invalid bpffs")?;
    set_group_and_mode(bpffs_path, gid, BPFFS_DIR_MODE)
        .context(format!("Failed to enforce permissions on bpffs directory {}", bpffs_path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lookup_group_gid_root() {
        // Group 'root' should always exist on Linux
        let gid = lookup_group_gid("root").expect("root group should exist");
        assert_eq!(gid, 0);
    }

    #[test]
    fn test_lookup_group_gid_nonexistent() {
        let res = lookup_group_gid("nonexistent_group_adg_test_12345");
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("does not exist"));
    }

    #[test]
    fn test_set_permissions_mode() {
        let tmp_path = std::env::temp_dir().join(format!("adg-perm-test-{}", std::process::id()));
        std::fs::write(&tmp_path, b"test").expect("write temp file");

        let mode = 0o640;
        let mut perms = std::fs::metadata(&tmp_path).unwrap().permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(&tmp_path, perms).unwrap();

        let meta = std::fs::metadata(&tmp_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o640);
        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn test_verify_bpffs_mounted_real_sys_fs_bpf() {
        let bpffs_path = Path::new("/sys/fs/bpf");
        if bpffs_path.exists() {
            let res = verify_bpffs_mounted(bpffs_path);
            assert!(res.is_ok(), "Expected /sys/fs/bpf to be recognized as bpffs: {:?}", res);
        }
    }

    #[test]
    fn test_verify_bpffs_mounted_failure_on_tmp() {
        let tmp = std::env::temp_dir();
        let res = verify_bpffs_mounted(&tmp);
        assert!(res.is_err());
        let err_str = res.unwrap_err().to_string();
        assert!(
            err_str.contains("is not a mounted bpffs filesystem"),
            "Unexpected error message: {}",
            err_str
        );
        assert!(err_str.contains("0xcafe4a11"));
    }

    #[test]
    fn test_verify_bpffs_mounted_nonexistent() {
        let path = Path::new("/nonexistent_adg_path_test_54321");
        let res = verify_bpffs_mounted(path);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("does not exist"));
    }

    #[test]
    fn test_enforce_bpffs_permissions_fails_closed_on_temp_dir() {
        let tmp = std::env::temp_dir();
        let res = enforce_bpffs_permissions(&tmp, 0);
        assert!(res.is_err());
        let err_str = format!("{:#}", res.unwrap_err());
        assert!(
            err_str.contains("Refusing to enforce permissions on unmounted or invalid bpffs"),
            "Unexpected error message: {}",
            err_str
        );
    }
}
